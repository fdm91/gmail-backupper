"""Motore di archiviazione Gmail: nessuna cancellazione permanente remota."""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import email.policy
import email.parser
import fcntl
import hashlib
import hmac
import json
import os
import random
import re
import sqlite3
import stat
import tempfile
import time
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo
from pathlib import Path
from typing import Iterator

try:
    from google.auth.transport.requests import AuthorizedSession, Request
    from google.oauth2.credentials import Credentials
except ImportError:  # Consento test locali senza credenziali di produzione.
    AuthorizedSession = Request = Credentials = None

UTC = dt.timezone.utc
GMAIL_BASE = 'https://gmail.googleapis.com/gmail/v1/users/me'
GMAIL_SCOPE = 'https://www.googleapis.com/auth/gmail.modify'
ID_RE = re.compile(r'^[a-zA-Z0-9_-]{4,128}$')
STATES = {'SUCCESS': 0, 'RUNNING': 1, 'FAILED': 2, 'SUCCESS_WARN': 3, 'MISSING': 4}


class ArchiveError(RuntimeError):
    """Segnalo un errore bloccante: la retention non deve procedere."""


class GmailMissing(ArchiveError):
    """Gmail HTTP 404: the requested resource was not found."""


class SyncReadMissing(GmailMissing):
    """A messages.get 404 during sync, not proof of remote deletion."""

    def __init__(self, fmt: str):
        self.fmt = fmt
        super().__init__(f'Gmail HTTP 404 (messages.get format={fmt})')


# Bounded retry only for sync reads; never for mutations or expired history.
SYNC_404_RETRY_DELAYS = (1, 3)


def gmail_history_number(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9]{1,40}', value) or int(value) <= 0:
        raise ArchiveError('Invalid Gmail history boundary')
    return int(value)


def read_gmail_history(api, cursor, *, minimum_end=None):
    """Validate the observation before using a history cursor or deletion proof."""
    start = gmail_history_number(cursor)
    changed, deleted, end = api.changes(cursor)
    boundary = gmail_history_number(end)
    if boundary < start or (minimum_end is not None and boundary < minimum_end):
        raise ArchiveError('Gmail history boundary moved backwards')
    if not isinstance(changed, set) or not isinstance(deleted, set):
        raise ArchiveError('Invalid Gmail history ID sets')
    if changed & deleted or any(not isinstance(i,str) or not ID_RE.fullmatch(i) for i in changed | deleted):
        raise ArchiveError('Ambiguous Gmail history IDs')
    return changed, deleted, end


@dataclass(frozen=True)
class Config:
    account: str
    archive_root: Path
    db_path: Path
    health_path: Path
    oauth_client: Path
    oauth_token: Path
    session_secret: Path
    web_username: str
    web_password_hash: str
    enable_retention: bool
    retention_gate: Path
    retention_years: int
    max_trash_per_run: int
    protected_labels: tuple[str, ...]
    full_rescan_days: int
    run_at: str
    web_host: str
    web_port: int
    archive_history_days: int = 15
    storage: dict | None = field(default=None, repr=False)
    archive_id: str = ""
    timezone: str = "Europe/Rome"
    secure_cookie: bool = False
    schedule_enabled: bool = True
    schedule_mode: str = 'daily'
    schedule_weekday: int = 0
    schedule_monthday: int = 1
    config_source: Path | None = field(default=None, repr=False)
    cleanup_days: int = 0  # managed opt-in only; zero disables remote cleanup
    restore_pending: bool = False  # offline restored archive until same-account OAuth renewal


def load_config(config_file: str | Path | None = None) -> Config:
    """Carico solo percorsi espliciti, mai directory di default a rischio."""
    path = Path(config_file or os.environ.get('GMAIL_ARCHIVE_CONFIG', '/etc/gmail-archive/config.json'))
    c = json.loads(path.read_text(encoding='utf-8'))
    account = str(c['account']).strip().lower()
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', account):
        raise ArchiveError('Indirizzo account non valido')

    def p(k: str) -> Path:
        val = Path(str(c[k]))
        if not val.is_absolute() or '..' in val.parts or val == Path('/'):
            raise ArchiveError(f'Percorso non sicuro: {k}')
        return val

    from .scheduling import normalize_schedule
    try:
        schedule_mode, schedule_weekday, schedule_monthday = normalize_schedule(
            c.get('schedule_mode', 'daily'), c.get('schedule_weekday', 0), c.get('schedule_monthday', 1))
    except ValueError as exc:
        raise ArchiveError('Pianificazione non valida.') from exc
    cleanup_days = c.get('cleanup_days', 0)
    if type(cleanup_days) is not int or not 0 <= cleanup_days <= 36500:
        raise ArchiveError('Invalid Gmail cleanup age')
    cfg = Config(
        account=account,
        archive_root=p('archive_root'),
        db_path=p('db_path'),
        health_path=p('health_path'),
        oauth_client=p('oauth_client'),
        oauth_token=p('oauth_token'),
        session_secret=p('session_secret'),
        web_username=str(c.get('web_username', 'admin')),
        web_password_hash=str(c.get('web_password_hash', '')),
        enable_retention=c.get('enable_retention', False) is True,
        retention_gate=p('retention_gate'),
        retention_years=int(c.get('retention_years', 2)),
        max_trash_per_run=int(c.get('max_trash_per_run', 100)),
        protected_labels=tuple(str(v) for v in c.get('protected_labels', ['KEEP_FOREVER'])),
        full_rescan_days=int(c.get('full_rescan_days', 7)),
        run_at=str(c.get('run_at', '03:45')),
        web_host=str(c.get('web_host', '127.0.0.1')),
        web_port=int(c.get('web_port', 8766)),
        storage=c.get("storage"), archive_id=str(c.get("archive_id", "")),
        timezone=str(c.get("timezone", "Europe/Rome")),
        secure_cookie=c.get("secure_cookie", False) is True,
        schedule_enabled=c.get("schedule_enabled", True) is True,
        schedule_mode=schedule_mode, schedule_weekday=schedule_weekday, schedule_monthday=schedule_monthday,
        config_source=path, cleanup_days=cleanup_days,
        archive_history_days=int(c.get('archive_history_days',15)),
        restore_pending=c.get('restore_pending') is True,
    )
    if cfg.restore_pending and (cfg.schedule_enabled or cfg.cleanup_days or cfg.enable_retention):
        raise ArchiveError('Restored account must remain paused until OAuth renewal')
    if not 1 <= cfg.archive_history_days <= 36500:
        raise ArchiveError('Invalid archive history retention')
    if cfg.retention_years != 2 or not 1 <= cfg.max_trash_per_run <= 2000:
        raise ArchiveError('Retenzione ammessa: 2 anni; max_trash_per_run 1..2000')
    if not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d', cfg.run_at):
        raise ArchiveError('run_at deve essere HH:MM')
    if cfg.storage is not None:
        from .storage import normalize_options
        if normalize_options(cfg.storage.get('kind'), cfg.storage) != cfg.storage:
            raise ArchiveError('Invalid managed storage configuration')
        if not re.fullmatch(r'[0-9a-f]{32}', cfg.archive_id):
            raise ArchiveError('Invalid archive identity')
        if cfg.enable_retention:
            raise ArchiveError('Managed development builds do not permit Gmail retention')
    elif cfg.cleanup_days:
        raise ArchiveError('Managed cleanup requires a managed account')
    ZoneInfo(cfg.timezone)
    if cfg.web_host not in ('127.0.0.1', '::1'):
        raise ArchiveError('La GUI deve ascoltare soltanto su loopback (proxy HTTPS o tunnel SSH)')
    if cfg.db_path.is_relative_to(cfg.archive_root):
        raise ArchiveError('SQLite deve essere su disco locale, non su storage remoto')
    return cfg


def now() -> int:
    return int(time.time())


def connection(cfg: Config) -> sqlite3.Connection:
    cfg.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = sqlite3.connect(cfg.db_path, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA busy_timeout=30000')
    db.execute('PRAGMA journal_mode=WAL')
    db.execute('PRAGMA synchronous=FULL')
    db.execute('PRAGMA recursive_triggers=ON')
    return db


def init_db(cfg: Config) -> None:
    """Inizializzo un database locale; la GUI rimane leggibile anche con NAS offline."""
    with contextlib.closing(connection(cfg)) as db:
        db.executescript('''
            CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS messages (
                gmail_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL,
                internal_ms INTEGER NOT NULL, byte_size INTEGER NOT NULL,
                sha256 TEXT NOT NULL, labels_json TEXT NOT NULL,
                subject TEXT NOT NULL DEFAULT '', sender TEXT NOT NULL DEFAULT '',
                relpath TEXT NOT NULL, archived_at INTEGER NOT NULL,
                verified_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
                last_seen_run INTEGER, remote_present INTEGER NOT NULL DEFAULT 1,
                trashed_at INTEGER,
                local_deleted INTEGER NOT NULL DEFAULT 0,
                local_deleted_at INTEGER,
                sync_excluded INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS ix_msg_cutoff ON messages(internal_ms,remote_present,trashed_at);
            CREATE INDEX IF NOT EXISTS ix_msg_seen ON messages(last_seen_run);
            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                origin TEXT NOT NULL, mode TEXT NOT NULL,
                started_at INTEGER NOT NULL, ended_at INTEGER,
                state TEXT NOT NULL,
                examined INTEGER NOT NULL DEFAULT 0,
                downloaded INTEGER NOT NULL DEFAULT 0,
                updated INTEGER NOT NULL DEFAULT 0,
                verified INTEGER NOT NULL DEFAULT 0,
                errors INTEGER NOT NULL DEFAULT 0,
                trashed INTEGER NOT NULL DEFAULT 0,
                bytes_written INTEGER NOT NULL DEFAULT 0,
                detail TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS ix_runs_start ON runs(started_at DESC);
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER NOT NULL, timestamp INTEGER NOT NULL,
                level TEXT NOT NULL, action TEXT NOT NULL,
                gmail_id TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(run_id) REFERENCES runs(id)
            );
            CREATE INDEX IF NOT EXISTS ix_events_run ON events(run_id,id DESC);
            CREATE TABLE IF NOT EXISTS requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                requested_at INTEGER NOT NULL,
                reason TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'QUEUED',
                run_id INTEGER
            );
            CREATE TABLE IF NOT EXISTS notification_dismissals (
                kind TEXT NOT NULL CHECK(kind IN ('run','request')),
                failure_id INTEGER NOT NULL,
                dismissed_at INTEGER NOT NULL,
                PRIMARY KEY(kind,failure_id)
            );
            CREATE TABLE IF NOT EXISTS label_prefs (
                label_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                type TEXT NOT NULL,
                enabled INTEGER NOT NULL DEFAULT 1,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS request_items (
                request_id INTEGER NOT NULL,
                gmail_id TEXT NOT NULL,
                action TEXT NOT NULL,
                PRIMARY KEY(request_id,gmail_id,action),
                FOREIGN KEY(request_id) REFERENCES requests(id)
            );
            CREATE INDEX IF NOT EXISTS ix_request_items_request ON request_items(request_id);
            CREATE TABLE IF NOT EXISTS gmail_restores (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_gmail_id TEXT NOT NULL,
                restored_gmail_id TEXT NOT NULL,
                restored_at INTEGER NOT NULL,
                method TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS ix_gmail_restores_source ON gmail_restores(source_gmail_id,id DESC);
            CREATE INDEX IF NOT EXISTS ix_gmail_restores_target ON gmail_restores(restored_gmail_id,id DESC);
        ''')
        # Serialize schema upgrades between the web and worker processes.
        db.execute('BEGIN IMMEDIATE')
        columns = {str(row['name']) for row in db.execute('PRAGMA table_info(messages)').fetchall()}
        for name, ddl in (
            ('local_deleted', 'INTEGER NOT NULL DEFAULT 0'),
            ('local_deleted_at', 'INTEGER'),
            ('sync_excluded', 'INTEGER NOT NULL DEFAULT 0'),
            ('pretrash_labels_json', 'TEXT'),
            ('retention_protected_at', 'INTEGER'),
            ('retention_labels_json', 'TEXT'),
        ):
            if name not in columns:
                db.execute(f'ALTER TABLE messages ADD COLUMN {name} {ddl}')
        # A committed protection is permanent for the lifetime of this account.
        # REPLACE is covered too, with recursive_triggers enabled on connections.
        db.execute("""CREATE TRIGGER IF NOT EXISTS protect_retained_message_update
            BEFORE UPDATE ON messages
            WHEN OLD.retention_protected_at IS NOT NULL AND (
                NEW.retention_protected_at IS NOT OLD.retention_protected_at OR
                NEW.retention_labels_json IS NOT OLD.retention_labels_json OR
                NEW.gmail_id IS NOT OLD.gmail_id OR NEW.sha256 IS NOT OLD.sha256 OR
                NEW.byte_size IS NOT OLD.byte_size OR NEW.local_deleted<>0 OR NEW.sync_excluded<>0)
            BEGIN SELECT RAISE(ABORT,'Retention-protected archive'); END""")
        db.execute("""CREATE TRIGGER IF NOT EXISTS protect_retained_message_delete
            BEFORE DELETE ON messages WHEN OLD.retention_protected_at IS NOT NULL
            BEGIN SELECT RAISE(ABORT,'Retention-protected archive'); END""")
        db.execute("""CREATE TRIGGER IF NOT EXISTS validate_retention_protection
            BEFORE UPDATE OF retention_protected_at ON messages
            WHEN NEW.retention_protected_at IS NOT NULL AND (
                NEW.local_deleted<>0 OR NEW.sync_excluded<>0 OR NEW.retention_labels_json IS NULL)
            BEGIN SELECT RAISE(ABORT,'Invalid retention protection'); END""")
        db.commit()
        os.chmod(cfg.db_path, 0o600)


def get_state(db: sqlite3.Connection, key: str, default: str = '') -> str:
    row = db.execute('SELECT value FROM state WHERE key=?', (key,)).fetchone()
    return str(row['value']) if row else default


def set_state(db: sqlite3.Connection, key: str, value: str | int) -> None:
    db.execute('INSERT INTO state(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, str(value)))


def unavailable_count(db):
    return int(db.execute("SELECT COUNT(*) FROM state WHERE key GLOB 'sync_unavailable:*'").fetchone()[0])


def refresh_label_preferences(db: sqlite3.Connection, catalog: dict) -> None:
    """Aggiorno il catalogo etichette conservando la scelta enable/disable esistente."""
    stamp = now()
    for label_id, item in catalog.items():
        db.execute('''
            INSERT INTO label_prefs(label_id,name,type,enabled,updated_at) VALUES(?,?,?,?,?)
            ON CONFLICT(label_id) DO UPDATE SET
              name=excluded.name,type=excluded.type,updated_at=excluded.updated_at
        ''', (str(label_id), str(item.get('name', label_id)), str(item.get('type', 'user')), 1, stamp))
    db.commit()


def disabled_label_ids(db: sqlite3.Connection) -> set[str]:
    return {str(row['label_id']) for row in db.execute('SELECT label_id FROM label_prefs WHERE enabled=0')}


def labels_selected(label_ids: list[str] | tuple[str, ...], disabled: set[str]) -> bool:
    """Una label disabilitata vince: il messaggio resta su Gmail ma non viene sincronizzato."""
    return not bool(set(label_ids) & disabled)


def event(db: sqlite3.Connection, run_id: int, level: str, action: str, detail: str, gmail_id: str = '') -> None:
    # Registro messaggi sintetici senza il corpo delle email o token OAuth.
    db.execute('INSERT INTO events(run_id,timestamp,level,action,gmail_id,detail) VALUES(?,?,?,?,?,?)',
               (run_id, now(), level, action, gmail_id, detail[:500]))
    db.commit()


def increment(db: sqlite3.Connection, run_id: int, **values: int) -> None:
    permitted = {'examined', 'downloaded', 'updated', 'verified', 'errors', 'trashed', 'bytes_written'}
    if not values or set(values) - permitted:
        raise ValueError('Contatore non autorizzato')
    columns = ', '.join(f'{k}={k}+?' for k in values)
    db.execute(f'UPDATE runs SET {columns} WHERE id=?', (*values.values(), run_id))
    db.commit()


def start_run(db: sqlite3.Connection, origin: str, mode: str) -> int:
    cur = db.execute('INSERT INTO runs(origin,mode,started_at,state) VALUES(?,?,?,?)',
                     (origin, mode, now(), 'RUNNING'))
    db.commit()
    return int(cur.lastrowid)


def finish_run(db: sqlite3.Connection, run_id: int, status: str, detail: str) -> None:
    db.execute('UPDATE runs SET ended_at=?,state=?,detail=? WHERE id=?',
               (now(), status, detail[:1000], run_id))
    db.commit()


def prune_logs(db: sqlite3.Connection, days: int = 15) -> None:
    cutoff = now() - days * 86400
    db.execute('DELETE FROM events WHERE run_id IN (SELECT id FROM runs WHERE started_at < ?)', (cutoff,))
    db.execute('DELETE FROM request_items WHERE request_id IN (SELECT id FROM requests WHERE requested_at < ? AND state NOT IN (\'QUEUED\',\'RUNNING\'))', (cutoff,))
    db.execute('DELETE FROM requests WHERE requested_at < ? AND state NOT IN (\'QUEUED\',\'RUNNING\')', (cutoff,))
    db.execute('DELETE FROM runs WHERE started_at < ?', (cutoff,))
    db.execute("""DELETE FROM notification_dismissals WHERE
        (kind='run' AND NOT EXISTS (SELECT 1 FROM runs WHERE id=failure_id)) OR
        (kind='request' AND NOT EXISTS (SELECT 1 FROM requests WHERE id=failure_id))""")
    db.commit()


def health_data(db: sqlite3.Connection, cfg: Config) -> dict:
    latest = db.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 1').fetchone()
    latest_sync = db.execute("SELECT * FROM runs WHERE mode IN ('FULL','INCREMENTAL') ORDER BY id DESC LIMIT 1").fetchone()
    latest_restore = db.execute("SELECT * FROM runs WHERE mode = 'RESTORE' ORDER BY id DESC LIMIT 1").fetchone()
    latest_audit = db.execute("SELECT * FROM runs WHERE mode = 'AUDIT' ORDER BY id DESC LIMIT 1").fetchone()
    # Un audit riuscito non deve cancellare il FAILED di una sincronizzazione precedente.
    health_run = latest_sync
    if latest_audit and latest_audit['state'] == 'FAILED':
        if not health_run or latest_audit['id'] > health_run['id']:
            health_run = latest_audit
    if latest and latest['state'] == 'RUNNING':
        health_run = latest
    count = int(db.execute('SELECT count(*) FROM messages WHERE local_deleted=0 AND sync_excluded=0').fetchone()[0])
    configured = bool(cfg.enable_retention or cfg.cleanup_days) and not cfg.restore_pending
    journal_pending = db.execute("SELECT 1 FROM state WHERE key GLOB 'archive_intent:*' LIMIT 1").fetchone() is not None
    pending = 0
    if configured:
        catalog = json.loads(get_state(db,'labels_catalog','{}'))
        exclusions = retention_exclusions(db,cfg,catalog)
        placeholders = ','.join('?' for _ in exclusions)
        cutoff = now() * 1000 - cfg.cleanup_days * 86400000 if cfg.cleanup_days else cutoff_ms()
        pending = int(db.execute(f"""SELECT count(*) FROM messages WHERE remote_present=1
           AND trashed_at IS NULL AND local_deleted=0 AND sync_excluded=0 AND internal_ms < ?
           AND NOT EXISTS (SELECT 1 FROM json_each(messages.labels_json) WHERE value IN ({placeholders}))
           AND NOT EXISTS (SELECT 1 FROM gmail_restores r WHERE r.restored_gmail_id=messages.gmail_id)""",
           (cutoff,*exclusions)).fetchone()[0])
    backup_state='MISSING'
    if cfg.storage is not None and cfg.config_source is not None:
        try:
            from .backup_policy import status
            source=cfg.config_source
            primary=source.parent.parent.parent/'config.json' if source.parent.parent.name=='accounts' else source
            backup_state=status(primary)['state']
        except (ArchiveError,OSError,ValueError,TypeError,KeyError):
            backup_state='UNKNOWN'
    full_cycles=int(get_state(db,'full_verified_cycles','0'))
    unavailable=unavailable_count(db)
    cleanup_ready=bool(configured and full_cycles>=2 and not journal_pending and not unavailable and
                       (cfg.storage is None or get_state(db,'cleanup_verification_days')==str(cfg.cleanup_days))
                       and 0<int(get_state(db,'last_full','0'))>=now()-8*86400)
    state = 'FAILED' if journal_pending else health_run['state'] if health_run else 'MISSING'
    last_ok = int(get_state(db, 'last_success', '0'))
    return {
        'updated': now(), 'state': STATES.get(state, 4),
        'last': last_ok, 'last_full': int(get_state(db, 'last_full', '0')),
        'running_since': int(latest['started_at']) if latest and latest['state'] == 'RUNNING' else 0,
        'duration': int((health_run['ended_at'] or now()) - health_run['started_at']) if health_run else 0,
        'errors': int(health_run['errors']) if health_run else 0,
        'synced_total': count,
        'pending_retention': pending,
        'verified': int(latest['verified']) if latest else 0,
        'trashed_last': int(latest_sync['trashed']) if latest_sync else 0,
        'retention_enabled': int(configured),
        'sync_state': latest_sync['state'] if latest_sync else 'MISSING',
        'audit_state': latest_audit['state'] if latest_audit else 'MISSING',
        'restore_state': latest_restore['state'] if latest_restore else 'MISSING',
        'backup_state':backup_state,
        'cleanup_ready':cleanup_ready,
        'unavailable_messages':unavailable,
        'cleanup_full_cycles':full_cycles if configured else 0,
        'archive_intent_pending': journal_pending,
        'detail': ('Archive recovery required' if journal_pending else
                   health_run['detail'] if health_run else 'Non esistono sincronizzazioni')[:160]
    }


def publish_health(db: sqlite3.Connection, cfg: Config) -> None:
    try:
        raw = json.dumps(health_data(db, cfg), ensure_ascii=False, separators=(',', ':')).encode()
        write_atomic(cfg.health_path, raw, mode=0o644)
    except OSError:
        # Non interrompo l'archiviazione per un mero fallimento del monitoraggio.
        pass


def cutoff_ms(when: dt.datetime | None = None) -> int:
    """Calcolo esattamente due anni di calendario, anche in presenza del 29/02."""
    t = when or dt.datetime.now(UTC)
    try:
        cutoff = t.replace(year=t.year - 2)
    except ValueError:
        cutoff = t.replace(year=t.year - 2, day=28)
    return int(cutoff.timestamp() * 1000)


def safe_component(s: str) -> str:
    """Conservo l'alberatura delle etichette impedendo traversal e collisioni."""
    if s in ('', '.', '..'):
        return ''.join(f'%{x:02X}' for x in s.encode('utf-8')) or '%00'
    pieces = []
    for char in s:
        if char.isalnum() or char in '-_ .()[]':
            pieces.append(char)
        else:
            pieces.append(''.join(f'%{b:02X}' for b in char.encode('utf-8')))
    encoded = ''.join(pieces)
    if len(encoded.encode('utf-8')) > 120:
        encoded = encoded[:80] + '--' + hashlib.sha256(s.encode()).hexdigest()[:12]
    return encoded


def label_link(root: Path, label_id: str, labels: dict, msg_id: str) -> Path | None:
    item = labels.get(label_id)
    if not item:
        return None
    name, kind = item['name'], item['type']
    if kind == 'system':
        return root / 'system' / safe_component(str(name)) / f'{msg_id}.eml'
    parts = [safe_component(v) for v in str(name).split('/')]
    return root / 'labels' / Path(*parts) / f'{msg_id}.eml'


def ensure_safe_dir(base: Path, path: Path) -> None:
    """Creo directory verificando ogni componente, senza attraversare symlink."""
    if not path.is_relative_to(base):
        raise ArchiveError('Tentativo di scrittura fuori dall archivio')
    current = base
    if base.is_symlink() or not base.is_dir():
        raise ArchiveError('Archivio assente o symlink')
    for part in path.relative_to(base).parts:
        current = current / part
        if current.is_symlink():
            raise ArchiveError('Symlink non ammesso nel percorso archivio')
        current.mkdir(mode=0o700, exist_ok=True)
        if not current.is_dir():
            raise ArchiveError('Componente archivio non directory')


def write_atomic(path: Path, data: bytes, mode: int = 0o600, *, base: Path | None = None) -> None:
    """Scrivo su un temporaneo, faccio fsync e pubblicazione atomica."""
    if base:
        ensure_safe_dir(base, path.parent)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix='.tmp-gmail-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            os.fchmod(f.fileno(), mode)
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def sha_file(path: Path) -> tuple[str, int]:
    """Verifico byte letti dal volume di archivio, non soltanto la dimensione del file."""
    sha = hashlib.sha256()
    length = 0
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ArchiveError('Il contenuto archiviato non è un file regolare')
        while True:
            data = os.read(fd, 1024 * 1024)
            if not data:
                break
            sha.update(data)
            length += len(data)
    finally:
        os.close(fd)
    return sha.hexdigest(), length


def require_local_mutation(cfg: Config, msg_id: str, *, content: tuple[str, int] | None = None) -> None:
    """Fail closed against the current DB, including stale callers' catalogue rows.

    Delete is forbidden; repair may write only the exact protected EML bytes.
    All normal write paths also hold the per-account gmail-sync.lock.
    """
    with contextlib.closing(connection(cfg)) as db:
        row = db.execute('SELECT retention_protected_at,sha256,byte_size FROM messages WHERE gmail_id=?',
                         (msg_id,)).fetchone()
    if row is not None and row['retention_protected_at'] is not None:
        if content is None or content != (row['sha256'],row['byte_size']):
            raise ArchiveError('Copia protetta dalla pulizia Gmail: modifica o eliminazione vietata')


class Storage:
    def __new__(cls, cfg):
        if cfg.storage is not None:
            from .storage import ManagedStorage
            return ManagedStorage(cfg)
        return super().__new__(cls)

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.root = cfg.archive_root

    def job_scope(self):
        return contextlib.nullcontext()

    def check_readonly(self) -> None:
        # La GUI gira in un sandbox systemd read-only: verifica mount, sentinel e lettura
        # senza richiedere permessi di scrittura sul volume di archivio.
        if self.root.is_symlink() or not self.root.is_mount():
            raise ArchiveError(f'Volume archivio non montato: {self.root}')
        marker = self.root / '.gmail-archive-volume'
        expected = f'gmail-archive-volume-v1|{self.cfg.account}'
        if marker.is_symlink() or marker.read_text(encoding='utf-8').strip() != expected:
            raise ArchiveError('Sentinel del volume archivio assente o diversa')
        if not os.access(self.root, os.R_OK):
            raise ArchiveError('Archivio non leggibile')

    def check(self) -> None:
        # Worker/sync richiedono sia lettura sia scrittura sul mount reale.
        self.check_readonly()
        if not os.access(self.root, os.W_OK):
            raise ArchiveError('Archivio non scrivibile')

    def object_path(self, msg_id: str) -> Path:
        if not ID_RE.fullmatch(msg_id):
            raise ArchiveError('Gmail ID non valido')
        return self.root / 'objects' / msg_id[:2] / f'{msg_id}.eml'

    def meta_path(self, msg_id: str) -> Path:
        if not ID_RE.fullmatch(msg_id):
            raise ArchiveError('Gmail ID non valido')
        return self.root / 'metadata' / msg_id[:2] / f'{msg_id}.json'

    def verified(self, row: sqlite3.Row | dict, labels: dict | None = None, *, read_only: bool = False) -> bool:
        try:
            self.check_readonly() if read_only else self.check()
            path = self.object_path(row['gmail_id'])
            sha, size = sha_file(path)
            if not hmac.compare_digest(sha, row['sha256']) or size != row['byte_size']:
                return False
            meta = json.loads(self.meta_path(row['gmail_id']).read_text(encoding='utf-8'))
            if (meta.get('id') != row['gmail_id'] or meta.get('sha256') != sha or
                    meta.get('size') != size or sorted(meta.get('label_ids', [])) != sorted(json.loads(row['labels_json']))):
                return False
            if labels is not None:
                all_link = self.root / 'all-mail' / f"{row['gmail_id']}.eml"
                if all_link.is_symlink() or not os.path.samefile(path, all_link):
                    return False
                for label_id in json.loads(row['labels_json']):
                    link = label_link(self.root, label_id, labels, row['gmail_id'])
                    if link is None or link.is_symlink() or not os.path.samefile(path, link):
                        return False
            return True
        except (ValueError, OSError, ArchiveError, json.JSONDecodeError):
            return False

    def presence(self, msg_id):
        self.check_readonly()
        obj, meta = self.object_path(msg_id), self.meta_path(msg_id)
        if obj.is_symlink() or meta.is_symlink():
            raise ArchiveError('Symlink inatteso nell archivio')
        return obj.exists(), meta.exists()

    def read_verified(self, row, *, read_only=False):
        if not self.verified(row, read_only=read_only):
            raise ArchiveError('Integrit\u00e0 EML locale non verificata')
        raw = self.object_path(row['gmail_id']).read_bytes()
        if (hashlib.sha256(raw).hexdigest(), len(raw)) != (row['sha256'],row['byte_size']):
            raise ArchiveError('EML cambiato durante la lettura')
        return raw

    def save(self, msg: dict, raw: bytes, labels: dict, old: sqlite3.Row | None,
             previous_catalog: dict | None = None) -> tuple[str, int]:
        msg_id = msg['id']
        destination = self.object_path(msg_id)
        newsha = hashlib.sha256(raw).hexdigest()
        require_local_mutation(self.cfg, msg_id, content=(newsha, len(raw)))
        old_labels = json.loads(old['labels_json']) if old else []
        old_sha = old['sha256'] if old else None
        # Riacquisisco l'EML corrotto anche se il record SQLite lo dava come presente.
        should_write = not old or old_sha != newsha or not destination.is_file()
        if not should_write:
            should_write = sha_file(destination) != (newsha, len(raw))
        if should_write:
            write_atomic(destination, raw, base=self.root)
        if sha_file(destination) != (newsha, len(raw)):
            raise ArchiveError('Checksum SHA-256 differente dopo lettura di ritorno dal NAS')
        ids = sorted(set(msg.get('labelIds', [])))
        # Creo per prime le nuove viste. Rimuovo solo vecchi hardlink, mai l'oggetto EML.
        for label_id in ids:
            link = label_link(self.root, label_id, labels, msg_id)
            if link is None:
                raise ArchiveError(f'Etichetta Gmail non censita: {label_id}')
            ensure_safe_dir(self.root, link.parent)
            if link.is_symlink():
                raise ArchiveError('Symlink non ammesso nelle viste etichetta')
            if link.exists() and os.path.samefile(destination, link):
                continue
            if link.exists():
                # Se una bozza Gmail cambia contenuto, l'oggetto diventa un nuovo inode.
                # Aggiorno atomicamente la vista senza riscrivere il vecchio inode.
                temporary_link = link.with_name('.tmp-link-' + msg_id)
                if temporary_link.exists() or temporary_link.is_symlink():
                    raise ArchiveError('Link temporaneo preesistente')
                os.link(destination, temporary_link)
                os.replace(temporary_link, link)
            else:
                os.link(destination, link)
        # Mantengo anche una vista unica di TUTTI i messaggi, anche senza etichette.
        all_link = self.root / 'all-mail' / f'{msg_id}.eml'
        ensure_safe_dir(self.root, all_link.parent)
        if not all_link.exists():
            os.link(destination, all_link)
        elif not os.path.samefile(destination, all_link):
            if all_link.is_symlink():
                raise ArchiveError('All-mail è un symlink: stop')
            temporary_link = all_link.with_name('.tmp-link-' + msg_id)
            os.link(destination, temporary_link)
            os.replace(temporary_link, all_link)
        # Rimuovo anche i nomi delle vecchie etichette rinominate, senza cancellare l'oggetto.
        old_catalog = previous_catalog or labels
        for label_id in old_labels:
            old_link = label_link(self.root, label_id, old_catalog, msg_id)
            new_link = label_link(self.root, label_id, labels, msg_id)
            if old_link and (label_id not in ids or old_link != new_link):
                if old_link.exists() and not old_link.is_symlink():
                    old_link.unlink()
        metadata = {
            'schema': 1, 'id': msg_id, 'thread_id': msg.get('threadId', ''),
            'internal_ms': int(msg['internalDate']), 'size': len(raw),
            'sha256': newsha, 'label_ids': ids,
            'label_names': [labels[x]['name'] for x in ids]
        }
        write_atomic(self.meta_path(msg_id), json.dumps(metadata, ensure_ascii=False, indent=2).encode(), base=self.root)
        if not self.verified({'gmail_id': msg_id, 'sha256': newsha, 'byte_size': len(raw),
                              'labels_json': json.dumps(ids)}, labels):
            raise ArchiveError('Verifica finale oggetto/metadati/hardlink fallita')
        return newsha, len(raw)

    def relabel(self, row: sqlite3.Row, labels_new: list[str], catalog: dict, previous_catalog: dict | None = None) -> None:
        """Aggiorno solo viste e sidecar senza alterare l'EML immutabile."""
        self.check()
        obj = self.object_path(row['gmail_id'])
        if not self.verified(row):
            raise ArchiveError('Copia locale corrotta: serve un nuovo fetch RAW')
        old_ids = json.loads(row['labels_json'])
        old_cat = previous_catalog or catalog
        for lid in labels_new:
            link = label_link(self.root, lid, catalog, row['gmail_id'])
            if link is None:
                raise ArchiveError(f'Etichetta sconosciuta: {lid}')
            ensure_safe_dir(self.root, link.parent)
            if link.is_symlink():
                raise ArchiveError('Symlink nelle etichette')
            if not link.exists():
                os.link(obj, link)
            elif not os.path.samefile(obj, link):
                raise ArchiveError('Collisione vista etichetta')
        for lid in old_ids:
            previous_link = label_link(self.root, lid, old_cat, row['gmail_id'])
            current_link = label_link(self.root, lid, catalog, row['gmail_id'])
            if previous_link and (lid not in labels_new or previous_link != current_link):
                if previous_link.exists() and os.path.samefile(obj, previous_link):
                    previous_link.unlink()
        meta = json.loads(self.meta_path(row['gmail_id']).read_text(encoding='utf-8'))
        meta['label_ids'] = sorted(set(labels_new))
        meta['label_names'] = [catalog[x]['name'] for x in sorted(set(labels_new))]
        write_atomic(self.meta_path(row['gmail_id']), json.dumps(meta, ensure_ascii=False, indent=2).encode(), base=self.root)

    def delete_local(self, row: sqlite3.Row | dict) -> int:
        """Elimino soltanto la copia locale e tutti i suoi hardlink dentro l'archivio."""
        require_local_mutation(self.cfg, str(row['gmail_id']))
        self.check()
        if int(row['local_deleted']):
            return 0
        obj = self.object_path(str(row['gmail_id']))
        meta = self.meta_path(str(row['gmail_id']))
        if not self.verified(row):
            raise ArchiveError('Integrità locale non verificata: cancellazione bloccata')
        st = os.lstat(obj)
        if not stat.S_ISREG(st.st_mode):
            raise ArchiveError('Oggetto EML non regolare')
        matches: list[Path] = []
        # Cerco hardlink soltanto nelle viste gestite dall'app. Non attraverso directory del NAS
        # come @Recently-Snapshot, .qsync o altri alberi non appartenenti all'archivio logico.
        for managed_root in (self.root / 'labels', self.root / 'system', self.root / 'all-mail'):
            if not managed_root.exists():
                continue
            if managed_root.is_symlink() or not managed_root.is_dir():
                raise ArchiveError('Vista archivio non valida o symlink')
            for current, dirs, files in os.walk(managed_root, topdown=True, followlinks=False):
                current_path = Path(current)
                dirs[:] = [name for name in dirs if not (current_path / name).is_symlink()]
                for name in files:
                    candidate = current_path / name
                    if candidate.is_symlink():
                        continue
                    try:
                        cst = os.lstat(candidate)
                    except FileNotFoundError:
                        continue
                    if stat.S_ISREG(cst.st_mode) and cst.st_dev == st.st_dev and cst.st_ino == st.st_ino:
                        matches.append(candidate)
        if st.st_nlink != len(matches) + 1:
            raise ArchiveError('Hardlink non gestiti: cancellazione bloccata')
        for candidate in matches:
            candidate.unlink()
        current = os.lstat(obj)
        if current.st_nlink != 1:
            raise ArchiveError(f'Hardlink residui fuori dalle viste gestite: {current.st_nlink - 1}')
        obj.unlink()
        meta.unlink()
        return len(matches) + 1

    def prune_empty_label_dirs(self) -> int:
        """Rimuovo soltanto directory vuote nelle viste labels/system, senza seguire symlink."""
        self.check()
        removed = 0
        for base in (self.root / 'labels', self.root / 'system'):
            if not base.exists():
                continue
            if base.is_symlink() or not base.is_dir():
                raise ArchiveError('Radice viste etichetta non valida')
            for current, _dirs, _files in os.walk(base, topdown=False, followlinks=False):
                path = Path(current)
                if path == base or path.is_symlink():
                    continue
                try:
                    if not any(path.iterdir()):
                        path.rmdir()
                        removed += 1
                except (FileNotFoundError, OSError):
                    continue
        return removed


class GmailAPI:
    """Client HTTP OAuth con rate-limit backoff e identity check dell'account."""
    def __init__(self, cfg: Config):
        if Credentials is None:
            raise ArchiveError('Librerie Google OAuth non installate')
        # Serialize token read/refresh with GUI reauthorization in managed instances.
        guard = contextlib.nullcontext()
        if cfg.storage is not None:
            @contextlib.contextmanager
            def token_lock():
                with (cfg.db_path.parent/'oauth-token.lock').open('a+') as handle:
                    fcntl.flock(handle,fcntl.LOCK_EX)
                    yield
            guard = token_lock()
        with guard:
            # A request may have read the config before a credential rotation.
            # Resolve the current generation only after taking the token lock.
            if cfg.storage is not None and cfg.config_source is not None:
                cfg = load_config(cfg.config_source)
            if cfg.restore_pending:
                raise ArchiveError('Reauthorize the restored Google account first')
            if not cfg.oauth_token.is_file():
                raise ArchiveError('Token OAuth assente')
            creds = Credentials.from_authorized_user_file(str(cfg.oauth_token), scopes=[GMAIL_SCOPE])
            if not creds.valid:
                try:
                    creds.refresh(Request())
                except Exception as e:
                    raise ArchiveError(f'Autenticazione OAuth non valida: {e.__class__.__name__}') from e
                write_atomic(cfg.oauth_token, creds.to_json().encode(), mode=0o600)
        self.session = AuthorizedSession(creds)

    def req(self, method: str, suffix: str, **kwargs) -> dict:
        last_error = None
        for attempt in range(6):
            try:
                response = self.session.request(method, GMAIL_BASE + suffix, timeout=(15, 90), **kwargs)
                if response.status_code == 404:
                    raise GmailMissing('Gmail HTTP 404')
                if response.ok:
                    return response.json()
                should_retry = response.status_code in (429, 500, 502, 503, 504)
                if response.status_code == 403:
                    should_retry = any(k in response.text for k in ('rateLimitExceeded', 'userRateLimitExceeded'))
                if not should_retry:
                    raise ArchiveError(f'Gmail HTTP {response.status_code}')
                last_error = f'Gmail HTTP {response.status_code}'
            except GmailMissing:
                raise
            except ArchiveError:
                raise
            except Exception as e:
                last_error = f'Errore trasporto Gmail: {e.__class__.__name__}'
            if attempt < 5:
                time.sleep(min(2 ** attempt + random.random(), 32))
        raise ArchiveError(str(last_error or 'Gmail API non raggiungibile'))

    def profile(self) -> dict:
        return self.req('GET', '/profile')

    def labels(self) -> dict:
        rows = self.req('GET', '/labels').get('labels', [])
        return {v['id']: {'name': v['name'], 'type': v.get('type', 'user')} for v in rows}

    def list_ids(self) -> Iterator[str]:
        token = None
        seen_tokens = set()
        while True:
            params = {'maxResults': 500, 'includeSpamTrash': 'true'}
            if token:
                params['pageToken'] = token
            response = self.req('GET', '/messages', params=params)
            if not isinstance(response,dict):
                raise ArchiveError('Invalid Gmail inventory response')
            messages = response.get('messages', [])
            if (not isinstance(messages, list) or
                    ('messages' not in response and response.get('resultSizeEstimate') != 0)):
                raise ArchiveError('Incomplete Gmail message inventory response')
            for message in messages:
                msg_id = message.get('id') if isinstance(message, dict) else None
                if not isinstance(msg_id, str) or not ID_RE.fullmatch(msg_id):
                    raise ArchiveError('Invalid Gmail inventory ID')
                yield msg_id
            token = response.get('nextPageToken')
            if token is not None and not isinstance(token, str):
                raise ArchiveError('Invalid Gmail inventory page token')
            if not token:
                break
            if token in seen_tokens:
                raise ArchiveError('Gmail repeated a message-list page token')
            seen_tokens.add(token)

    def changes(self, cursor: str) -> tuple[set[str], set[str], str]:
        token = None
        changed, deleted = set(), set()
        history_id = cursor
        seen_tokens = set()
        gmail_history_number(cursor)
        while True:
            params = {'startHistoryId': cursor, 'maxResults': 500}
            if token:
                params['pageToken'] = token
            response = self.req('GET', '/history', params=params)
            if not isinstance(response,dict):
                raise ArchiveError('Invalid Gmail history response')
            new_history = response.get('historyId')
            if gmail_history_number(new_history) < gmail_history_number(history_id):
                raise ArchiveError('Gmail history boundary moved backwards')
            history_id = new_history
            history=response.get('history',[])
            if not isinstance(history,list):
                raise ArchiveError('Invalid Gmail history records')
            for h in history:
                if not isinstance(h,dict):
                    raise ArchiveError('Invalid Gmail history record')
                for key in ('messagesAdded','labelsAdded','labelsRemoved','messagesDeleted'):
                    entries=h.get(key,[])
                    if not isinstance(entries,list):
                        raise ArchiveError('Invalid Gmail history entries')
                    for entry in entries:
                        message=entry.get('message') if isinstance(entry,dict) else None
                        msg_id=message.get('id') if isinstance(message,dict) else None
                        if not isinstance(msg_id,str) or not ID_RE.fullmatch(msg_id):
                            raise ArchiveError('Invalid Gmail history message ID')
                        (deleted if key=='messagesDeleted' else changed).add(msg_id)
            token = response.get('nextPageToken')
            if token is not None and not isinstance(token, str):
                raise ArchiveError('Invalid Gmail history page token')
            if not token:
                break
            if token in seen_tokens:
                raise ArchiveError('Gmail repeated a history page token')
            seen_tokens.add(token)
        return changed - deleted, deleted, history_id

    def get(self, msg_id: str, fmt: str = 'raw') -> dict:
        if not ID_RE.fullmatch(msg_id):
            raise ArchiveError('ID Gmail non valido')
        return self.req('GET', f'/messages/{msg_id}', params={'format': fmt})

    def trash(self, msg_id: str) -> dict:
        if not ID_RE.fullmatch(msg_id):
            raise ArchiveError('ID Gmail non valido')
        return self.req('POST', f'/messages/{msg_id}/trash')

    def untrash(self, msg_id: str) -> dict:
        if not ID_RE.fullmatch(msg_id):
            raise ArchiveError('ID Gmail non valido')
        return self.req('POST', f'/messages/{msg_id}/untrash')

    def modify_labels(self, msg_id: str, add_labels: list[str] | tuple[str, ...]) -> dict:
        if not ID_RE.fullmatch(msg_id):
            raise ArchiveError('ID Gmail non valido')
        labels = [str(v) for v in dict.fromkeys(add_labels) if ID_RE.fullmatch(str(v))]
        if not labels:
            return self.get(msg_id, 'metadata')
        return self.req('POST', f'/messages/{msg_id}/modify', json={'addLabelIds': labels})

    def insert_raw(self, raw: bytes) -> dict:
        if not raw or len(raw) > 150 * 1024 * 1024:
            raise ArchiveError('EML locale non valido o superiore a 150 MB')
        url = 'https://gmail.googleapis.com/upload/gmail/v1/users/me/messages'
        params = {'uploadType': 'media', 'internalDateSource': 'dateHeader'}
        try:
            # AuthorizedSession normally refreshes and replays a request on 401.
            # INSERT is non-idempotent: prohibit replay and redirects explicitly.
            with AuthorizedSession(self.session.credentials,max_refresh_attempts=0) as one_shot:
                response = one_shot.request('POST',url,params=params,data=raw,
                    headers={'Content-Type':'message/rfc822'},timeout=(15,120),allow_redirects=False)
            if not 200 <= response.status_code < 300:
                raise ArchiveError(f'Gmail INSERT returned HTTP {response.status_code}; no automatic retry')
            doc = response.json()
            if not ID_RE.fullmatch(str(doc.get('id',''))):
                raise ArchiveError('Gmail INSERT returned no valid ID')
            return doc
        except ArchiveError:
            raise
        except Exception as e:
            raise ArchiveError('Gmail INSERT outcome unknown; manual reconciliation required') from None



RESTORE_INVENTORY_LIMIT = 100000
RESTORE_INVENTORY_SECONDS = 90


def gmail_restore_presence(api, account, candidates, *, history_cursor=''):
    """Conservative, read-only remote presence attestation shared by UI/worker.

    HTTP 404 is provisional. Confirm absence with explicit removal history or
    a bounded complete inventory including Spam and Trash plus live history.
    An incomplete/ambiguous observation can never authorize INSERT.
    """
    ids = tuple(dict.fromkeys(candidates))
    if not ids or any(not isinstance(i,str) or not ID_RE.fullmatch(i) for i in ids):
        raise ArchiveError('Invalid Gmail restore identity')
    def present(candidate, doc=None):
        if doc is not None and doc.get('id')!=candidate:
            raise ArchiveError('Gmail returned a different message ID')
        return {'state':'present','gmail_id':candidate,
                'trashed':bool(doc and 'TRASH' in doc.get('labelIds',[]))}
    def read_known_ids():
        for candidate in ids:
            try:doc=api.get(candidate,'metadata')
            except GmailMissing:continue
            return present(candidate,doc)
        return None
    try:
        profile=api.profile()
        if profile.get('emailAddress','').lower()!=account.lower():
            raise ArchiveError('Gmail OAuth account mismatch')
        baseline=profile['historyId']
        boundary=gmail_history_number(baseline)
        result=read_known_ids()
        if result:return result
        for delay in SYNC_404_RETRY_DELAYS:
            time.sleep(delay)
            result=read_known_ids()
            if result:return result
        known=set(ids)
        if history_cursor:
            try:
                if gmail_history_number(history_cursor)<=boundary:
                    changed,deleted,end=read_gmail_history(api,history_cursor,minimum_end=boundary)
                    if known<=deleted:
                        return read_known_ids() or {'state':'missing'}
            except GmailMissing:
                # The older cursor may have expired. A fresh complete inventory
                # is acceptable only if its own history boundary can be checked.
                pass
        start=time.monotonic()
        for count,candidate in enumerate(api.list_ids(),1):
            if candidate in known:return present(candidate)
            if count>RESTORE_INVENTORY_LIMIT or time.monotonic()-start>RESTORE_INVENTORY_SECONDS:
                raise ArchiveError('Gmail presence inventory exceeded its budget')
        if time.monotonic()-start>RESTORE_INVENTORY_SECONDS:
            raise ArchiveError('Gmail presence inventory exceeded its budget')
        changed,deleted,end=read_gmail_history(api,baseline,minimum_end=boundary)
        if known.intersection(changed):
            raise ArchiveError('Gmail presence changed during inventory')
        return read_known_ids() or {'state':'missing'}
    except (ArchiveError,OSError,ValueError,TypeError,KeyError):
        return {'state':'unknown'}


def extract_raw(doc: dict) -> bytes:
    raw = doc.get('raw')
    if not isinstance(raw, str) or not raw:
        raise ArchiveError('Payload RAW Gmail assente')
    try:
        return base64.urlsafe_b64decode(raw + ('=' * (-len(raw) % 4)))
    except (ValueError, base64.binascii.Error) as e:
        raise ArchiveError('EML base64url non valido') from e


def headers_of(raw: bytes) -> tuple[str, str]:
    try:
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw, headersonly=True)
        subject = str(message.get('Subject', ''))
        sender = str(message.get('From', ''))
        return subject.replace('\r', ' ').replace('\n', ' ')[:250], sender.replace('\r', ' ').replace('\n', ' ')[:250]
    except (ValueError, UnicodeError):
        return '', ''


def sync_get(api: GmailAPI, msg_id: str, fmt: str) -> dict:
    try:
        return api.get(msg_id, fmt)
    except GmailMissing:
        raise SyncReadMissing(fmt) from None


def process_message(db: sqlite3.Connection, cfg: Config, store: Storage, api: GmailAPI,
                    catalog: dict, run_id: int, msg_id: str, previous_catalog: dict | None = None,
                    disabled_labels: set[str] | None = None, rules=()) -> None:
    from . import archive_journal as journal
    if cfg.storage is not None:journal.require_clear(db)
    old = db.execute('SELECT * FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
    doc = sync_get(api, msg_id, 'metadata')
    if doc.get('id') != msg_id:
        raise ArchiveError('Gmail returned a different message ID')
    label_ids = sorted(set(doc.get('labelIds', [])))
    ms = int(doc['internalDate'])
    if ms <= 0:
        raise ArchiveError('internalDate Gmail non valida')
    # Retention-protected EMLs stay archived even after label exclusions.
    protected = old is not None and old['retention_protected_at'] is not None
    selected = protected or labels_selected(label_ids, disabled_labels or set())

    # Se l'utente ha eliminato volontariamente la copia locale, conservo la tombstone.
    # Continuo pero' a censire la presenza remota senza riscaricare il RAW.
    if old and int(old['local_deleted']) == 1:
        trash_stamp = now() if 'TRASH' in label_ids else None
        db.execute('''
            UPDATE messages SET thread_id=?,internal_ms=?,labels_json=?,last_seen_at=?,last_seen_run=?,
              remote_present=1,sync_excluded=?,trashed_at=? WHERE gmail_id=?
        ''', (str(doc.get('threadId', '')), ms, json.dumps(label_ids), now(), run_id, 0 if selected else 1, trash_stamp, msg_id))
        db.commit()
        increment(db, run_id, examined=1)
        return

    # Una label disabilitata è un deny esplicito. In 1.2.0 rimuovo anche la copia
    # locale già archiviata, senza tombstone: riabilitando la label un FULL può
    # ricreare l'EML. Gmail non viene mai modificato da questa policy.
    if not selected:
        if old and cfg.storage is not None and int(old['local_deleted']) == 0 and not int(old['sync_excluded']):
            if not store.verified(old):
                raise ArchiveError('Existing archive copy cannot be verified')
            db.execute('UPDATE messages SET last_seen_at=?,last_seen_run=?,remote_present=1,trashed_at=? WHERE gmail_id=?',
                       (now(),run_id,now() if 'TRASH' in label_ids else None,msg_id))
            db.commit()
            event(db,run_id,'INFO','POLICY_KEEP','Existing archived copy retained; label filter applies to future downloads',msg_id)
            increment(db,run_id,examined=1,verified=1)
            return
        if old:
            if int(old['local_deleted']) == 0 and int(old['sync_excluded']) == 0:
                store.delete_local(old)
            trash_stamp = now() if 'TRASH' in label_ids else None
            db.execute('''
                UPDATE messages SET thread_id=?,internal_ms=?,labels_json=?,last_seen_at=?,last_seen_run=?,
                  remote_present=1,sync_excluded=1,trashed_at=? WHERE gmail_id=?
            ''', (str(doc.get('threadId', '')), ms, json.dumps(label_ids), now(), run_id, trash_stamp, msg_id))
            db.commit()
        increment(db, run_id, examined=1)
        return

    # Content exclusions only govern future acquisition. Existing copies and
    # protection markers remain untouched; an orphan is never silently ignored.
    from . import exclusions as content_rules
    filtering=bool(rules and old is None)
    if filtering:
        try:
            if content_rules.matching_rules(rules,content_rules.metadata_fields(doc)):
                if store.presence(msg_id)==(False,False):
                    content_rules.record_exclusion(db,msg_id,rules)
                    increment(db,run_id,examined=1)
                    event(db,run_id,'INFO','RULE_EXCLUDED','Message excluded from acquisition by account rules',msg_id)
                    return
        except content_rules.Incomplete:
            filtering=False
            event(db,run_id,'WARNING','RULE_INCOMPLETE','Rule evaluation incomplete; message will be archived',msg_id)
    # I messaggi normali Gmail sono immutabili, ma le bozze possono cambiare contenuto.
    use_raw = old is None or (old and 'DRAFT' in json.loads(old['labels_json']))
    if old and not use_raw:
        if not store.verified(old):
            use_raw = True
    if use_raw:
        doc = sync_get(api, msg_id, 'raw')
        if doc.get('id') != msg_id:
            raise ArchiveError('Gmail returned a different RAW message ID')
        raw = extract_raw(doc)
        if filtering:
            try:
                if content_rules.matches_raw(rules,raw) and store.presence(msg_id)==(False,False):
                    content_rules.record_exclusion(db,msg_id,rules)
                    increment(db,run_id,examined=1)
                    event(db,run_id,'INFO','RULE_EXCLUDED','Message excluded from acquisition by account rules',msg_id)
                    return
            except content_rules.Incomplete:
                event(db,run_id,'WARNING','RULE_INCOMPLETE','Rule evaluation incomplete; message will be archived',msg_id)
        sha,size=hashlib.sha256(raw).hexdigest(),len(raw)
        subject,sender=headers_of(raw)
    else:
        assert old is not None
        sha,size,subject,sender=old['sha256'],old['byte_size'],old['subject'],old['sender']
    label_ids=sorted(set(doc.get('labelIds',[])))
    oldids=sorted(json.loads(old['labels_json'])) if old else []
    relabel=not use_raw and (label_ids!=oldids or previous_catalog!=catalog)
    trash_stamp=now() if 'TRASH' in label_ids else None
    pretrash=old['pretrash_labels_json'] if old and 'pretrash_labels_json' in old.keys() else None
    if old and 'TRASH' in label_ids and 'TRASH' not in oldids:pretrash=old['labels_json']
    if 'TRASH' not in label_ids:pretrash=None
    intended={'gmail_id':msg_id,'thread_id':str(doc.get('threadId','')),'internal_ms':ms,
              'byte_size':size,'sha256':sha,'labels_json':json.dumps(label_ids),
              'subject':subject,'sender':sender,
              'relpath':str(store.object_path(msg_id).relative_to(store.root)),
              'archived_at':old['archived_at'] if old else now(),'verified_at':now(),
              'last_seen_at':now(),'last_seen_run':run_id,'remote_present':1,
              'trashed_at':trash_stamp,'local_deleted':0,'local_deleted_at':None,
              'sync_excluded':0,'pretrash_labels_json':pretrash}
    if use_raw:
        if cfg.storage is not None:
            journal.begin(db,store,msg_id,'save',intended,
                          metadata=store.intended_metadata(doc,raw,catalog))
        actual=store.save(doc,raw,catalog,old,previous_catalog)
        if actual!=(sha,size):raise ArchiveError('Archive save identity changed')
        increment(db,run_id,downloaded=1,bytes_written=size,verified=1)
        event(db,run_id,'INFO','DOWNLOAD',f'EML {size} byte SHA-256 {sha[:16]}',msg_id)
    else:
        if relabel:
            if cfg.storage is not None:
                journal.begin(db,store,msg_id,'relabel',intended,
                              metadata=store.intended_relabel(old,label_ids,catalog))
            store.relabel(old,label_ids,catalog,previous_catalog)
            increment(db,run_id,updated=1)
            event(db,run_id,'INFO','LABEL_UPDATE',f'{len(oldids)} -> {len(label_ids)} etichette',msg_id)
        increment(db,run_id,verified=1)
    journal.write_catalog(db,intended)
    if cfg.storage is not None:journal.finish(db,msg_id)
    db.execute('DELETE FROM state WHERE key=?',('rule_excluded:'+msg_id,))
    db.commit()
    increment(db,run_id,examined=1)


def set_label_enabled(cfg: Config, label_id: str, enabled: bool) -> None:
    """Cambio una policy label solo quando non esistono sync/audit concorrenti."""
    init_db(cfg)
    lock = cfg.db_path.parent / 'gmail-sync.lock'
    with lock.open('a+') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ArchiveError('Sync o audit in corso: modifica etichette bloccata') from e
        if cfg.storage is not None and cfg.config_source is not None:
            cfg = load_config(cfg.config_source)
        with contextlib.closing(connection(cfg)) as db:
            row = db.execute('SELECT label_id FROM label_prefs WHERE label_id=?', (label_id,)).fetchone()
            if row is None:
                raise ArchiveError('Etichetta Gmail non presente nel catalogo')
            db.execute('UPDATE label_prefs SET enabled=?,updated_at=? WHERE label_id=?',
                       (1 if enabled else 0, now(), label_id))
            set_state(db, 'labels_policy_dirty', 1)
            db.commit()


def delete_verified_copy(db,cfg,store,row):
    from . import archive_journal as journal
    stamp=now()
    if cfg.storage is not None:
        journal.begin(db,store,row['gmail_id'],'delete',
                      {'local_deleted':1,'local_deleted_at':stamp},mode='patch')
    removed=store.delete_local(row)
    db.execute('UPDATE messages SET local_deleted=1,local_deleted_at=? WHERE gmail_id=?',(stamp,row['gmail_id']))
    if cfg.storage is not None:journal.finish(db,row['gmail_id'])
    db.commit()
    return removed


def delete_local_message(cfg: Config, msg_id: str) -> int:
    """Elimino la copia locale senza effettuare alcuna chiamata Gmail."""
    init_db(cfg)
    lock = cfg.db_path.parent / 'gmail-sync.lock'
    with lock.open('a+') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ArchiveError('Sync o audit in corso: cancellazione locale bloccata') from e
        if cfg.storage is not None and cfg.config_source is not None:
            cfg = load_config(cfg.config_source)
        with contextlib.closing(connection(cfg)) as db:
            row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
            if row is None:
                raise ArchiveError('Messaggio non presente nel catalogo locale')
            if row['retention_protected_at'] is not None:
                raise ArchiveError('Copia protetta dalla pulizia Gmail: eliminazione vietata')
            if int(row['local_deleted']) == 1:
                return 0
            store=Storage(cfg)
            removed=delete_verified_copy(db,cfg,store,row)
            publish_health(db, cfg)
            return removed


def delete_local_messages(cfg: Config, msg_ids: list[str] | tuple[str, ...]) -> tuple[int, int]:
    # Elimino in batch copie locali selezionate; ogni successo crea una tombstone.
    ids = list(dict.fromkeys(str(v) for v in msg_ids))
    if not ids or len(ids) > 100 or any(not ID_RE.fullmatch(v) for v in ids):
        raise ArchiveError('Batch locale non valido: selezionare da 1 a 100 messaggi')
    init_db(cfg)
    lock = cfg.db_path.parent / 'gmail-sync.lock'
    with lock.open('a+') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ArchiveError('Sync o audit in corso: cancellazione batch bloccata') from e
        if cfg.storage is not None and cfg.config_source is not None:
            cfg = load_config(cfg.config_source)
        with contextlib.closing(connection(cfg)) as db:
            placeholders = ','.join('?' for _ in ids)
            rows = db.execute(f'SELECT * FROM messages WHERE gmail_id IN ({placeholders})', ids).fetchall()
            by_id = {str(row['gmail_id']): row for row in rows}
            missing = [msg_id for msg_id in ids if msg_id not in by_id]
            if missing:
                raise ArchiveError('Uno o più messaggi non sono presenti nel catalogo locale')
            blocked = [msg_id for msg_id in ids if int(by_id[msg_id]['local_deleted']) != 0 or int(by_id[msg_id]['sync_excluded']) != 0]
            if blocked:
                raise ArchiveError('Il batch contiene messaggi non archiviati localmente')
            if any(row['retention_protected_at'] is not None for row in rows):
                raise ArchiveError('Il batch contiene copie protette dalla pulizia Gmail')
            store = Storage(cfg)
            store.check()
            for msg_id in ids:
                if not store.verified(by_id[msg_id]):
                    raise ArchiveError(f'Integrità locale non verificata: {msg_id}')
            removed_files = 0
            deleted_messages = 0
            for msg_id in ids:
                row = by_id[msg_id]
                removed_files += delete_verified_copy(db,cfg,store,row)
                deleted_messages += 1
            publish_health(db, cfg)
            return deleted_messages, removed_files


def purge_disabled_label(cfg: Config, label_id: str) -> int:
    # Rimuovo copie locali coperte da una label OFF senza creare tombstone.
    # Includo sync_excluded=1 per riconciliare i residui creati dalla 1.1.0.
    if not ID_RE.fullmatch(label_id):
        raise ArchiveError('ID etichetta non valido')
    if cfg.storage is not None:
        # Portable development build: filtering is non-destructive. Explicit deletion only.
        return 0
    init_db(cfg)
    lock = cfg.db_path.parent / 'gmail-sync.lock'
    with lock.open('a+') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ArchiveError('Sync o audit in corso: cleanup etichetta bloccato') from e
        with contextlib.closing(connection(cfg)) as db:
            pref = db.execute('SELECT enabled FROM label_prefs WHERE label_id=?', (label_id,)).fetchone()
            if pref is None:
                raise ArchiveError('Etichetta Gmail non presente nel catalogo')
            if bool(pref['enabled']):
                return 0
            rows = db.execute('''
                SELECT m.* FROM messages m
                WHERE m.local_deleted=0 AND m.retention_protected_at IS NULL
                  AND EXISTS (SELECT 1 FROM json_each(m.labels_json) WHERE value=?)
                ORDER BY m.gmail_id
            ''', (label_id,)).fetchall()
            store = Storage(cfg)
            store.check()
            removable: list[sqlite3.Row] = []
            for row in rows:
                obj = store.object_path(str(row['gmail_id']))
                meta = store.meta_path(str(row['gmail_id']))
                if obj.is_symlink() or meta.is_symlink():
                    raise ArchiveError(f'Symlink inatteso nel cleanup: {row["gmail_id"]}')
                if obj.exists():
                    if not obj.is_file() or not store.verified(row):
                        raise ArchiveError(f'Integrità locale non verificata: {row["gmail_id"]}')
                    removable.append(row)
                elif meta.exists():
                    raise ArchiveError(f'Oggetto EML assente ma metadata presente: {row["gmail_id"]}')

            removed_messages = 0
            for row in removable:
                store.delete_local(row)
                removed_messages += 1

            if rows:
                db.executemany('UPDATE messages SET sync_excluded=1 WHERE gmail_id=?',
                               ((row['gmail_id'],) for row in rows))
                db.commit()
            store.prune_empty_label_dirs()
            publish_health(db, cfg)
            return removed_messages


def request_local_restore(cfg: Config, msg_id: str) -> None:
    """Marco una tombstone per il ripristino: il prossimo sync viene forzato FULL."""
    init_db(cfg)
    lock = cfg.db_path.parent / 'gmail-sync.lock'
    with lock.open('a+') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ArchiveError('Sync o audit in corso: ripristino locale bloccato') from e
        if cfg.storage is not None and cfg.config_source is not None:
            cfg = load_config(cfg.config_source)
        with contextlib.closing(connection(cfg)) as db:
            if cfg.storage is not None:
                from . import archive_journal as journal
                journal.require_clear(db)
            row = db.execute('SELECT local_deleted FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
            if row is None:
                raise ArchiveError('Messaggio non presente nel catalogo locale')
            if int(row['local_deleted']) == 0:
                return
            db.execute('UPDATE messages SET local_deleted=2 WHERE gmail_id=?', (msg_id,))
            set_state(db, 'labels_policy_dirty', 1)
            db.commit()
            publish_health(db, cfg)



def _restore_label_ids(row: sqlite3.Row, catalog: dict) -> list[str]:
    """Ripristino etichette utente e stati Gmail applicabili senza ricreare TRASH/SPAM/DRAFT."""
    source = row['pretrash_labels_json'] if 'pretrash_labels_json' in row.keys() and row['pretrash_labels_json'] else row['labels_json']
    try:
        original = [str(v) for v in json.loads(source or '[]')]
    except (TypeError, ValueError, json.JSONDecodeError):
        original = []
    safe_system = {'INBOX', 'UNREAD', 'STARRED', 'IMPORTANT'}
    result = []
    for label_id in original:
        item = catalog.get(label_id)
        if not item:
            continue
        if item.get('type') == 'user' or label_id in safe_system:
            result.append(label_id)
    return list(dict.fromkeys(result))


def restore_message_to_gmail(cfg: Config, source_msg_id: str, *, api_override=None) -> tuple[int, int]:
    """Ripristino Gmail da copia locale verificata, ammesso solo se il messaggio è assente da Gmail."""
    if not ID_RE.fullmatch(source_msg_id):
        raise ArchiveError('ID Gmail non valido')
    if cfg.restore_pending:
        raise ArchiveError('Reauthorize the restored Google account first')
    init_db(cfg)
    lock = cfg.db_path.parent / 'gmail-sync.lock'
    with lock.open('a+') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ArchiveError('Sync o audit in corso: ripristino Gmail bloccato') from e
        if cfg.storage is not None and cfg.config_source is not None:
            cfg = load_config(cfg.config_source)
        if cfg.restore_pending:
            raise ArchiveError('Reauthorize the restored Google account first')
        with contextlib.closing(connection(cfg)) as db, contextlib.ExitStack() as jobs:
            run_id = start_run(db, 'manual-web-restore', 'RESTORE')
            publish_health(db, cfg)
            try:
                if cfg.storage is not None:
                    from . import archive_journal as journal
                    journal.require_clear(db)
                row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (source_msg_id,)).fetchone()
                if row is None:
                    raise ArchiveError('Messaggio non presente nel catalogo locale')
                if int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
                    raise ArchiveError('Copia EML locale non disponibile per il ripristino')
                store = Storage(cfg)
                jobs.enter_context(store.job_scope())
                store.check()
                raw = store.read_verified(row)

                api = api_override or GmailAPI(cfg)
                profile = api.profile()
                if profile.get('emailAddress', '').lower() != cfg.account:
                    raise ArchiveError("L'account OAuth non corrisponde all'account configurato")
                catalog = api.labels()
                desired_labels = _restore_label_ids(row, catalog)

                candidates = [source_msg_id]
                candidates.extend(str(r['restored_gmail_id']) for r in db.execute(
                    'SELECT restored_gmail_id FROM gmail_restores WHERE source_gmail_id=? ORDER BY id DESC',
                    (source_msg_id,)).fetchall())
                candidates = list(dict.fromkeys(candidates))

                pending_key = 'restore_pending:' + source_msg_id
                if get_state(db,pending_key):
                    raise ArchiveError('Previous INSERT outcome unknown; manual reconciliation required')
                presence=gmail_restore_presence(api,cfg.account,candidates,
                                               history_cursor=get_state(db,'history_id'))
                if presence['state']=='present':
                    raise ArchiveError('Ripristino non consentito: il messaggio è ancora presente su Gmail')
                if presence['state']!='missing':
                    raise ArchiveError('Gmail absence not established; restore blocked')
                set_state(db,pending_key,now())
                db.commit()
                restored = api.insert_raw(raw)
                restored_id = str(restored['id'])
                if not ID_RE.fullmatch(restored_id) or restored_id in candidates:
                    raise ArchiveError('Gmail INSERT returned an unexpected ID; manual reconciliation required')
                db.execute("INSERT INTO gmail_restores(source_gmail_id,restored_gmail_id,restored_at,method,detail) VALUES(?,?,?,?,?)",
                           (source_msg_id,restored_id,now(),'INSERT','Inserted; verification pending'))
                db.execute('DELETE FROM state WHERE key=?',(pending_key,))
                db.commit()
                if desired_labels:
                    restored = api.modify_labels(restored_id, desired_labels)
                remote = api.get(restored_id, 'raw')
                if remote.get('id') != restored_id:
                    raise ArchiveError('Gmail returned a different restored ID')
                remote_hash = hashlib.sha256(extract_raw(remote)).hexdigest()
                same_sha = hmac.compare_digest(remote_hash, row['sha256'])
                detail = f'EML reinserito su Gmail come {restored_id}'
                if not same_sha:
                    detail += '; SHA-256 remoto differente dopo INSERT'
                db.execute('UPDATE gmail_restores SET detail=? WHERE source_gmail_id=? AND restored_gmail_id=?',
                           (detail,source_msg_id,restored_id))
                set_state(db, 'labels_policy_dirty', 1)
                db.commit()
                event(db, run_id, 'INFO' if same_sha else 'WARNING', 'GMAIL_RESTORE', detail, source_msg_id)
                finish_run(db, run_id, 'SUCCESS' if same_sha else 'SUCCESS_WARN', detail)
                publish_health(db, cfg)
                return 0, run_id
            except Exception as e:
                detail = f'{type(e).__name__}: {str(e)[:240]}'
                event(db, run_id, 'ERROR', 'GMAIL_RESTORE_FAILED', detail, source_msg_id)
                finish_run(db, run_id, 'FAILED', detail)
                publish_health(db, cfg)
                return 1, run_id


def reconcile_gmail_restore(cfg: Config, source_id: str, restored_id: str, *, api_override=None):
    """Resolve an uncertain INSERT only from a positively verified Gmail copy.

    Never issues INSERT, modifies Gmail, clears an unverified marker or changes
    any archive/protection. Caller coordinates the instance snapshot barrier.
    """
    if (cfg.storage is None or not ID_RE.fullmatch(source_id)
            or not ID_RE.fullmatch(restored_id) or source_id==restored_id):
        raise ArchiveError('Invalid managed restore reconciliation identity')
    from .setup import exclusive
    with exclusive(cfg.db_path.parent/'gmail-sync.lock'):
        if cfg.config_source is not None:cfg=load_config(cfg.config_source)
        if cfg.restore_pending:
            raise ArchiveError('Reauthorize the restored Google account first')
        with contextlib.closing(connection(cfg)) as db:
            key='restore_pending:'+source_id
            if not get_state(db,key):
                raise ArchiveError('No uncertain restore to reconcile')
            row=db.execute('SELECT * FROM messages WHERE gmail_id=?',(source_id,)).fetchone()
            if (row is None or row['local_deleted'] or row['sync_excluded']
                    or not Storage(cfg).verified(row,read_only=True)):
                raise ArchiveError('Verified local source required')
            if db.execute('SELECT 1 FROM gmail_restores WHERE restored_gmail_id=?',(restored_id,)).fetchone():
                raise ArchiveError('Gmail ID already associated with a restore')
            api=api_override or GmailAPI(cfg)
            if api.profile().get('emailAddress','').lower()!=cfg.account:
                raise ArchiveError('Gmail OAuth account mismatch')
            doc=api.get(restored_id,'raw')
            raw=extract_raw(doc)
            if (doc.get('id')!=restored_id or len(raw)!=row['byte_size']
                    or not hmac.compare_digest(hashlib.sha256(raw).hexdigest(),row['sha256'])):
                raise ArchiveError('Remote EML does not match the verified source')
            db.execute("INSERT INTO gmail_restores(source_gmail_id,restored_gmail_id,restored_at,method,detail) VALUES(?,?,?,?,?)",
                       (source_id,restored_id,now(),'INSERT','Manually reconciled; original SHA-256 verified'))
            db.execute('DELETE FROM state WHERE key=?',(key,))
            set_state(db,'labels_policy_dirty',1)
            db.commit()


def retention_armed(cfg: Config) -> bool:
    """Richiedo sia opt-in nella configurazione che autorizzazione offline esplicita."""
    try:
        gate = cfg.retention_gate
        if not cfg.enable_retention or gate.is_symlink():
            return False
        return gate.read_text(encoding='utf-8').strip() == f'ALLOW_VERIFIED_TRASH_FOR:{cfg.account}'
    except OSError:
        return False


def retention_exclusions(db, cfg, catalog):
    protected_ids = {k for k, v in catalog.items() if v['name'] in cfg.protected_labels}
    exclusions = {'TRASH', 'SPAM', 'DRAFT'} | protected_ids
    if cfg.storage is not None:
        exclusions |= disabled_label_ids(db)
    return sorted(exclusions)


def prune_old(db: sqlite3.Connection, cfg: Config, store: Storage, api: GmailAPI, catalog: dict, run_id: int) -> None:
    if cfg.storage is not None and cfg.enable_retention:
        raise ArchiveError('Legacy retention cannot be enabled on managed accounts')
    managed = cfg.storage is not None
    if managed and (type(cfg.cleanup_days) is not int or not 0 <= cfg.cleanup_days <= 36500):
        raise ArchiveError('Invalid Gmail cleanup age')
    if not managed and cfg.cleanup_days:
        raise ArchiveError('Managed cleanup requires a managed account')
    if not (cfg.cleanup_days if managed else cfg.enable_retention):
        event(db, run_id, 'INFO', 'RETENTION_OFF', 'Pulizia Gmail disattivata: nessuna modifica remota')
        return
    if unavailable_count(db):
        event(db, run_id, 'WARNING', 'RETENTION_WAIT', 'Cleanup blocked by unarchived unavailable Gmail messages')
        return
    if not managed and not retention_armed(cfg):
        raise ArchiveError('Retention configurata ma gate fisico non autorizzato')
    last_full = int(get_state(db, 'last_full', '0'))
    if last_full == 0 or now() - last_full > 8 * 86400:
        raise ArchiveError('Ultimo inventario completo oltre 8 giorni: retention bloccata')
    if managed and get_state(db,'cleanup_verification_days') != str(cfg.cleanup_days):
        event(db, run_id, 'WARNING', 'RETENTION_WAIT', 'Cleanup policy requires a new verification epoch')
        return
    if int(get_state(db, 'full_verified_cycles', '0')) < 2:
        event(db, run_id, 'WARNING', 'RETENTION_WAIT', 'Attendo 2 FULL scan completi prima di poter pulire Gmail')
        return
    cutoff = now() * 1000 - cfg.cleanup_days * 86400000 if managed else cutoff_ms()
    exclusions = retention_exclusions(db,cfg,catalog)
    placeholders = ','.join('?' for _ in exclusions)
    candidates = db.execute(f'''SELECT * FROM messages
        WHERE remote_present=1 AND trashed_at IS NULL AND local_deleted=0 AND sync_excluded=0 AND internal_ms < ?
        AND NOT EXISTS (SELECT 1 FROM json_each(messages.labels_json) WHERE value IN ({placeholders}))
        AND NOT EXISTS (SELECT 1 FROM gmail_restores r WHERE r.restored_gmail_id=messages.gmail_id)
        ORDER BY internal_ms ASC LIMIT ?''', (cutoff, *exclusions, cfg.max_trash_per_run)).fetchall()
    from . import exclusions as content_rules
    rules=content_rules.active(content_rules.read_rules(db))
    for row in candidates:
        msg_id = row['gmail_id']
        current_labels = set(json.loads(row['labels_json']))
        if current_labels & set(exclusions):
            continue
        store.check()
        if not store.verified(row, catalog):
            raise ArchiveError(f'Integrità locale NON verificata per {msg_id}: retention interrotta')
        # Reinterrogo Gmail in RAW immediatamente prima dello spostamento nel cestino.
        remote = api.get(msg_id, 'raw')
        remote_labels = set(remote.get('labelIds', []))
        if (remote.get('id') != msg_id or remote_labels != current_labels or
                int(remote['internalDate']) != row['internal_ms'] or
                int(remote['internalDate']) >= cutoff or remote_labels & set(exclusions)):
            event(db, run_id, 'WARNING', 'RETENTION_SKIP', 'Messaggio o etichette mutate da ultimo sync', msg_id)
            continue
        remote_raw=extract_raw(remote)
        remote_hash = hashlib.sha256(remote_raw).hexdigest()
        if not hmac.compare_digest(remote_hash, row['sha256']):
            raise ArchiveError(f'EML remoto cambiato, retention bloccata: {msg_id}')
        if rules:
            try:
                if content_rules.matches_raw(rules,remote_raw):
                    event(db,run_id,'INFO','RETENTION_SKIP','Account exclusion rule prevents Gmail cleanup',msg_id)
                    continue
            except content_rules.Incomplete:
                event(db,run_id,'WARNING','RETENTION_SKIP','Rule evaluation incomplete; Gmail cleanup skipped',msg_id)
                continue
        if not store.verified(row, catalog):
            raise ArchiveError(f'EML locale cambiato, retention bloccata: {msg_id}')
        # Commit irreversible local protection BEFORE any remote mutation.
        # A timeout/crash may leave the message protected but still on Gmail;
        # that conservative state is intentional. Never release the protection.
        if row['retention_protected_at'] is None:
            db.execute("""UPDATE messages SET retention_protected_at=?,retention_labels_json=?
                WHERE gmail_id=? AND retention_protected_at IS NULL""",
                       (now(), row['labels_json'], msg_id))
            db.commit()
            event(db, run_id, 'INFO', 'RETENTION_PROTECTED',
                  'Copia EML protetta permanentemente prima della pulizia Gmail', msg_id)
        if managed:
            from . import archive_journal as journal
            journal.require_clear(db)
        response = api.trash(msg_id)
        if response.get('id') != msg_id or 'TRASH' not in response.get('labelIds', []):
            raise ArchiveError(f'Gmail non conferma TRASH per {msg_id}')
        # Aggiorno le viste locali ma non modifico mai i byte dell'oggetto .eml.
        new_labels = sorted(set(response.get('labelIds', [])))
        stamp=now()
        if managed:
            row=db.execute('SELECT * FROM messages WHERE gmail_id=?',(msg_id,)).fetchone()
            journal.begin(db,store,msg_id,'relabel',
                          {'labels_json':json.dumps(new_labels),'trashed_at':stamp,'verified_at':stamp,
                           'pretrash_labels_json':row['labels_json']},mode='patch',
                          metadata=store.intended_relabel(row,new_labels,catalog))
        store.relabel(row,new_labels,catalog)
        db.execute('UPDATE messages SET labels_json=?,trashed_at=?,verified_at=?,pretrash_labels_json=? WHERE gmail_id=?',
                   (json.dumps(new_labels),stamp,stamp,row['labels_json'],msg_id))
        if managed:journal.finish(db,msg_id)
        db.commit()
        increment(db, run_id, trashed=1)
        event(db, run_id, 'INFO', 'TRASH', 'Verifica locale+remota SHA-256 OK; spostata nel Cestino', msg_id)


def do_sync(cfg: Config, *, origin: str = 'manual', api_override=None, force_full: bool = False) -> int:
    """Eseguo sync + eventuale retention. Un errore impedisce l'intero prune successivo."""
    if cfg.restore_pending:
        raise ArchiveError('Reauthorize the restored Google account first')
    init_db(cfg)
    lock = cfg.db_path.parent / 'gmail-sync.lock'
    with lock.open('a+') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ArchiveError('Un altro job Gmail è già in esecuzione') from e
        if cfg.storage is not None and cfg.config_source is not None:
            cfg = load_config(cfg.config_source)
        if cfg.restore_pending:
            raise ArchiveError('Reauthorize the restored Google account first')
        with contextlib.closing(connection(cfg)) as db:
            last_full = int(get_state(db, 'last_full', '0'))
            cursor = get_state(db, 'history_id', '')
            policy_dirty = get_state(db, 'labels_policy_dirty', '0') == '1'
            if cfg.storage is not None and get_state(db,'cleanup_verification_days') != str(cfg.cleanup_days):
                set_state(db,'cleanup_verification_days',cfg.cleanup_days)
                set_state(db,'full_verified_cycles',0)
                db.commit()
            cleanup_wait = bool(cfg.storage is not None and cfg.cleanup_days and
                                int(get_state(db,'full_verified_cycles','0')) < 2)
            full = force_full or policy_dirty or cleanup_wait or not cursor or not last_full or (now() - last_full > cfg.full_rescan_days * 86400)
            mode = 'FULL' if full else 'INCREMENTAL'
            run_id = start_run(db, origin, mode)
            publish_health(db, cfg)
            errors = 0
            jobs=contextlib.ExitStack()
            try:
                if cfg.storage is not None:
                    from . import archive_journal as journal
                    if journal.reconcile(db,cfg):
                        full = True
                        mode = 'FULL'
                        db.execute('UPDATE runs SET mode=? WHERE id=?',(mode,run_id))
                        db.commit()
                from . import exclusions as content_rules
                rules=content_rules.active(content_rules.read_rules(db))
                store = Storage(cfg)
                jobs.enter_context(store.job_scope())
                store.check()
                api = api_override or GmailAPI(cfg)
                profile = api.profile()
                if profile.get('emailAddress', '').lower() != cfg.account:
                    raise ArchiveError("L'account OAuth NON corrisponde all'account configurato")
                live_catalog = api.labels()
                refresh_label_preferences(db, live_catalog)
                disabled_labels = disabled_label_ids(db)
                prev_catalog = json.loads(get_state(db, 'labels_catalog', '{}'))
                previous_live = json.loads(get_state(db, 'labels_live_catalog', '{}'))
                # Conservo anche gli ID etichetta storici dei messaggi già rimossi da Gmail.
                catalog = {**prev_catalog, **live_catalog}
                # La rinomina di una label potrebbe non generare history per ogni mail.
                # Per questo ricostruisco tutte le viste quando cambia il catalogo live.
                if not full and previous_live != live_catalog:
                    full = True
                    mode = 'FULL'
                    db.execute('UPDATE runs SET mode=? WHERE id=?', (mode, run_id))
                    db.commit()
                if full:
                    baseline_history_id = profile['historyId']
                    gmail_history_number(baseline_history_id)
                    ids = api.list_ids()
                    deleted = set()
                    next_history = baseline_history_id
                else:
                    try:
                        changed, deleted, next_history = read_gmail_history(api,cursor)
                    except GmailMissing:
                        # Eseguo una ricognizione totale se l'history cursor e' scaduto.
                        full = True
                        mode = 'FULL'
                        db.execute('UPDATE runs SET mode=? WHERE id=?', (mode, run_id))
                        db.commit()
                        changed, deleted = set(), set()
                        next_history = profile['historyId']
                        gmail_history_number(next_history)
                        ids = api.list_ids()
                    else:
                        ids = iter(sorted(changed))
                event(db, run_id, 'INFO', 'START', f'{mode} - account autorizzato')
                last_heartbeat = time.monotonic()
                missing: dict[str, str] = {}

                def heartbeat():
                    nonlocal last_heartbeat
                    if time.monotonic() - last_heartbeat >= 60:
                        publish_health(db, cfg)
                        last_heartbeat = time.monotonic()

                def sync_one(msg_id: str):
                    nonlocal errors
                    if cfg.storage is not None:journal.require_clear(db)
                    try:
                        process_message(db, cfg, store, api, catalog, run_id, msg_id, prev_catalog, disabled_labels, rules)
                    except SyncReadMissing as exc:
                        if msg_id not in missing:
                            event(db, run_id, 'INFO', 'GMAIL_404_RETRY',
                                  f'Gmail HTTP 404 ({exc.fmt}); recupero da riprovare, rimozione non accertata', msg_id)
                        missing[msg_id] = exc.fmt
                    except Exception as exc:
                        if cfg.storage is not None and journal.pending(db):
                            raise ArchiveError('Archive write interrupted; reconciliation required') from None
                        missing.pop(msg_id, None)
                        errors += 1
                        increment(db, run_id, errors=1)
                        event(db, run_id, 'ERROR', 'SYNC_ERROR', f'{type(exc).__name__}: {str(exc)[:180]}', msg_id)
                    else:
                        # Only an actual verified archive closes an acquisition gap.
                        key='sync_unavailable:'+msg_id
                        if get_state(db,key):
                            recovered=db.execute('SELECT * FROM messages WHERE gmail_id=?',(msg_id,)).fetchone()
                            if recovered and not recovered['local_deleted'] and not recovered['sync_excluded'] and store.verified(recovered):
                                db.execute('DELETE FROM state WHERE key=?',(key,))
                                db.commit()
                                event(db,run_id,'INFO','GMAIL_UNAVAILABLE_RECOVERED','Previously unavailable message archived and verified',msg_id)
                        if missing.pop(msg_id, None) is not None:
                            event(db, run_id, 'INFO', 'GMAIL_404_RECOVERED',
                                  'Recupero riuscito dopo HTTP 404; messaggio sincronizzato', msg_id)
                    heartbeat()

                # Finish the normal reads first. A transient 404 should not stall
                # every successful message, and each retry starts at metadata.
                for msg_id in ids:
                    if msg_id in missing:
                        continue
                    sync_one(msg_id)
                    if errors + len(missing) >= 30:
                        # Bound a provider-wide failure without hiding pending IDs.
                        for missing_id, fmt in missing.items():
                            increment(db, run_id, errors=1)
                            event(db, run_id, 'WARNING', 'GMAIL_MISSING',
                                  f'Gmail HTTP 404 ({fmt}); limite di errori raggiunto, rimozione non accertata', missing_id)
                        raise ArchiveError('Raggiunto il limite di 30 errori o recuperi pendenti per run')
                for delay in SYNC_404_RETRY_DELAYS:
                    if not missing:
                        break
                    time.sleep(delay)
                    for msg_id in tuple(missing):
                        sync_one(msg_id)

                if missing:
                    # Confirm only explicit deletions AFTER the original history
                    # boundary. Never advance to the reconciliation response's
                    # newer cursor: its additions/label changes are unprocessed.
                    confirmed_deleted = set()
                    try:
                        _, confirmed_deleted, _ = read_gmail_history(api,next_history)
                    except (ArchiveError,OSError,ValueError,TypeError,KeyError):
                        event(db, run_id, 'WARNING', 'GMAIL_HISTORY_UNAVAILABLE',
                              'Cronologia non disponibile per confermare gli HTTP 404; nessuna rimozione dedotta')
                    # Only uncatalogued IDs with neither archive object can
                    # become a durable acquisition warning instead of wedging
                    # every future incremental. Reuse the conservative read-only
                    # presence proof; a lone 404 or incomplete list is insufficient.
                    absent_uncatalogued=set()
                    if cfg.storage is not None:
                        candidates=[]
                        for candidate in missing:
                            row=db.execute('SELECT 1 FROM messages WHERE gmail_id=?',(candidate,)).fetchone()
                            if row is None and store.presence(candidate)==(False,False):
                                candidates.append(candidate)
                        if candidates:
                            evidence=gmail_restore_presence(api,cfg.account,candidates,history_cursor=next_history)
                            if evidence['state']=='missing':
                                absent_uncatalogued=set(candidates)
                    for msg_id, fmt in missing.items():
                        row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
                        verified = (row is not None and int(row['local_deleted']) == 0
                                    and int(row['sync_excluded']) == 0
                                    and 'DRAFT' not in json.loads(row['labels_json'])
                                    and store.verified(row))
                        if row is None and msg_id in absent_uncatalogued and store.presence(msg_id)==(False,False):
                            key='sync_unavailable:'+msg_id
                            if not get_state(db,key):
                                set_state(db,key,now())
                            db.commit()
                            event(db,run_id,'WARNING','GMAIL_UNAVAILABLE','Gmail message unavailable; no archived copy. Acquisition gap recorded; cleanup blocked.',msg_id)
                        elif msg_id in confirmed_deleted and verified:
                            db.execute('UPDATE messages SET remote_present=0 WHERE gmail_id=?', (msg_id,))
                            db.commit()
                            increment(db, run_id, examined=1, verified=1)
                            event(db, run_id, 'INFO', 'REMOTE_REMOVED',
                                  'Rimozione confermata dalla cronologia Gmail; EML locale verificato e conservato', msg_id)
                        else:
                            errors += 1
                            increment(db, run_id, errors=1)
                            status = ('rimozione confermata dalla cronologia' if msg_id in confirmed_deleted
                                      else 'rimozione non accertata')
                            archive = ('EML locale verificato e conservato' if verified
                                       else 'copia locale attesa non verificata')
                            event(db, run_id, 'WARNING', 'GMAIL_MISSING',
                                  f'Gmail HTTP 404 persistente ({fmt}); {status}; {archive}', msg_id)
                        heartbeat()
                if errors:
                    raise ArchiveError(f'Sync parziale: {errors} errori; retention disabilitata per questo run')
                if full:
                    # NON elimino mai gli EML che sono spariti da Gmail.
                    db.execute('UPDATE messages SET remote_present=0 WHERE last_seen_run IS NOT ?', (run_id,))
                    set_state(db, 'last_full', now())
                    set_state(db, 'full_verified_cycles', int(get_state(db, 'full_verified_cycles', '0')) + 1)
                    set_state(db, 'labels_policy_dirty', 0)
                else:
                    for missing_id in deleted:
                        db.execute('UPDATE messages SET remote_present=0 WHERE gmail_id=?', (missing_id,))
                        event(db, run_id, 'INFO', 'REMOTE_REMOVED', 'Messaggio non più su Gmail: archivio mantenuto', missing_id)
                set_state(db, 'history_id', next_history)
                set_state(db, 'labels_catalog', json.dumps(catalog, ensure_ascii=False))
                set_state(db, 'labels_live_catalog', json.dumps(live_catalog, ensure_ascii=False))
                db.commit()
                # Retention entra solo dopo una sincronizzazione SENZA errori.
                prune_old(db, cfg, store, api, catalog, run_id)
                if unavailable_count(db):
                    finish_run(db, run_id, 'SUCCESS_WARN', 'Synchronization completed with recorded acquisition gaps; cleanup blocked')
                    event(db,run_id,'WARNING','END','Synchronization completed with recorded acquisition gaps; cleanup blocked')
                else:
                    set_state(db, 'last_success', now())
                    db.commit()
                    finish_run(db, run_id, 'SUCCESS', 'Sincronizzazione e controlli completati')
                    event(db, run_id, 'INFO', 'END', 'SUCCESS')
            except Exception as e:
                msg = f'{type(e).__name__}: {str(e)[:240]}'
                event(db, run_id, 'ERROR', 'RUN_FAILED', msg)
                finish_run(db, run_id, 'FAILED', msg)
            finally:
                jobs.close()
                prune_logs(db, cfg.archive_history_days)
                publish_health(db, cfg)
            status = db.execute('SELECT state FROM runs WHERE id=?', (run_id,)).fetchone()['state']
            return 0 if status in ('SUCCESS','SUCCESS_WARN') else 1



def verify_archive(cfg: Config, *, origin: str = 'manual-audit') -> int:
    """Verifico tutti gli EML presenti sul volume di archivio, senza accedere o modificare Gmail."""
    init_db(cfg)
    lock = cfg.db_path.parent / 'gmail-sync.lock'
    with lock.open('a+') as lock_file:
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as e:
            raise ArchiveError('Un altro job Gmail è già in esecuzione') from e
        if cfg.storage is not None and cfg.config_source is not None:
            cfg = load_config(cfg.config_source)
        with contextlib.closing(connection(cfg)) as db:
            run_id = start_run(db, origin, 'AUDIT')
            publish_health(db, cfg)
            errors = 0
            jobs=contextlib.ExitStack()
            try:
                if cfg.storage is not None:
                    from . import archive_journal as journal
                    journal.require_clear(db)
                store = Storage(cfg)
                jobs.enter_context(store.job_scope())
                store.check()
                catalog = json.loads(get_state(db, 'labels_catalog', '{}'))
                total = int(db.execute('SELECT count(*) FROM messages WHERE local_deleted=0 AND sync_excluded=0').fetchone()[0])
                if total == 0:
                    raise ArchiveError("Archivio vuoto: impossibile attestare l'integrità")
                event(db, run_id, 'INFO', 'AUDIT_START', f'Inizio verifica SHA-256 su {total} EML')
                last_heartbeat = time.monotonic()
                last_id = ''
                while True:
                    rows = db.execute('SELECT * FROM messages WHERE local_deleted=0 AND sync_excluded=0 AND gmail_id>? ORDER BY gmail_id LIMIT 250',
                                      (last_id,)).fetchall()
                    if not rows:
                        break
                    for row in rows:
                        last_id = row['gmail_id']
                        if store.verified(row, catalog):
                            increment(db, run_id, verified=1, examined=1)
                            db.execute('UPDATE messages SET verified_at=? WHERE gmail_id=?', (now(), last_id))
                            db.commit()
                        else:
                            errors += 1
                            increment(db, run_id, errors=1, examined=1)
                            event(db, run_id, 'ERROR', 'CORRUPT_EML', 'File, SHA-256, JSON o hardlink non coerenti', last_id)
                        if time.monotonic() - last_heartbeat >= 60:
                            publish_health(db, cfg)
                            last_heartbeat = time.monotonic()
                if errors:
                    raise ArchiveError(f'Audit concluso con {errors} EML non validi')
                finish_run(db, run_id, 'SUCCESS', f'Audit completato: {total} EML verificati')
                event(db, run_id, 'INFO', 'AUDIT_END', f'{total} SHA-256 OK')
            except Exception as e:
                event(db, run_id, 'ERROR', 'AUDIT_FAILED', f'{type(e).__name__}: {str(e)[:180]}')
                finish_run(db, run_id, 'FAILED', f'{type(e).__name__}: {str(e)[:180]}')
            finally:
                jobs.close()
                prune_logs(db, cfg.archive_history_days)
                publish_health(db, cfg)
            result = db.execute('SELECT state FROM runs WHERE id=?', (run_id,)).fetchone()['state']
            return 0 if result == 'SUCCESS' else 1
