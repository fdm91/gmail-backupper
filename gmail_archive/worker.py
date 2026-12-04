"""Worker indipendente dalla GUI: job manuali persistenti e scheduler Europe/Rome."""
import contextlib
import datetime as dt
import signal
import sqlite3
import time
from zoneinfo import ZoneInfo

from .core import ID_RE, ArchiveError, connection, delete_local_message, delete_local_messages, do_sync, verify_archive, event, finish_run, get_state, init_db, load_config, publish_health, prune_logs, purge_disabled_label, restore_message_to_gmail, set_state

STOP = False


def request_sync(cfg, reason='manual') -> tuple[bool, int]:
    """Accodo il job senza eseguire Gmail nel processo web."""
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute("SELECT id FROM requests WHERE state IN ('QUEUED','RUNNING') ORDER BY id DESC LIMIT 1").fetchone()
        if row:
            db.rollback()
            return False, int(row['id'])
        if reason.startswith('local-delete:'):
            msg_id = reason.split(':', 1)[1]
            target = db.execute('SELECT local_deleted,sync_excluded,retention_protected_at FROM messages WHERE gmail_id=?',
                                (msg_id,)).fetchone()
            if (target is None or target['local_deleted'] or target['sync_excluded'] or
                    target['retention_protected_at'] is not None):
                raise ArchiveError('Copia locale non eliminabile')
        cur = db.execute('INSERT INTO requests(requested_at,reason,state) VALUES(?,?,?)',
                         (int(time.time()), reason, 'QUEUED'))
        db.commit()
        return True, int(cur.lastrowid)


def request_label_cleanup(cfg, label_id: str) -> tuple[bool, int]:
    # Accodo sempre il cleanup label dietro ad altri job; deduplico la stessa label.
    if not ID_RE.fullmatch(label_id):
        raise ArchiveError('ID etichetta non valido')
    reason = f'label-cleanup:{label_id}'
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN IMMEDIATE')
        existing = db.execute("SELECT id FROM requests WHERE reason=? AND state IN ('QUEUED','RUNNING') ORDER BY id LIMIT 1", (reason,)).fetchone()
        if existing:
            db.rollback()
            return False, int(existing['id'])
        cur = db.execute('INSERT INTO requests(requested_at,reason,state) VALUES(?,?,?)',
                         (int(time.time()), reason, 'QUEUED'))
        db.commit()
        return True, int(cur.lastrowid)


def reconcile_disabled_label_requests(cfg) -> int:
    """Ad ogni startup riaccodo in modo idempotente le label OFF, utile per residui pre-1.2.0."""
    with contextlib.closing(connection(cfg)) as db:
        label_ids = [str(row['label_id']) for row in db.execute(
            'SELECT label_id FROM label_prefs WHERE enabled=0 ORDER BY label_id'
        ).fetchall()]
    queued = 0
    for label_id in label_ids:
        accepted, _request_id = request_label_cleanup(cfg, label_id)
        queued += 1 if accepted else 0
    return queued


def request_local_delete_batch(cfg, msg_ids: list[str] | tuple[str, ...]) -> tuple[bool, int, int]:
    # Accodo una cancellazione locale batch, senza dare write NFS al processo web.
    ids = list(dict.fromkeys(str(v) for v in msg_ids))
    if not ids or len(ids) > 100 or any(not ID_RE.fullmatch(v) for v in ids):
        raise ArchiveError('Selezionare da 1 a 100 messaggi validi')
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN IMMEDIATE')
        active = db.execute("SELECT id FROM requests WHERE state IN ('QUEUED','RUNNING') ORDER BY id DESC LIMIT 1").fetchone()
        if active:
            db.rollback()
            return False, int(active['id']), 0
        placeholders = ','.join('?' for _ in ids)
        rows = db.execute(f'''SELECT gmail_id FROM messages
            WHERE gmail_id IN ({placeholders}) AND local_deleted=0 AND sync_excluded=0
              AND retention_protected_at IS NULL''', ids).fetchall()
        valid = {str(row['gmail_id']) for row in rows}
        if valid != set(ids):
            db.rollback()
            raise ArchiveError('Il batch contiene messaggi non archiviati localmente')
        cur = db.execute('INSERT INTO requests(requested_at,reason,state) VALUES(?,?,?)',
                         (int(time.time()), 'local-delete-batch', 'QUEUED'))
        request_id = int(cur.lastrowid)
        db.executemany('INSERT INTO request_items(request_id,gmail_id,action) VALUES(?,?,?)',
                       ((request_id, msg_id, 'local-delete') for msg_id in ids))
        db.commit()
        return True, request_id, len(ids)



def request_gmail_restore(cfg, msg_id: str) -> tuple[bool, int]:
    """Accodo un ripristino remoto serializzato dal worker e deduplicato per messaggio sorgente."""
    if not ID_RE.fullmatch(msg_id):
        raise ArchiveError('ID Gmail non valido')
    reason = f'gmail-restore:{msg_id}'
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN IMMEDIATE')
        row = db.execute('SELECT local_deleted,sync_excluded FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
        if row is None or int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
            db.rollback()
            raise ArchiveError('Copia EML locale non disponibile per il ripristino Gmail')
        existing = db.execute("SELECT id FROM requests WHERE reason=? AND state IN ('QUEUED','RUNNING') ORDER BY id LIMIT 1", (reason,)).fetchone()
        if existing:
            db.rollback()
            return False, int(existing['id'])
        cur = db.execute('INSERT INTO requests(requested_at,reason,state) VALUES(?,?,?)',
                         (int(time.time()), reason, 'QUEUED'))
        db.commit()
        return True, int(cur.lastrowid)


def maybe_schedule(db, cfg, instant=None):
    from .scheduling import due_slot
    instant = instant if instant is not None else dt.datetime.now(dt.timezone.utc)
    slot = due_slot(cfg, instant)
    if slot is None:
        return
    key, stamp = slot
    db.execute('BEGIN IMMEDIATE')
    try:
        # Keep the existing daily state key, including on upgrade. Never replay
        # older slots after a wall-clock correction, restart or DST fall-back.
        if get_state(db, key) < stamp:
            queued_sync = db.execute("""SELECT 1 FROM requests
                WHERE state IN ('QUEUED','RUNNING')
                  AND reason IN ('scheduled','manual-web','manual-web-full','manual')
                LIMIT 1""").fetchone()
            if not queued_sync:
                db.execute('INSERT INTO requests(requested_at,reason,state) VALUES(?,?,?)',
                           (int(instant.timestamp()), 'scheduled', 'QUEUED'))
            set_state(db, key, stamp)
        db.commit()
    except Exception:
        db.rollback()
        raise


def recover_interrupted(db):
    """Segno FAILED i run interrotti da reboot o crash, senza finte SUCCESS."""
    previous = db.execute("SELECT id FROM runs WHERE state='RUNNING'").fetchall()
    for row in previous:
        rid = int(row['id'])
        event(db, rid, 'ERROR', 'INTERRUPTED', 'Worker interrotto: completamento non attestato')
        finish_run(db, rid, 'FAILED', 'Worker interrotto o riavvio; sincronizzazione non completata')
    db.execute("UPDATE requests SET state='FAILED' WHERE state='RUNNING'")
    db.commit()


def execute_job(cfg, reason: str, job_id: int | None = None) -> tuple[int, int | None]:
    """Eseguo un singolo job persistente e restituisco rc/run_id per la coda."""
    if cfg.restore_pending:
        raise ArchiveError('Reauthorize the restored Google account first')
    # A legacy development request must never fall through to a Gmail sync.
    if reason == 'pst-export':
        raise ArchiveError('Obsolete export request')
    if reason.startswith('local-delete:'):
        msg_id = reason.split(':', 1)[1]
        delete_local_message(cfg, msg_id)
        return 0, None
    if reason == 'local-delete-batch':
        if job_id is None:
            raise ArchiveError('Job batch privo di request id')
        with contextlib.closing(connection(cfg)) as db:
            ids = [str(row['gmail_id']) for row in db.execute(
                "SELECT gmail_id FROM request_items WHERE request_id=? AND action='local-delete' ORDER BY gmail_id",
                (job_id,)).fetchall()]
        delete_local_messages(cfg, ids)
        return 0, None
    if reason.startswith('label-delete:'):
        if job_id is None:
            raise ArchiveError('Label deletion job has no request ID')
        from .label_actions import execute_label_delete
        execute_label_delete(cfg, reason.split(':', 1)[1], job_id)
        return 0, None
    if reason.startswith('label-cleanup:'):
        purge_disabled_label(cfg, reason.split(':', 1)[1])
        return 0, None
    if reason.startswith('gmail-restore:'):
        return restore_message_to_gmail(cfg, reason.split(':', 1)[1])
    if reason not in ('manual-audit','manual','scheduled','manual-web','manual-web-full'):
        raise ArchiveError('Unknown job type')
    rc = verify_archive(cfg, origin=reason) if reason == 'manual-audit' else do_sync(
        cfg, origin=reason, force_full=(reason == 'manual-web-full'))
    with contextlib.closing(connection(cfg)) as db:
        last_run = db.execute('SELECT id FROM runs ORDER BY id DESC LIMIT 1').fetchone()
        run_id = int(last_run['id']) if last_run else None
    return rc, run_id


def process_one(cfg, *, primary=None):
    """Claim and finish a job while holding the managed instance barrier."""
    from .backup_lock import snapshot,primary_config_path
    if primary is not None:
        with snapshot(primary_config_path(primary).parent):
            return _process_one(cfg)
    return _process_one(cfg)


def _process_one(cfg):
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN IMMEDIATE')
        job = db.execute("SELECT * FROM requests WHERE state='QUEUED' ORDER BY id LIMIT 1").fetchone()
        if job:
            db.execute("UPDATE requests SET state='RUNNING' WHERE id=?", (job['id'],))
        db.commit()
    if not job:
        return False
    job_id, reason = int(job['id']), str(job['reason'])
    run_id = None
    try:
        if cfg.storage is not None:
            cfg = load_config(cfg.config_source)
        rc, run_id = execute_job(cfg, reason, job_id)
    except Exception as error:
        print(f'Job {job_id} failed ({type(error).__name__})', flush=True)
        rc = 1
    with contextlib.closing(connection(cfg)) as db:
        db.execute('UPDATE requests SET state=?,run_id=? WHERE id=?',
                   ('DONE' if rc == 0 else 'FAILED', run_id, job_id))
        db.commit()
    return True


def worker_forever(cfg):
    global STOP
    def shutdown(_sig, _frame):
        global STOP
        STOP = True
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    managed = cfg.storage is not None
    primary = cfg.config_source
    if managed:
        from .backup_lock import primary_config_path,snapshot
        primary = primary_config_path(primary)
    recovered = set()
    maintenance = {}
    while not STOP:
        active = []
        try:
            if managed:
                from .accounts import account_ids, account_config
                keys = ('', *account_ids(primary))
            else:
                keys = ('',)
            # Schedule every account before starting potentially long-running jobs.
            for key in keys:
                try:
                    with (snapshot(primary.parent) if managed else contextlib.nullcontext()):
                        current = account_config(primary, key) if managed else cfg
                        if current.restore_pending:
                            # Keep recovered historical state intact while offline.
                            continue
                        if current.db_path not in recovered:
                            from .setup import exclusive
                            with exclusive(current.db_path.parent/'gmail-sync.lock'):
                                init_db(current)
                            with exclusive(current.db_path.parent/'gmail-sync.lock'),contextlib.closing(connection(current)) as db:
                                recover_interrupted(db)
                                if managed:
                                    from . import archive_journal as journal
                                    try:journal.reconcile(db,current)
                                    finally:publish_health(db,current)
                                else:publish_health(db,current)
                            if not managed:
                                reconcile_disabled_label_requests(current)
                            recovered.add(current.db_path)
                        with contextlib.closing(connection(current)) as db:
                            maybe_schedule(db, current)
                            if time.monotonic() - maintenance.get(current.db_path, -3600) > 3600:
                                prune_logs(db, current.archive_history_days)
                                if managed:
                                    from .oauth_renewal import discard_expired_renewal
                                    discard_expired_renewal(current)
                                maintenance[current.db_path] = time.monotonic()
                            if int(time.time()) % 60 < 10:
                                publish_health(db, current)
                        active.append(current)
                except (OSError, sqlite3.Error, ArchiveError, ValueError, KeyError) as error:
                    print(f'Account configuration unavailable ({type(error).__name__})', flush=True)
            if managed and not STOP:
                try:
                    from .backup_policy import tick
                    # Pending OAuth drafts contain temporary credentials. Clean
                    # only expired drafts under the shared mutation barrier.
                    from .accounts import discard_expired_add
                    with snapshot(primary.parent):
                        discard_expired_add(primary)
                    tick(primary)
                except (OSError, sqlite3.Error, ArchiveError, ValueError, KeyError, TypeError) as error:
                    print(f'Backup scheduling unavailable ({type(error).__name__})', flush=True)
            # One worker, one job at a time; each account has its own queue and lock.
            for current in active:
                if STOP:
                    break
                try:
                    process_one(current,primary=primary if managed else None)
                except (OSError, sqlite3.Error, ArchiveError, ValueError, KeyError):
                    continue
        except (OSError, sqlite3.Error, ArchiveError, ValueError, KeyError):
            pass
        for _ in range(10):
            if STOP:
                break
            time.sleep(1)


def run():
    cfg=load_config()
    if cfg.storage is not None:
        from .runtime import managed_worker
        managed_worker(cfg.config_source)
    else:
        worker_forever(cfg)
