"""Independent managed Gmail accounts; existing root configuration is never moved."""
from __future__ import annotations

import contextlib
import json
import re
import secrets
import time
import uuid
from pathlib import Path, PurePosixPath

from .core import ArchiveError, connection, init_db, load_config, refresh_label_preferences, set_state
from .scheduling import MODE_LABELS
from .setup import AUTH_URL, TOKEN_URL, auth_url, exclusive, private_once, public_origin, save_json, schedule_fields, storage_fields
from .storage import initialize_archive

ACCOUNT_ID = re.compile(r'[0-9a-f]{32}')


def account_dir(primary: Path, account_id: str) -> Path:
    if not ACCOUNT_ID.fullmatch(account_id):
        raise ArchiveError('Account non valido')
    root = primary.parent / 'accounts'
    directory = root / account_id
    if root.is_symlink() or directory.is_symlink():
        raise ArchiveError('Directory account non valida')
    return directory


def account_config(primary: Path, account_id: str = ''):
    if not account_id:
        return load_config(primary)
    directory = account_dir(primary, account_id)
    path = directory / 'config.json'
    if path.is_symlink() or not path.is_file():
        raise ArchiveError('Account non disponibile')
    cfg = load_config(path)
    if cfg.storage is None or any(p.parent != directory or p.is_symlink() for p in
            (cfg.db_path, cfg.health_path, cfg.oauth_client, cfg.oauth_token, cfg.session_secret, cfg.retention_gate)):
        raise ArchiveError('Configurazione account non valida')
    return cfg


def account_ids(primary: Path):
    root = primary.parent / 'accounts'
    if root.is_symlink():
        raise ArchiveError('Directory account non valida')
    if root.is_dir():
        yield from sorted(p.name for p in root.iterdir() if ACCOUNT_ID.fullmatch(p.name) and not p.is_symlink() and (p / 'config.json').is_file())


def account_list(primary: Path):
    result = []
    for key in ('', *account_ids(primary)):
        try:
            cfg = account_config(primary, key)
            result.append({'id': key, 'email': cfg.account, 'prefix': '/a/' + key if key else '',
                           'storage': cfg.storage['kind'].upper() if cfg.storage else 'LOCALE',
                           'schedule': MODE_LABELS[cfg.schedule_mode] if cfg.schedule_enabled else 'Manuale',
                           'schedule_detail': (('' if cfg.schedule_mode == 'realtime' else ((':' + cfg.run_at[-2:]) if cfg.schedule_mode == 'hourly' else cfg.run_at) + ' ' + cfg.timezone) if cfg.schedule_enabled else ''),
                           'schedule_weekday': cfg.schedule_weekday if cfg.schedule_enabled and cfg.schedule_mode == 'weekly' else None,
                           'schedule_monthday': cfg.schedule_monthday if cfg.schedule_enabled and cfg.schedule_mode == 'monthly' else None})
        except (ArchiveError, OSError, ValueError, KeyError):
            if not key:
                raise
            result.append({'id': key, 'email': 'Account non disponibile', 'prefix': '/a/' + key, 'storage': '—', 'schedule': '—'})
    return result


def destination_location(options):
    kind = options['kind']
    if kind == 's3':
        return ('s3', options['endpoint'].lower().rstrip('/'), options['bucket']), options['prefix']
    if kind == 'sftp':
        # Do not let a change of login or pinned key disguise the same remote path.
        return ('sftp', options['host'].lower(), options['port']), options['path']
    return (kind,), options['path']


def pending_accounts(primary: Path):
    """Incomplete accounts reserve their identity and destination until recovery."""
    root = primary.parent / 'accounts'
    if root.is_symlink():
        raise ArchiveError('Invalid accounts directory')
    if not root.is_dir():
        return
    for directory in sorted(root.iterdir()):
        if not ACCOUNT_ID.fullmatch(directory.name):
            continue
        directory = account_dir(primary, directory.name)
        if (directory / 'config.json').exists():
            continue
        staged = directory / 'config.pending.json'
        if staged.is_symlink():
            raise ArchiveError('Invalid pending account configuration')
        if not staged.exists():
            continue
        if not staged.is_file() or staged.stat().st_mode & 0o077:
            raise ArchiveError('Invalid pending account configuration')
        raw = json.loads(staged.read_text())
        if not ACCOUNT_ID.fullmatch(str(raw.get('archive_id', ''))):
            raise ArchiveError('Invalid pending archive identity')
        yield directory.name, raw


def destinations_overlap(first, second):
    location, value = destination_location(first)
    other, old = destination_location(second)
    return location == other and (value == old or value.startswith(old + '/') or old.startswith(value + '/'))


def recoverable_account(primary, email, options):
    match = None
    for key, raw in pending_accounts(primary):
        same_email = raw['account'] == email
        same_target = destination_location(raw['storage']) == destination_location(options)
        if same_email and same_target and match is None:
            match = (key, raw['archive_id'])
        elif same_email or destinations_overlap(options, raw['storage']):
            raise ArchiveError('Pending account reserves this email or destination; retry with the original email and destination.')
    return match


def require_separate_destination(primary, options, *, exclude='', allow_pending=None):
    for key in ('', *account_ids(primary)):
        if key == exclude:
            continue
        cfg = account_config(primary, key)
        if destinations_overlap(options,cfg.storage):
            raise ArchiveError('Usare una destinazione separata dagli archivi degli altri account.')
    for key, raw in pending_accounts(primary):
        if key != allow_pending and destinations_overlap(options,raw['storage']):
            raise ArchiveError('Pending account reserves this destination')


def pending_account_list(primary):
    result = []
    for key, raw in pending_accounts(primary):
        options = raw['storage']
        field = 'prefix' if options['kind'] == 's3' else 'path'
        result.append({'email':raw['account'], 'kind':options['kind'].upper(), 'path':options[field]})
    return result


def discard_expired_add(primary):
    """Expire only transient OAuth drafts, never staged account/archive state."""
    pending = primary.parent / 'account-add.pending.json'
    if not pending.exists():
        return
    try:
        with exclusive(primary.parent / 'accounts.lock'):
            if pending.is_symlink() or not pending.is_file() or pending.stat().st_mode & 0o077:
                return
            raw = json.loads(pending.read_text())
            if not 0 <= time.time() - float(raw['created']) <= 1800:
                pending.unlink(missing_ok=True)
    except (ArchiveError,OSError,ValueError,TypeError,KeyError):
        return


def suggested_storage(cfg):
    value = dict(cfg.storage)
    field = 'prefix' if value['kind'] == 's3' else 'path'
    value[field] = str(PurePosixPath(value[field]).parent / ('account-' + uuid.uuid4().hex))
    return value


def start_add(primary: Path, form):
    with exclusive(primary.parent / 'accounts.lock'):
        base = account_config(primary)
        email = str(form.get('account', '')).strip().lower()
        if len(email) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
            raise ArchiveError('Indirizzo Gmail non valido.')
        if any(account_config(primary, key).account == email for key in ('', *account_ids(primary))):
            raise ArchiveError('Account già collegato.')
        client_id = str(form.get('client_id', '')).strip()
        client_secret = str(form.get('client_secret', '')).strip()
        if not client_id and not client_secret:
            from .oauth_renewal import current_client_credentials
            client_id, client_secret = current_client_credentials(base)
        if not re.fullmatch(r'[A-Za-z0-9_.-]{10,250}\.apps\.googleusercontent\.com', client_id) or not 8 <= len(client_secret) <= 512:
            raise ArchiveError('Inserire entrambe le credenziali OAuth oppure lasciare entrambi i campi vuoti.')
        storage = storage_fields(form)
        recovery = recoverable_account(primary, email, storage)
        key, archive_id = recovery or (uuid.uuid4().hex, uuid.uuid4().hex)
        require_separate_destination(primary, storage, exclude=None,
                                     allow_pending=key if recovery else None)
        directory = account_dir(primary, key)
        # Copy only explicitly shared defaults, never credential generations,
        # restored account policy, or any other account-specific state.
        defaults = json.loads(primary.read_text())
        inherited = ('archive_root','web_username','web_password_hash','retention_years',
                     'protected_labels','full_rescan_days','web_host','web_port',
                     'archive_history_days')
        raw = {name: defaults[name] for name in inherited if name in defaults}
        raw.update(secure_cookie=public_origin().startswith('https://'),restore_pending=False)
        raw.update(account=email, archive_id=archive_id, storage=storage,
                   db_path=str(directory / 'archive.sqlite3'), health_path=str(directory / 'health.json'),
                   oauth_client=str(directory / 'client_secret.json'), oauth_token=str(directory / 'token.json'),
                   session_secret=str(directory / 'session.key'), retention_gate=str(directory / 'retention.gate'),
                   enable_retention=False, cleanup_days=0, max_trash_per_run=10, **schedule_fields(form))
        draft = {'id': secrets.token_urlsafe(24), 'created': time.time(), 'account_id': key, 'conf': raw,
                 'client_id': client_id, 'client_secret': client_secret, 'redirect_uri': public_origin() + '/setup/oauth/callback',
                 'state': secrets.token_urlsafe(32), 'verifier': secrets.token_urlsafe(64)}
        save_json(primary.parent / 'account-add.pending.json', draft)
        return draft['id'], auth_url(draft)


def complete_add(primary: Path, draft_id, state, code, error):
    pending = primary.parent / 'account-add.pending.json'
    with exclusive(primary.parent / 'accounts.lock'):
        draft = json.loads(pending.read_text())
        if draft.get('id') != draft_id or time.time() - draft['created'] > 1800 or not state or not draft.get('state') or not secrets.compare_digest(draft['state'], state):
            raise ArchiveError('Sessione OAuth non valida o scaduta.')
        # Consume authorization before network access; no callback replay.
        pending.unlink()
        if error or not code:
            raise ArchiveError('Autorizzazione Google non completata.')
        raw = draft['conf']
        if any(account_config(primary, key).account == raw['account'] for key in ('', *account_ids(primary))):
            raise ArchiveError('Account già collegato.')
        recovery = recoverable_account(primary, raw['account'], raw['storage'])
        if recovery is not None and recovery != (draft['account_id'], raw['archive_id']):
            raise ArchiveError('Pending account identity changed; restart authorization')
        require_separate_destination(primary, raw['storage'], exclude=None,
                                     allow_pending=draft['account_id'] if recovery else None)
        from .setup import exchange_code
        token, catalog = exchange_code(draft, code)
        directory = account_dir(primary, draft['account_id'])
        directory.parent.mkdir(mode=0o700, exist_ok=True)
        directory.mkdir(mode=0o700, exist_ok=recovery is not None)
        # A fresh authorization can resume only the exact pending archive.
        # initialize_archive checks its marker before probing; unrelated data
        # is never deleted, overwritten or adopted.
        staged = directory / 'config.pending.json'
        save_json(staged, raw)
        cfg = load_config(staged)
        # Config becomes visible to worker only after storage and database setup.
        initialize_archive(raw['storage'], raw['account'], raw['archive_id'])
        private_once(directory / 'session.key', secrets.token_urlsafe(64))
        save_json(directory / 'client_secret.json', {'web': {'client_id': draft['client_id'], 'client_secret': draft['client_secret'], 'auth_uri': AUTH_URL, 'token_uri': TOKEN_URL, 'redirect_uris': [draft['redirect_uri']]}})
        save_json(directory / 'token.json', token)
        init_db(cfg)
        with contextlib.closing(connection(cfg)) as db:
            refresh_label_preferences(db, catalog)
            db.execute("UPDATE label_prefs SET enabled=0 WHERE label_id IN ('SPAM','TRASH','DRAFT')")
            set_state(db, 'labels_catalog', json.dumps(catalog, ensure_ascii=False))
            set_state(db, 'labels_live_catalog', json.dumps(catalog, ensure_ascii=False))
            db.commit()
        save_json(directory / 'config.json', raw)
        staged.unlink(missing_ok=True)
        return draft['account_id']
