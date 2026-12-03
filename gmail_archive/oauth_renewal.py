"""Managed account OAuth renewal with an atomic credential-generation commit.

Only the account's private state is changed. The configuration file selects
one complete pair; the worker reloads it before each managed operation.
"""
from __future__ import annotations

import contextlib
import fcntl
import hmac
import json
import logging
import os
import re
import secrets
import stat
import time
import uuid

from .core import ArchiveError, connection, load_config
from .setup import AUTH_URL, TOKEN_URL, auth_url, exclusive, save_json, public_origin

TTL = 1800
CLIENT_ID = re.compile(r'[A-Za-z0-9_.-]{10,250}\.apps\.googleusercontent\.com')
CLIENT_SECRET = re.compile(r'[\x21-\x7e]{8,512}')
LOG = logging.getLogger(__name__)


class RenewalStateError(ArchiveError):
    """Invalid, expired, superseded or replayed authorization attempt."""


class RenewalCommitUncertain(ArchiveError):
    """A local I/O error prevents attesting which generation is durable."""


def _equal(left, right):
    return (isinstance(left, str) and isinstance(right, str)
            and hmac.compare_digest(left.encode(), right.encode()))


def _private_json(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 1024 * 1024:
            raise ArchiveError('Invalid private OAuth state')
        raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ArchiveError('Invalid private OAuth state')
        value = json.loads(raw)
    if not isinstance(value, dict):
        raise ArchiveError('Invalid private OAuth state')
    return value


@contextlib.contextmanager
def token_guard(cfg):
    """All managed token readers and writers use the same local lock."""
    with (cfg.db_path.parent / 'oauth-token.lock').open('a+') as handle:
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def _check_pair(client_id, client_secret):
    if (not isinstance(client_id, str) or not CLIENT_ID.fullmatch(client_id)
            or not isinstance(client_secret, str) or not CLIENT_SECRET.fullmatch(client_secret)):
        raise ArchiveError('Invalid OAuth Web client credentials')
    return client_id, client_secret


def current_client_credentials(cfg):
    """Read the selected client, even if its access/refresh token has expired."""
    with token_guard(cfg):
        current = load_config(cfg.config_source)
        client = _private_json(current.oauth_client)['web']
        return _check_pair(client['client_id'], client['client_secret'])


def _paths(cfg):
    return [str(cfg.oauth_client), str(cfg.oauth_token)]


def _check_directory(cfg):
    directory = cfg.config_source.parent
    if (cfg.storage is None or cfg.db_path.parent != directory
            or cfg.oauth_client.parent != directory or cfg.oauth_token.parent != directory
            or cfg.oauth_client == cfg.oauth_token
            or cfg.oauth_client == cfg.config_source or cfg.oauth_token == cfg.config_source
            or directory.is_symlink() or cfg.config_source.is_symlink()
            or cfg.oauth_client.is_symlink() or cfg.oauth_token.is_symlink()):
        raise ArchiveError('Invalid managed OAuth state paths')
    return directory


def start_renewal(primary, account_id, mode, client_id, client_secret):
    from .accounts import account_config

    cfg = account_config(primary, account_id)
    directory = _check_directory(cfg)
    # Backward compatibility: old forms omitted mode. A partial replacement
    # must never silently combine credentials belonging to different clients.
    client_id, client_secret = client_id.strip(), client_secret.strip()
    mode = mode or ('replace' if client_id or client_secret else 'renew')
    if mode not in ('renew', 'replace'):
        raise ArchiveError('Invalid OAuth renewal mode')
    with exclusive(directory / 'oauth-setup.lock'):
        cfg = account_config(primary, account_id)
        _check_directory(cfg)
        if mode == 'renew':
            if client_id or client_secret:
                raise ArchiveError('Unexpected OAuth replacement credentials')
            client_id, client_secret = current_client_credentials(cfg)
        else:
            _check_pair(client_id, client_secret)
        draft = {
            'id': secrets.token_urlsafe(24), 'created': time.time(),
            'account_id': account_id, 'conf': {'account': cfg.account},
            'base_paths': _paths(cfg), 'mode': mode,
            'client_id': client_id, 'client_secret': client_secret,
            'redirect_uri': public_origin() + '/setup/oauth/callback',
            'login_hint': cfg.account, 'state': secrets.token_urlsafe(32),
            'verifier': secrets.token_urlsafe(64),
        }
        url = auth_url(draft)
        save_json(directory / 'oauth.pending.json', draft)
        return draft['id'], url


def _remove(paths):
    for path in paths:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            # Do not log paths, client IDs, tokens, provider responses or secrets.
            LOG.warning('Private OAuth state cleanup failed')


def _retire(cfg):
    # Only retire filenames created by managed setup/rotation. A custom file
    # may be owned by an administrator or shared by an external procedure.
    if cfg.oauth_client.name == 'client_secret.json' or re.fullmatch(
            r'oauth-client-[0-9a-f]{32}\.json', cfg.oauth_client.name):
        _remove([cfg.oauth_client])
    if cfg.oauth_token.name == 'token.json' or re.fullmatch(
            r'oauth-token-[0-9a-f]{32}\.json', cfg.oauth_token.name):
        _remove([cfg.oauth_token])


def _activate(cfg, draft, token):
    """Stage both files, fsync, then atomically replace the selecting config."""
    directory = _check_directory(cfg)
    if (not isinstance(token, dict) or not isinstance(token.get('token'), str)
            or not token['token'] or not isinstance(token.get('refresh_token'), str)
            or not token['refresh_token']
            or not _equal(token.get('client_id'), draft['client_id'])
            or not _equal(token.get('client_secret'), draft['client_secret'])):
        raise ArchiveError('Google did not return a matching offline credential')
    raw = _private_json(cfg.config_source)
    if [raw.get('oauth_client'), raw.get('oauth_token')] != _paths(cfg):
        raise RenewalStateError('OAuth generation changed')
    generation = uuid.uuid4().hex
    client = directory / ('oauth-client-' + generation + '.json')
    access = directory / ('oauth-token-' + generation + '.json')
    if any(p.exists() or p.is_symlink() for p in (client, access)):
        raise ArchiveError('OAuth generation collision')
    new_client = {'web': {'client_id': draft['client_id'],
                          'client_secret': draft['client_secret'],
                          'auth_uri': AUTH_URL, 'token_uri': TOKEN_URL,
                          'redirect_uris': [draft['redirect_uri']]}}
    updated = dict(raw, oauth_client=str(client), oauth_token=str(access))
    if cfg.restore_pending:
        # Same-account OAuth has already been verified. Do not silently resume
        # old schedules or destructive Gmail cleanup after a disaster.
        updated['restore_pending'] = False
    try:
        save_json(client, new_client)
        save_json(access, token)
        if _private_json(client) != new_client or _private_json(access) != token:
            raise ArchiveError('Staged OAuth credential readback failed')
    except Exception:
        _remove([client, access])
        raise
    try:
        save_json(cfg.config_source, updated)
    except (OSError, ValueError, ArchiveError) as exc:
        # write_atomic can fail after os.replace, for example on directory
        # fsync. Remove the staged pair only if the previous config is proven
        # still selected. Otherwise retain both pairs and report uncertainty.
        try:
            unchanged = _private_json(cfg.config_source) == raw
        except (OSError, ValueError, ArchiveError):
            unchanged = False
        if unchanged:
            _remove([client, access])
            raise
        raise RenewalCommitUncertain('OAuth commit durability uncertain') from exc
    try:
        if _private_json(cfg.config_source) != updated:
            raise ArchiveError('OAuth configuration readback failed')
    except (ArchiveError, OSError, ValueError) as exc:
        raise RenewalCommitUncertain('OAuth commit durability uncertain') from exc
    # A successful fsync and readback proves the new pair is active. Only then
    # retire the previous known managed files; no remote revocation is attempted.
    _retire(cfg)


def complete_renewal(primary, account_id, draft_id, state, code, error):
    from .accounts import account_config
    from .setup import exchange_code

    cfg = account_config(primary, account_id)
    directory = _check_directory(cfg)
    pending = directory / 'oauth.pending.json'
    with exclusive(directory / 'oauth-setup.lock'):
        try:
            draft = _private_json(pending)
        except FileNotFoundError as exc:
            raise RenewalStateError('No pending OAuth authorization') from exc
        if (not draft_id or not state or not _equal(draft.get('id'), draft_id)
                or not _equal(draft.get('state'), state)
                or draft.get('account_id') != account_id):
            raise RenewalStateError('Invalid OAuth authorization state')
        age = time.time() - float(draft.get('created', 0))
        # Consume only our own matched attempt, before any provider call.
        pending.unlink()
        cfg = account_config(primary, account_id)
        if (not 0 <= age <= TTL or draft.get('conf', {}).get('account') != cfg.account
                or draft.get('base_paths') != _paths(cfg)
                or draft.get('redirect_uri') != public_origin() + '/setup/oauth/callback'):
            raise RenewalStateError('Expired or superseded OAuth authorization')
        if error == 'access_denied':
            return 'cancelled'
        if error or not code:
            raise ArchiveError('Google authorization was not completed')
        # Google's token exchange and Gmail identity/scope checks may be slow.
        # Do them without holding the backup/worker lock or modifying live state.
        token, _catalog = exchange_code(draft, code)
        with contextlib.closing(connection(cfg)) as db:
            with exclusive(directory / 'gmail-sync.lock'):
                with token_guard(cfg):
                    current = account_config(primary, account_id)
                    if current.account != cfg.account or _paths(current) != draft['base_paths']:
                        raise RenewalStateError('OAuth generation changed')
                    # Prevent the worker from claiming a queued job between
                    # the busy check and publication. Release the sync lock
                    # before closing this read-only IMMEDIATE transaction.
                    db.execute('BEGIN IMMEDIATE')
                    if db.execute("SELECT 1 FROM requests WHERE state='RUNNING' LIMIT 1").fetchone():
                        raise ArchiveError('Wait for the running operation')
                    _activate(current, draft, token)
        return 'ok'


def discard_expired_renewal(cfg):
    pending = cfg.db_path.parent / 'oauth.pending.json'
    if not pending.exists():
        return
    try:
        with exclusive(cfg.db_path.parent / 'oauth-setup.lock'):
            draft = _private_json(pending)
            age = time.time() - float(draft.get('created', 0))
            if not 0 <= age <= TTL:
                pending.unlink(missing_ok=True)
    except (ArchiveError, OSError, ValueError, TypeError):
        # Busy/unreadable state never affects backup or other accounts.
        return
