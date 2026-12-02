"""Synthetic OAuth rotation; no real Google account, credentials or provider calls."""
import contextlib
import json
import re
from urllib.parse import parse_qs, urlsplit

import pytest

from gmail_archive import core, oauth_renewal, setup
from gmail_archive.accounts import account_config
from test_accounts_live import instance, add_account
from test_archive import FakeGmail


NEW_ID = 'synthetic-replacement-client.apps.googleusercontent.com'
NEW_SECRET = 'synthetic-replacement-secret'


def start(client, prefix='', **fields):
    settings = client.get(prefix + '/settings')
    token = re.search(r'action="' + re.escape(prefix) + r'/settings">\s*<input[^>]*value="([^"]+)"',
                      settings.text).group(1)
    response = client.post(prefix + '/settings/oauth/start',
                           data={'token': token, **fields}, follow_redirects=False)
    return response, settings


def authorize(client, response, **fields):
    params = parse_qs(urlsplit(response.headers['location']).query)
    return client.get('/setup/oauth/callback', params={'state': params['state'][0], **fields},
                      follow_redirects=False)


def state(cfg):
    return (cfg.config_source.read_bytes(), cfg.oauth_client.read_bytes(), cfg.oauth_token.read_bytes())


def test_replace_client_preserves_archive_and_queue(instance, monkeypatch):
    client, path, _, exchanged = instance
    old = account_config(path)
    fake = FakeGmail()
    assert core.do_sync(old, api_override=fake, force_full=True) == 0
    with contextlib.closing(core.connection(old)) as db:
        history = core.get_state(db, 'history_id')
        labels = [tuple(row) for row in db.execute('SELECT * FROM label_prefs ORDER BY label_id')]
        db.execute("INSERT INTO requests(requested_at,reason,state) VALUES(1,'scheduled','QUEUED')")
        db.commit()
    response, settings = start(client, mode='replace', client_id=NEW_ID, client_secret=NEW_SECRET)
    assert response.status_code == 303
    q = parse_qs(urlsplit(response.headers['location']).query)
    assert q['client_id'] == [NEW_ID] and q['login_hint'] == [old.account]
    assert q['prompt'] == ['consent'] and q['access_type'] == ['offline']
    assert q['redirect_uri'] == ['https://backup.example.net/setup/oauth/callback']
    assert NEW_SECRET not in response.headers['location'] and NEW_SECRET not in settings.text
    pending = old.db_path.parent / 'oauth.pending.json'
    assert pending.stat().st_mode & 0o077 == 0
    result = authorize(client, response, code='rotated')
    assert result.headers['location'] == '/settings?oauth=ok'
    cfg = account_config(path)
    assert cfg.account == old.account and cfg.archive_id == old.archive_id and cfg.storage == old.storage
    assert cfg.db_path == old.db_path and cfg.oauth_client != old.oauth_client
    assert cfg.oauth_token != old.oauth_token and not pending.exists()
    assert cfg.oauth_client.stat().st_mode & 0o077 == cfg.oauth_token.stat().st_mode & 0o077 == 0
    assert json.loads(cfg.oauth_client.read_text())['web']['client_id'] == NEW_ID
    assert json.loads(cfg.oauth_token.read_text())['client_secret'] == NEW_SECRET
    assert not old.oauth_client.exists() and not old.oauth_token.exists()
    assert client.get('/messages/' + fake.id + '/download').content == fake.raw
    with contextlib.closing(core.connection(cfg)) as db:
        assert core.get_state(db, 'history_id') == history
        assert [tuple(row) for row in db.execute('SELECT * FROM label_prefs ORDER BY label_id')] == labels
        assert db.execute('SELECT state FROM requests').fetchone()[0] == 'QUEUED'
    assert authorize(client, response, code='replay').status_code == 403
    assert exchanged[-1] == (old.account, 'rotated')


@pytest.mark.parametrize('fields', [
    {'mode': 'replace', 'client_id': NEW_ID},
    {'mode': 'replace', 'client_secret': NEW_SECRET},
    {'mode': 'renew', 'client_id': NEW_ID, 'client_secret': NEW_SECRET},
    {'mode': 'replace', 'client_id': 'invalid', 'client_secret': NEW_SECRET},
])
def test_invalid_or_partial_credentials(instance, fields):
    client, path, _, exchanged = instance
    old = account_config(path)
    before = state(old)
    response, _ = start(client, **fields)
    assert response.headers['location'] == '/settings?oauth=failed'
    assert state(old) == before
    assert not (old.db_path.parent / 'oauth.pending.json').exists()
    assert len(exchanged) == 1


@pytest.mark.parametrize('provider,expected', [
    ({'error': 'access_denied'}, 'cancelled'),
    ({'code': 'wrong-account'}, 'failed'),
])
def test_cancel_or_wrong_identity_keeps_old_pair(instance, provider, expected):
    client, path, _, _ = instance
    old = account_config(path)
    before = state(old)
    response, _ = start(client, mode='replace', client_id=NEW_ID, client_secret=NEW_SECRET)
    result = authorize(client, response, **provider)
    assert result.headers['location'] == '/settings?oauth=' + expected
    assert state(account_config(path)) == before
    assert not (old.db_path.parent / 'oauth.pending.json').exists()


@pytest.mark.parametrize('which', ['stage', 'config'])
def test_local_write_failure_keeps_previous_generation(instance, monkeypatch, which):
    client, path, _, _ = instance
    old = account_config(path)
    before = state(old)
    response, _ = start(client, mode='replace', client_id=NEW_ID, client_secret=NEW_SECRET)
    real = oauth_renewal.save_json
    def fail(target, data):
        if (which == 'stage' and target.name.startswith('oauth-token-')) or (which == 'config' and target == path):
            raise OSError('synthetic write failure')
        return real(target, data)
    monkeypatch.setattr(oauth_renewal, 'save_json', fail)
    result = authorize(client, response, code='rotated')
    assert result.headers['location'] == '/settings?oauth=failed'
    assert state(account_config(path)) == before
    assert not list(path.parent.glob('oauth-client-*.json'))
    assert not list(path.parent.glob('oauth-token-*.json'))


def test_error_after_config_replace_preserves_both_pairs(instance, monkeypatch):
    client, path, _, _ = instance
    old = account_config(path)
    response, _ = start(client, mode='replace', client_id=NEW_ID, client_secret=NEW_SECRET)
    real = oauth_renewal.save_json
    def fail(target, data):
        real(target, data)
        if target == path:
            raise OSError('synthetic directory fsync failure')
    monkeypatch.setattr(oauth_renewal, 'save_json', fail)
    result = authorize(client, response, code='rotated')
    assert result.headers['location'] == '/settings?oauth=uncertain'
    current = account_config(path)
    assert current.oauth_token.is_file() and old.oauth_token.is_file()
    assert current.oauth_client.is_file() and old.oauth_client.is_file()


def test_expired_superseded_and_running_renewal(instance, monkeypatch):
    client, path, _, _ = instance
    old = account_config(path)
    before = state(old)
    first, _ = start(client, mode='renew')
    second, _ = start(client, mode='replace', client_id=NEW_ID, client_secret=NEW_SECRET)
    assert authorize(client, first, code='old').status_code == 403
    pending = path.parent / 'oauth.pending.json'
    assert pending.exists()
    with contextlib.closing(core.connection(old)) as db:
        db.execute("INSERT INTO requests(requested_at,reason,state) VALUES(1,'scheduled','RUNNING')")
        db.commit()
    assert authorize(client, second, code='busy').headers['location'] == '/settings?oauth=failed'
    assert state(account_config(path)) == before
    third, _ = start(client, mode='renew')
    draft = json.loads(pending.read_text())
    draft['created'] -= oauth_renewal.TTL + 1
    setup.save_json(pending, draft)
    assert authorize(client, third, code='expired').status_code == 403
    assert state(account_config(path)) == before
    assert not pending.exists()


def test_renew_current_client_without_old_token_and_isolate_secondary(instance):
    client, path, _, _ = instance
    primary = account_config(path)
    before = state(primary)
    key = add_account(client, path)
    secondary = account_config(path, key)
    secondary.oauth_token.unlink()
    response, _ = start(client, '/a/' + key, mode='renew')
    assert response.status_code == 303
    assert authorize(client, response, code='new-secondary-token').headers['location'] == '/a/' + key + '/settings?oauth=ok'
    assert state(account_config(path)) == before
    assert b'new-secondary-token' in account_config(path, key).oauth_token.read_bytes()
