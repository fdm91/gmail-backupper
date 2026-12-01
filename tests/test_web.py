"""Smoke test GUI: autenticazione, cookie, CSRF e job manuali persistenti."""
import hashlib
import importlib
import json
import os
import re
import secrets
import sys
from pathlib import Path

from fastapi.testclient import TestClient


def test_web_ui_login_csrf_and_manual_queue(tmp_path, monkeypatch):
    root = tmp_path / 'qnap'
    root.mkdir()
    (root / '.gmail-archive-volume').write_text('gmail-archive-volume-v1|example@gmail.com')
    salt = secrets.token_bytes(16)
    password_hash = f"pbkdf2_sha256$310000${salt.hex()}${hashlib.pbkdf2_hmac('sha256', b'strong-test-password', salt, 310000).hex()}"
    secret = tmp_path / 'session.key'
    secret.write_text(secrets.token_urlsafe(64))
    config = {'account':'example@gmail.com','archive_root':str(root),
              'db_path':str(tmp_path/'db'/'archive.sqlite3'),
              'health_path':str(tmp_path/'db'/'health.json'),
              'oauth_client':str(tmp_path/'client.json'),
              'oauth_token':str(tmp_path/'token.json'),
              'session_secret':str(secret),
              'web_username':'admin','web_password_hash':password_hash,
              'enable_retention':False,'retention_gate':str(tmp_path/'retention.gate'),
              'web_host':'127.0.0.1','web_port':8766}
    file = tmp_path / 'config.json'
    file.write_text(json.dumps(config))
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(file))
    sys.modules.pop('gmail_archive.web', None)
    web = importlib.import_module('gmail_archive.web')
    with TestClient(web.app) as client:
        unauth = client.get('/', follow_redirects=False)
        assert unauth.status_code == 303
        login = client.get('/login')
        assert login.status_code == 200
        csrf = re.search(r'name="token" value="([^" ]+)"', login.text).group(1)
        denied = client.post('/login', data={'username':'admin','password':'wrong','token':csrf})
        assert 'Credenziali non valide' in denied.text
        allowed = client.post('/login', data={'username':'admin','password':'strong-test-password','token':csrf}, follow_redirects=True)
        assert allowed.status_code == 200 and 'Panoramica' in allowed.text
        assert 'CANCELLAZIONE AUTOMATICA DISATTIVATA' in allowed.text
        blocked = client.post('/sync',data={'token':'invalid-token'})
        assert blocked.status_code == 403
        user_csrf = re.search(r'name="token" value="([^" ]+)"',allowed.text).group(1)
        queued = client.post('/sync',data={'token':user_csrf,'full':'audit'},follow_redirects=True)
        assert queued.status_code == 200
        assert 'in coda' in queued.text.lower()
        history = client.get('/runs')
        assert history.status_code == 200 and 'Storico' in history.text
        catalog = client.get('/messages')
        assert catalog.status_code == 200


def test_web_label_toggle_page(tmp_path, monkeypatch):
    import contextlib
    from gmail_archive.core import connection, refresh_label_preferences, set_state

    root = tmp_path / 'qnap'
    root.mkdir()
    (root / '.gmail-archive-volume').write_text('gmail-archive-volume-v1|example@gmail.com')
    salt = secrets.token_bytes(16)
    password_hash = f"pbkdf2_sha256$310000${salt.hex()}${hashlib.pbkdf2_hmac('sha256', b'strong-test-password', salt, 310000).hex()}"
    secret = tmp_path / 'session.key'
    secret.write_text(secrets.token_urlsafe(64))
    config = {'account':'example@gmail.com','archive_root':str(root),
              'db_path':str(tmp_path/'db'/'archive.sqlite3'),
              'health_path':str(tmp_path/'db'/'health.json'),
              'oauth_client':str(tmp_path/'client.json'),
              'oauth_token':str(tmp_path/'token.json'),
              'session_secret':str(secret),
              'web_username':'admin','web_password_hash':password_hash,
              'enable_retention':False,'retention_gate':str(tmp_path/'retention.gate'),
              'web_host':'127.0.0.1','web_port':8766}
    file = tmp_path / 'config.json'
    file.write_text(json.dumps(config))
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(file))
    sys.modules.pop('gmail_archive.web', None)
    web = importlib.import_module('gmail_archive.web')
    catalog = {'Label_1': {'name': 'Lavoro/Clienti', 'type': 'user'}}
    with contextlib.closing(connection(web.CFG)) as db:
        set_state(db, 'labels_catalog', json.dumps(catalog))
        set_state(db, 'labels_live_catalog', json.dumps(catalog))
        refresh_label_preferences(db, catalog)
    with TestClient(web.app) as client:
        login = client.get('/login')
        token = re.search(r'name="token" value="([^" ]+)"', login.text).group(1)
        allowed = client.post('/login', data={'username':'admin','password':'strong-test-password','token':token}, follow_redirects=True)
        assert allowed.status_code == 200
        labels_page = client.get('/labels')
        assert 'Lavoro/Clienti' in labels_page.text and 'Inclusa' in labels_page.text
        user_csrf = re.search(r'name="token" value="([^" ]+)"', labels_page.text).group(1)
        toggled = client.post('/labels/Label_1/toggle', data={'token':user_csrf}, follow_redirects=True)
        assert toggled.status_code == 200 and 'Esclusa' in toggled.text
        assert 'rimozione delle copie locali in coda' in toggled.text
        with contextlib.closing(connection(web.CFG)) as db:
            req = db.execute("SELECT reason,state FROM requests ORDER BY id DESC LIMIT 1").fetchone()
            assert req['reason'] == 'label-cleanup:Label_1' and req['state'] == 'QUEUED'


def test_web_message_detail_renders_sandboxed_html_and_downloads_attachment(tmp_path, monkeypatch):
    import contextlib
    from gmail_archive.core import connection

    root = tmp_path / 'qnap'
    root.mkdir()
    (root / '.gmail-archive-volume').write_text('gmail-archive-volume-v1|example@gmail.com')
    salt = secrets.token_bytes(16)
    password_hash = f"pbkdf2_sha256$310000${salt.hex()}${hashlib.pbkdf2_hmac('sha256', b'strong-test-password', salt, 310000).hex()}"
    secret = tmp_path / 'session.key'
    secret.write_text(secrets.token_urlsafe(64))
    config = {'account':'example@gmail.com','archive_root':str(root),
              'db_path':str(tmp_path/'db'/'archive.sqlite3'),
              'health_path':str(tmp_path/'db'/'health.json'),
              'oauth_client':str(tmp_path/'client.json'),
              'oauth_token':str(tmp_path/'token.json'),
              'session_secret':str(secret),
              'web_username':'admin','web_password_hash':password_hash,
              'enable_retention':False,'retention_gate':str(tmp_path/'retention.gate'),
              'web_host':'127.0.0.1','web_port':8766}
    file = tmp_path / 'config.json'
    file.write_text(json.dumps(config))
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(file))
    sys.modules.pop('gmail_archive.web', None)
    web = importlib.import_module('gmail_archive.web')
    monkeypatch.setattr(web.Storage, 'check', lambda self: (_ for _ in ()).throw(RuntimeError('write check must not run in web preview')))
    monkeypatch.setattr(web.Storage, 'check_readonly', lambda self: None)
    monkeypatch.setattr(web, '_gmail_remote_presence', lambda source, restored=(): {'state':'missing','detail':'Messaggio assente da Gmail'})
    msg_id = 'abcde9876'
    raw = (
        b'From: sender@example.net\r\nTo: example@gmail.com\r\nSubject: HTML preview\r\n'
        b'MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary="mix"\r\n\r\n'
        b'--mix\r\nContent-Type: text/html; charset=utf-8\r\n\r\n'
        b'<style>body{color:white;background:white}</style><script>alert(1)</script>'
        b'<div style="color:white;background:#fff"><b>Hello archive</b></div><img src="https://tracker.invalid/pixel">\r\n'
        b'--mix\r\nContent-Type: text/plain; charset=utf-8\r\n'
        b'Content-Disposition: attachment; filename="note.txt"\r\n\r\nhello attachment\r\n'
        b'--mix--\r\n'
    )
    sha = hashlib.sha256(raw).hexdigest()
    obj = root / 'objects' / msg_id[:2] / f'{msg_id}.eml'
    obj.parent.mkdir(parents=True)
    obj.write_bytes(raw)
    meta = root / 'metadata' / msg_id[:2] / f'{msg_id}.json'
    meta.parent.mkdir(parents=True)
    meta.write_text(json.dumps({'id':msg_id,'sha256':sha,'size':len(raw),'label_ids':[]}))
    with contextlib.closing(connection(web.CFG)) as db:
        db.execute('''INSERT INTO messages(gmail_id,thread_id,internal_ms,byte_size,sha256,labels_json,subject,sender,relpath,archived_at,verified_at,last_seen_at,last_seen_run,remote_present,trashed_at,local_deleted,local_deleted_at,sync_excluded)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,NULL,0,NULL,0)''',
                   (msg_id,'t1',1_700_000_000_000,len(raw),sha,'[]','HTML preview','sender@example.net',str(obj.relative_to(root)),1,1,1,1))
        db.commit()
    with TestClient(web.app) as client:
        login = client.get('/login')
        token = re.search(r'name="token" value="([^" ]+)"', login.text).group(1)
        client.post('/login', data={'username':'admin','password':'strong-test-password','token':token})
        detail = client.get(f'/messages/{msg_id}')
        assert detail.status_code == 200
        assert f'/messages/{msg_id}/preview' in detail.text
        assert 'Anteprima protetta' in detail.text
        assert 'note.txt' in detail.text and 'Scarica' in detail.text
        preview = client.get(f'/messages/{msg_id}/preview')
        assert preview.status_code == 200
        assert '<b>Hello archive</b>' in preview.text
        assert '<script' not in preview.text
        assert '<style>body{color:white' not in preview.text
        assert 'color:white' not in preview.text
        assert 'tracker.invalid' not in preview.text
        assert "img-src data:" in preview.headers['content-security-policy']
        attachment = client.get(f'/messages/{msg_id}/attachments/0')
        assert attachment.status_code == 200
        assert attachment.content.strip() == b'hello attachment'
        assert 'attachment;' in attachment.headers['content-disposition']
        assert 'note.txt' in attachment.headers['content-disposition']
        assert 'Gmail non viene modificato' in detail.text
        assert 'sandbox="allow-same-origin"' in detail.text
        assert 'Ripristina su Gmail' in detail.text
        csrf = re.search(r'name="token" value="([^" ]+)"', detail.text).group(1)
        restore = client.post(f'/messages/{msg_id}/restore-gmail', data={
            'token': csrf, 'confirm': 'restore-gmail'
        }, follow_redirects=True)
        assert restore.status_code == 200
        assert 'Ripristino su Gmail accodato' in restore.text
        with contextlib.closing(connection(web.CFG)) as db:
            req = db.execute("SELECT reason,state FROM requests ORDER BY id DESC LIMIT 1").fetchone()
            assert req['reason'] == f'gmail-restore:{msg_id}' and req['state'] == 'QUEUED'



def test_web_restore_hidden_when_message_exists_on_gmail(tmp_path, monkeypatch):
    import contextlib
    from gmail_archive.core import connection

    root = tmp_path / 'qnap'
    root.mkdir()
    (root / '.gmail-archive-volume').write_text('gmail-archive-volume-v1|example@gmail.com')
    salt = secrets.token_bytes(16)
    password_hash = f"pbkdf2_sha256$310000${salt.hex()}${hashlib.pbkdf2_hmac('sha256', b'strong-test-password', salt, 310000).hex()}"
    secret = tmp_path / 'session.key'
    secret.write_text(secrets.token_urlsafe(64))
    config = {'account':'example@gmail.com','archive_root':str(root),
              'db_path':str(tmp_path/'db'/'archive.sqlite3'),
              'health_path':str(tmp_path/'db'/'health.json'),
              'oauth_client':str(tmp_path/'client.json'),
              'oauth_token':str(tmp_path/'token.json'),
              'session_secret':str(secret),
              'web_username':'admin','web_password_hash':password_hash,
              'enable_retention':False,'retention_gate':str(tmp_path/'retention.gate'),
              'web_host':'127.0.0.1','web_port':8766}
    file = tmp_path / 'config.json'
    file.write_text(json.dumps(config))
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(file))
    sys.modules.pop('gmail_archive.web', None)
    web = importlib.import_module('gmail_archive.web')
    monkeypatch.setattr(web.Storage, 'check_readonly', lambda self: None)
    monkeypatch.setattr(web, '_gmail_remote_presence', lambda source, restored=(): {'state':'present','gmail_id':source,'trashed':True,'detail':'Messaggio presente su Gmail'})
    msg_id = 'present1234'
    raw = b'From: sender@example.net\r\nSubject: Present\r\n\r\nBody\r\n'
    sha = hashlib.sha256(raw).hexdigest()
    obj = root / 'objects' / msg_id[:2] / f'{msg_id}.eml'
    obj.parent.mkdir(parents=True)
    obj.write_bytes(raw)
    meta = root / 'metadata' / msg_id[:2] / f'{msg_id}.json'
    meta.parent.mkdir(parents=True)
    meta.write_text(json.dumps({'id':msg_id,'sha256':sha,'size':len(raw),'label_ids':[]}))
    with contextlib.closing(connection(web.CFG)) as db:
        db.execute("""INSERT INTO messages(gmail_id,thread_id,internal_ms,byte_size,sha256,labels_json,subject,sender,relpath,archived_at,verified_at,last_seen_at,last_seen_run,remote_present,trashed_at,local_deleted,local_deleted_at,sync_excluded)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,NULL,0,NULL,0)""",
                   (msg_id,'t1',1_700_000_000_000,len(raw),sha,'[]','Present','sender@example.net',str(obj.relative_to(root)),1,1,1,1))
        db.commit()
    with TestClient(web.app) as client:
        login = client.get('/login')
        token = re.search(r'name="token" value="([^" ]+)"', login.text).group(1)
        client.post('/login', data={'username':'admin','password':'strong-test-password','token':token})
        detail = client.get(f'/messages/{msg_id}')
        assert detail.status_code == 200
        assert 'Messaggio presente su Gmail' in detail.text
        assert 'name="confirm" value="restore-gmail"' not in detail.text
        csrf = re.search(r'name="token" value="([^" ]+)"', detail.text).group(1)
        post = client.post(f'/messages/{msg_id}/restore-gmail', data={'token':csrf,'confirm':'restore-gmail'}, follow_redirects=True)
        assert 'Ripristino non disponibile' in post.text
        with contextlib.closing(connection(web.CFG)) as db:
            assert db.execute("SELECT count(*) FROM requests WHERE reason=?", (f'gmail-restore:{msg_id}',)).fetchone()[0] == 0

def test_web_batch_delete_queues_selected_messages(tmp_path, monkeypatch):
    import contextlib
    from gmail_archive.core import connection

    root = tmp_path / 'qnap'
    root.mkdir()
    (root / '.gmail-archive-volume').write_text('gmail-archive-volume-v1|example@gmail.com')
    salt = secrets.token_bytes(16)
    password_hash = f"pbkdf2_sha256$310000${salt.hex()}${hashlib.pbkdf2_hmac('sha256', b'strong-test-password', salt, 310000).hex()}"
    secret = tmp_path / 'session.key'
    secret.write_text(secrets.token_urlsafe(64))
    config = {'account':'example@gmail.com','archive_root':str(root),
              'db_path':str(tmp_path/'db'/'archive.sqlite3'),
              'health_path':str(tmp_path/'db'/'health.json'),
              'oauth_client':str(tmp_path/'client.json'),
              'oauth_token':str(tmp_path/'token.json'),
              'session_secret':str(secret),
              'web_username':'admin','web_password_hash':password_hash,
              'enable_retention':False,'retention_gate':str(tmp_path/'retention.gate'),
              'web_host':'127.0.0.1','web_port':8766}
    file = tmp_path / 'config.json'
    file.write_text(json.dumps(config))
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(file))
    sys.modules.pop('gmail_archive.web', None)
    web = importlib.import_module('gmail_archive.web')
    with contextlib.closing(connection(web.CFG)) as db:
        for idx, msg_id in enumerate(('abcde9876','fghij12345'), 1):
            db.execute('''INSERT INTO messages(gmail_id,thread_id,internal_ms,byte_size,sha256,labels_json,subject,sender,relpath,archived_at,verified_at,last_seen_at,last_seen_run,remote_present,trashed_at,local_deleted,local_deleted_at,sync_excluded)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,NULL,0,NULL,0)''',
                       (msg_id,f't{idx}',1_700_000_000_000+idx,10,'0'*64,'[]',f'Subject {idx}','sender@example.net',f'objects/{msg_id[:2]}/{msg_id}.eml',1,1,1,1))
        db.commit()
    with TestClient(web.app) as client:
        login = client.get('/login')
        token = re.search(r'name="token" value="([^" ]+)"', login.text).group(1)
        client.post('/login', data={'username':'admin','password':'strong-test-password','token':token})
        page = client.get('/messages?view=archived')
        assert 'Eliminazione di più copie locali' in page.text
        csrf = re.search(r'name="token" value="([^" ]+)"', page.text).group(1)
        result = client.post('/messages/delete-local-batch', data={
            'token': csrf,
            'confirm': 'delete-local-batch',
            'message_ids': ['abcde9876', 'fghij12345'],
        }, follow_redirects=True)
        assert result.status_code == 200 and 'Cancellazione multipla di 2 messaggi accodata' in result.text
        with contextlib.closing(connection(web.CFG)) as db:
            req = db.execute("SELECT id,reason,state FROM requests ORDER BY id DESC LIMIT 1").fetchone()
            assert req['reason'] == 'local-delete-batch' and req['state'] == 'QUEUED'
            assert db.execute('SELECT count(*) FROM request_items WHERE request_id=?', (req['id'],)).fetchone()[0] == 2


def test_web_download_uses_readonly_storage_verification(tmp_path, monkeypatch):
    import contextlib
    from gmail_archive.core import connection

    root = tmp_path / 'qnap'
    root.mkdir()
    (root / '.gmail-archive-volume').write_text('gmail-archive-volume-v1|example@gmail.com')
    salt = secrets.token_bytes(16)
    password_hash = f"pbkdf2_sha256$310000${salt.hex()}${hashlib.pbkdf2_hmac('sha256', b'strong-test-password', salt, 310000).hex()}"
    secret = tmp_path / 'session.key'
    secret.write_text(secrets.token_urlsafe(64))
    config = {'account':'example@gmail.com','archive_root':str(root),
              'db_path':str(tmp_path/'db'/'archive.sqlite3'),
              'health_path':str(tmp_path/'db'/'health.json'),
              'oauth_client':str(tmp_path/'client.json'),
              'oauth_token':str(tmp_path/'token.json'),
              'session_secret':str(secret),
              'web_username':'admin','web_password_hash':password_hash,
              'enable_retention':False,'retention_gate':str(tmp_path/'retention.gate'),
              'web_host':'127.0.0.1','web_port':8766}
    file = tmp_path / 'config.json'
    file.write_text(json.dumps(config))
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(file))
    sys.modules.pop('gmail_archive.web', None)
    web = importlib.import_module('gmail_archive.web')
    monkeypatch.setattr(web.Storage, 'check', lambda self: (_ for _ in ()).throw(RuntimeError('write check invoked')))
    monkeypatch.setattr(web.Storage, 'check_readonly', lambda self: None)
    msg_id = 'readonly1234'
    raw = b'From: sender@example.net\r\nSubject: Read only\r\n\r\nBody\r\n'
    sha = hashlib.sha256(raw).hexdigest()
    obj = root / 'objects' / msg_id[:2] / f'{msg_id}.eml'
    obj.parent.mkdir(parents=True)
    obj.write_bytes(raw)
    meta = root / 'metadata' / msg_id[:2] / f'{msg_id}.json'
    meta.parent.mkdir(parents=True)
    meta.write_text(json.dumps({'id':msg_id,'sha256':sha,'size':len(raw),'label_ids':[]}))
    with contextlib.closing(connection(web.CFG)) as db:
        db.execute("""INSERT INTO messages(gmail_id,thread_id,internal_ms,byte_size,sha256,labels_json,subject,sender,relpath,archived_at,verified_at,last_seen_at,last_seen_run,remote_present,trashed_at,local_deleted,local_deleted_at,sync_excluded)
                      VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,NULL,0,NULL,0)""",
                   (msg_id,'t1',1_700_000_000_000,len(raw),sha,'[]','Read only','sender@example.net',str(obj.relative_to(root)),1,1,1,1))
        db.commit()
    with TestClient(web.app) as client:
        login = client.get('/login')
        token = re.search(r'name="token" value="([^" ]+)"', login.text).group(1)
        client.post('/login', data={'username':'admin','password':'strong-test-password','token':token})
        download = client.get(f'/messages/{msg_id}/download')
        assert download.status_code == 200 and download.content == raw
        preview = client.get(f'/messages/{msg_id}/preview')
        assert preview.status_code == 200


def test_gui_italian_accents_regression_guard():
    base = Path(__file__).resolve().parent.parent
    files = [base / 'gmail_archive' / 'web.py', *sorted((base / 'templates').glob('*.html'))]
    forbidden = (
        'Integrita', 'integrita', 'Una etichetta disabilitata', 'almeno una etichetta',
        ' piu ', ' gia ', ' puo ', ' verra ',
    )
    for path in files:
        text = path.read_text(encoding='utf-8')
        for token in forbidden:
            assert token not in text, f'{token!r} presente in {path.name}'
