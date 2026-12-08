"""Managed multi-account upgrade and live dashboard regression tests (synthetic data)."""
import contextlib
import json
import re
import sys
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient

from gmail_archive import core, setup, storage, worker
from gmail_archive.accounts import account_config, account_ids
from test_archive import FakeGmail
from test_portable import csrf, setup_form


@pytest.fixture
def instance(tmp_path, monkeypatch):
    from gmail_archive.runtime import create_app
    root = tmp_path / 'local'
    root.mkdir()
    state = tmp_path / 'state'
    path = state / 'config.json'
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG', str(path))
    monkeypatch.setenv('GB_LOCAL_ROOT', str(root))
    monkeypatch.setenv('GB_PUBLIC_URL', 'https://backup.example.net')
    monkeypatch.delitem(sys.modules, 'gmail_archive.web', raising=False)
    exchanged = []
    def exchange(draft, code):
        exchanged.append((draft['conf']['account'], code))
        if code == 'wrong-account':
            raise core.ArchiveError('Authorized account differs')
        return {'token': 'synthetic-' + code, 'refresh_token': 'synthetic-refresh-' + code,
                'client_id': draft['client_id'], 'client_secret': draft['client_secret']}, FakeGmail().labels()
    monkeypatch.setattr(setup, 'exchange_code', exchange)
    with TestClient(create_app(), base_url='https://backup.example.net', client=('127.0.0.1',50000)) as client:
        initial = client.get('/setup')
        unlocked = client.post('/setup/unlock', data={'token':csrf(initial), 'bootstrap':(state/'bootstrap-token').read_text().strip()})
        auth = client.post('/setup/configure', data=setup_form(csrf(unlocked)), follow_redirects=False)
        client.get('/setup/oauth/callback', params={'state':parse_qs(urlsplit(auth.headers['location']).query)['state'][0], 'code':'primary'})
        finished = client.post('/setup/finish', data={'token':csrf(client.get('/setup')), 'label':['INBOX','Label_1','Label_2']},follow_redirects=False)
        assert finished.status_code == 303
        login = client.get('/login')
        result = client.post('/login', data={'username':'admin','password':'strong-test-password','token':csrf(login)})
        assert result.status_code == 200
        yield client, path, root, exchanged


def add_form(client, *, email='second@example.net', target='second'):
    return {'token':csrf(client.get('/accounts')), 'account':email, 'storage_kind':'local', 'storage_path':target,
            'timezone':'Europe/Rome', 'run_at':'03:45'}


def add_account(client, path):
    start = client.post('/accounts/add', data=add_form(client), follow_redirects=False)
    assert start.status_code == 303 and start.headers['location'].startswith(setup.AUTH_URL)
    params = parse_qs(urlsplit(start.headers['location']).query)
    assert params['redirect_uri'] == ['https://backup.example.net/setup/oauth/callback']
    assert params['code_challenge_method'] == ['S256']
    assert not list(account_ids(path))
    denied = client.get('/setup/oauth/callback', params={'state':'invalid', 'code':'wrong'}, follow_redirects=False)
    assert denied.headers['location'] == '/accounts?error=add'
    assert not list(account_ids(path))
    result = client.get('/setup/oauth/callback', params={'state':params['state'][0], 'code':'secondary'}, follow_redirects=False)
    key, = account_ids(path)
    assert result.headers['location'] == '/a/' + key + '/settings?added=1'
    return key


class SecondGmail(FakeGmail):
    def profile(self):
        return {'emailAddress':'second@example.net', 'historyId':'4000'}


def test_add_account_preserves_existing_and_isolates_jobs(instance, monkeypatch):
    client, path, root, exchanged = instance
    original_config = path.read_bytes()
    primary = account_config(path)
    original_token = primary.oauth_token.read_bytes()
    first = FakeGmail()
    second = SecondGmail(payload=b'From: another@example.net\r\nSubject: Second account only\r\n\r\nSecond payload\r\n')
    # The first account may already contain mail when upgrading DEV4.
    assert core.do_sync(primary, api_override=first, force_full=True) == 0
    before_marker = (root/'mail'/storage.MARKER).read_bytes()
    assert client.post('/accounts/add', data={**add_form(client),'token':'bad'}, follow_redirects=False).status_code == 403
    for form in (add_form(client,email=primary.account), add_form(client,target='mail'), add_form(client,target='mail/nested')):
        denied=client.post('/accounts/add',data=form,follow_redirects=False)
        assert denied.headers['location']=='/accounts?error=config'
    assert not list(account_ids(path))
    key=add_account(client,path)
    prefix='/a/'+key
    other=account_config(path,key)
    assert original_config == path.read_bytes() and original_token == primary.oauth_token.read_bytes()
    assert (root/'mail'/storage.MARKER).read_bytes() == before_marker
    assert other.db_path != primary.db_path and other.oauth_token != primary.oauth_token
    assert other.archive_id != primary.archive_id and other.storage['path']=='second'
    assert not other.schedule_enabled and other.timezone=='Europe/Rome' and not other.enable_retention
    assert (root/'second'/storage.MARKER).read_bytes()!=before_marker
    assert exchanged == [('example@gmail.com','primary'),('second@example.net','secondary')]
    # Both archives can contain the same Gmail ID without sharing objects or catalog rows.
    home=client.get('/')
    page=client.get(prefix+'/')
    assert 'second@example.net' in page.text and 'example@gmail.com' not in page.text
    assert 'action="'+prefix+'/sync"' in page.text and 'href="'+prefix+'/messages"' in page.text
    assert 'action="/sync"' in home.text
    main_csrf=re.search(r'action="/sync"><input[^>]*value="([^"]+)"',home.text).group(1)
    other_csrf=re.search(r'action="'+prefix+r'/sync"><input[^>]*value="([^"]+)"',page.text).group(1)
    assert main_csrf != other_csrf
    assert client.post(prefix+'/sync',data={'token':main_csrf,'full':'1'},follow_redirects=False).status_code==403
    assert client.post('/sync',data={'token':other_csrf,'full':'1'},follow_redirects=False).status_code==403
    assert client.get('/a/'+'f'*32+'/').status_code==503
    queued=client.post(prefix+'/sync',data={'token':other_csrf,'full':'1'},follow_redirects=False)
    assert queued.headers['location'].startswith(prefix+'/?queued=yes')
    with contextlib.closing(core.connection(primary)) as db:
        assert db.execute('SELECT count(*) FROM requests').fetchone()[0]==0
    with contextlib.closing(core.connection(other)) as db:
        assert db.execute("SELECT reason FROM requests WHERE state='QUEUED'").fetchone()[0]=='manual-web-full'
    monkeypatch.setattr(core,'GmailAPI',lambda cfg: second if cfg.account==other.account else first)
    assert worker.process_one(other)
    assert client.get('/messages/'+first.id+'/download').content==first.raw
    assert client.get(prefix+'/messages/'+second.id+'/download').content==second.raw
    assert first.raw != second.raw
    with contextlib.closing(core.connection(other)) as db:
        assert db.execute('SELECT state FROM requests').fetchone()[0]=='DONE'
        assert core.get_state(db,'history_id')=='4000'
    with contextlib.closing(core.connection(primary)) as db:
        assert core.get_state(db,'history_id')=='1000'
    # Renew the second account with the same registered callback, not the primary token.
    settings=client.get(prefix+'/settings')
    token=re.search(r'action="'+prefix+r'/settings">\s*<input[^>]*value="([^"]+)"',settings.text).group(1)
    start=client.post(prefix+'/settings/oauth/start',data={'token':token},follow_redirects=False)
    state=parse_qs(urlsplit(start.headers['location']).query)['state'][0]
    renewed=client.get('/setup/oauth/callback',params={'state':state,'code':'second-renew'},follow_redirects=False)
    assert renewed.headers['location']==prefix+'/settings?oauth=ok'
    assert b'second-renew' in account_config(path, key).oauth_token.read_bytes() and original_token==primary.oauth_token.read_bytes()
    # Root form token still logs out from any account page.
    assert client.post('/logout',data={'token':main_csrf},follow_redirects=False).status_code==303
    assert client.get(prefix+'/',follow_redirects=False).headers['location']=='/login'


def test_live_regions_and_session_cookie_isolation(instance):
    client,path,root,exchanged=instance
    cfg=account_config(path)
    before=client.get('/',headers={'X-GB-Live':'1'})
    assert 'data-live="metrics"' in before.text and 'Backup completo' in before.text
    assert 'set-cookie' not in before.headers and 'no-store'==before.headers['cache-control']
    csp=before.headers['content-security-policy']
    assert "script-src 'self'" in csp and "connect-src 'self'" in csp and "'unsafe-inline'" not in csp
    with contextlib.closing(core.connection(cfg)) as db:
        run=core.start_run(db,'manual-web-full','FULL')
        core.increment(db,run,examined=17,downloaded=8,verified=8)
    for url,marker in (('/', 'dashboard'),('/runs','runs'),('/runs/'+str(run),'run-'+str(run))):
        response=client.get(url,headers={'X-GB-Live':'1'})
        assert response.status_code==200 and 'data-live-page="'+marker+'"' in response.text
        assert 'In esecuzione' in response.text and '17' in response.text and '8' in response.text
        assert 'set-cookie' not in response.headers
    with contextlib.closing(core.connection(cfg)) as db:
        core.finish_run(db,run,'SUCCESS','test complete')
    assert 'Completato' in client.get('/runs/'+str(run),headers={'X-GB-Live':'1'}).text
    assert 'script-src' not in client.get('/settings').headers['content-security-policy']
    assert client.get('/static/favicon.svg').status_code==200
    assert client.get('/static/live.js').status_code==200


def test_live_javascript_harness():
    import shutil
    import subprocess
    from pathlib import Path
    node=shutil.which('node')
    if not node:
        pytest.skip('Node.js unavailable')
    subprocess.run([node, str(Path(__file__).with_name('live.test.js'))],check=True,timeout=10)


def test_failed_new_account_oauth_never_registers(instance):
    client,path,root,exchanged=instance
    primary=path.read_bytes()
    marker=(root/'mail'/storage.MARKER).read_bytes()
    r=client.post('/accounts/add',data=add_form(client),follow_redirects=False)
    state=parse_qs(urlsplit(r.headers['location']).query)['state'][0]
    r=client.get('/setup/oauth/callback',params={'state':state,'code':'wrong-account'},follow_redirects=False)
    assert r.headers['location']=='/accounts?error=add'
    assert not list(account_ids(path)) and not (root/'second').exists()
    assert path.read_bytes()==primary and (root/'mail'/storage.MARKER).read_bytes()==marker
    assert not (path.parent/'account-add.pending.json').exists()

def test_notification_dismissal_is_account_scoped(instance):
    from gmail_archive.notifications import recent_failures
    client, path, _, _ = instance
    primary = account_config(path)
    key = add_account(client, path)
    prefix = '/a/' + key
    other = account_config(path, key)
    for cfg in (primary, other):
        with contextlib.closing(core.connection(cfg)) as db:
            run = core.start_run(db, 'manual', 'FULL')
            assert run == 1
            core.finish_run(db, run, 'FAILED', 'synthetic')
    first = csrf(client.get('/'))
    second = re.search(r'action="'+prefix+r'/notifications/dismiss">\s*<input[^>]*value="([^"]+)"',client.get(prefix + '/').text).group(1)
    assert first != second
    assert client.post(prefix + '/notifications/dismiss', data={
        'token':first,'kind':'all'}, follow_redirects=False).status_code == 403
    response = client.get(prefix + '/')
    assert 'Elimina tutte' in response.text and 'Elimina notifica' in response.text
    result = client.post(prefix + '/notifications/dismiss', data={
        'token':second,'kind':'run','failure_id':'1','return_to':'//evil.example'}, follow_redirects=False)
    assert result.headers['location'] == prefix + '/runs?notifications=open'
    assert recent_failures(other)['count'] == 0
    assert recent_failures(primary)['count'] == 1
    assert 'Nessuna operazione in errore' in client.get(prefix + '/').text
    assert 'Elimina tutte' in client.get('/').text

def test_cleanup_policy_requires_consent_and_is_account_scoped(instance):
    client, path, _, _ = instance
    primary = account_config(path)
    key = add_account(client, path)
    prefix = '/a/' + key
    other = account_config(path, key)
    assert primary.cleanup_days == other.cleanup_days == 0
    page = client.get(prefix + '/settings')
    token = re.search(r'action="'+prefix+r'/settings/cleanup">\s*<input[^>]*value="([^"]+)"',page.text).group(1)
    form = {'token':token,'enabled':'1','days':'90','batch':'20'}
    denied = client.post(prefix + '/settings/cleanup',data=form,follow_redirects=False)
    assert denied.headers['location'] == prefix + '/settings?cleanup=blocked'
    assert account_config(path,key).cleanup_days == 0
    wrong = client.post('/settings/cleanup',data={**form,'confirm':'protect-local-and-trash'},follow_redirects=False)
    assert wrong.status_code == 403
    result = client.post(prefix+'/settings/cleanup',data={**form,'confirm':'protect-local-and-trash'},follow_redirects=False)
    assert result.headers['location'] == prefix+'/settings?cleanup=saved'
    assert account_config(path).cleanup_days == 0
    assert account_config(path,key).cleanup_days == 90
    assert account_config(path,key).max_trash_per_run == 20
    disabled = client.post(prefix+'/settings/cleanup',data={'token':token},follow_redirects=False)
    assert disabled.headers['location'] == prefix+'/settings?cleanup=saved'
    assert account_config(path,key).cleanup_days == 0


def test_backup_ui_and_fresh_restore(instance,monkeypatch,tmp_path):
    from gmail_archive import backup_policy,exclusions
    from gmail_archive.runtime import create_app
    client,path,root,exchanged=instance
    cfg=account_config(path)
    fake=FakeGmail()
    assert core.do_sync(cfg,api_override=fake,force_full=True)==0
    rules=[dict(field='subject',operator='contains',pattern='synthetic rule',case_sensitive=False,enabled=True)]
    exclusions.save_rules(cfg,rules)
    with contextlib.closing(core.connection(cfg)) as db:
        core.set_state(db,'sync_unavailable:synthetic9876',core.now())
        db.commit()
    page=client.get('/backups')
    assert page.status_code==200 and 'backup locale non protegge' in page.text
    form={'token':csrf(page),'storage_kind':'local','storage_path':'instance-backups',
          'backup_time':'04:30','backup_timezone':'UTC'}
    assert client.post('/backups/settings',data={**form,'token':'bad'},follow_redirects=False).status_code==403
    assert client.post('/backups/settings',data=form,follow_redirects=False).headers['location']=='/backups?error=1'
    assert backup_policy.policy(path) is None
    assert client.post('/backups/settings',data={**form,'ack_local':'1'},follow_redirects=False).headers['location']=='/backups?saved=1'
    assert client.post('/backups/run',data={'token':csrf(client.get('/backups'))},follow_redirects=False).status_code==303
    assert backup_policy.status(path)['state']=='QUEUED'
    assert backup_policy.tick(path)
    status=backup_policy.status(path)
    assert status['state']=='DONE'
    entry,=status['completed']
    assert entry['id'] in client.get('/backups').text
    # Fresh setup with an empty state volume and a new archive namespace.
    new=tmp_path/'recovery-state'/'config.json'
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(new))
    monkeypatch.delitem(sys.modules,'gmail_archive.web',raising=False)
    before=list(exchanged)
    with TestClient(create_app(),base_url='https://backup.example.net',client=('127.0.0.1',50000)) as recovered:
        assert recovered.get('/setup/restore',follow_redirects=False).headers['location']=='/setup'
        unlocked=recovered.post('/setup/unlock',data={'token':csrf(recovered.get('/setup')),
                    'bootstrap':(new.parent/'bootstrap-token').read_text().strip()})
        assert unlocked.status_code==200
        page=recovered.get('/setup/restore')
        assert page.status_code==200 and 'source_storage_kind' in page.text and 'target_storage_kind' in page.text
        fields={'token':csrf(page),'source_storage_kind':'local','source_storage_path':'instance-backups',
            'target_storage_kind':'local','target_storage_path':'recovered-mail',
            'backup_id':entry['id'],'manifest_sha256':entry['manifest_sha256'],
            'new_password':'new-test-administrator','repeat_password':'new-test-administrator','confirm_fresh':'1'}
        denied=recovered.post('/setup/restore',data={**fields,'token':'bad'},follow_redirects=False)
        assert denied.status_code==403 and not new.exists()
        result=recovered.post('/setup/restore',data=fields,follow_redirects=False)
        assert result.status_code==303 and result.headers['location']=='/login',result.text
        assert exchanged==before
        restored=account_config(new)
        assert restored.restore_pending and not restored.oauth_token.exists() and not restored.schedule_enabled
        with contextlib.closing(core.connection(restored)) as db:
            assert exclusions.read_rules(db)==rules
            assert core.unavailable_count(db)==1
        login=recovered.get('/login')
        result=recovered.post('/login',data={'username':'admin','password':'new-test-administrator','token':csrf(login)})
        assert result.status_code==200
        assert recovered.get('/messages/'+fake.id+'/download').content==fake.raw
        assert recovered.post('/sync',data={'token':csrf(recovered.get('/'))},follow_redirects=False).status_code==409
        assert recovered.get('/settings').status_code==200


def test_backup_daily_slot():
    import datetime as dt
    from gmail_archive.backup_policy import due_slot
    policy={'enabled':True,'timezone':'Europe/Rome','time':'04:30'}
    assert due_slot(policy,dt.datetime(2026,1,1,3,29,tzinfo=dt.timezone.utc))==''
    assert due_slot(policy,dt.datetime(2026,1,1,3,30,tzinfo=dt.timezone.utc))=='2026-01-01'
    assert due_slot({**policy,'enabled':False},dt.datetime(2026,1,1,4,0,tzinfo=dt.timezone.utc))==''


@pytest.mark.parametrize('schedule_enabled',[False,True])
def test_add_account_after_recovery_does_not_inherit_pending(instance, schedule_enabled):
    from gmail_archive.accounts import start_add, complete_add
    client, path, root, exchanged = instance
    raw=json.loads(path.read_text())
    raw.update(restore_pending=True,restored_schedule_enabled=True,
               restored_cleanup_days=365,schedule_enabled=False,cleanup_days=0)
    setup.save_json(path,raw)
    before=path.read_bytes()
    form=add_form(client)
    form.update(client_id='synthetic-client.apps.googleusercontent.com',
                client_secret='synthetic-secret')
    if schedule_enabled:form['schedule_enabled']='on'
    expected=setup.schedule_fields(form)['schedule_enabled']
    draft_id,url=start_add(path,form)
    state=parse_qs(urlsplit(url).query)['state'][0]
    key=complete_add(path,draft_id,state,'secondary',None)
    other=account_config(path,key)
    assert not other.restore_pending and other.cleanup_days==0
    assert other.schedule_enabled==expected
    actual=json.loads(other.config_source.read_text())
    assert 'restored_schedule_enabled' not in actual and 'restored_cleanup_days' not in actual
    assert account_config(path).restore_pending and path.read_bytes()==before


def test_label_page_does_not_write_preferences(instance):
    client,path,root,exchanged=instance
    cfg=account_config(path)
    with contextlib.closing(core.connection(cfg)) as db:
        db.execute('UPDATE label_prefs SET updated_at=1')
        db.commit()
        before=[tuple(r) for r in db.execute('SELECT * FROM label_prefs ORDER BY label_id')]
    assert client.get('/labels').status_code==200
    with contextlib.closing(core.connection(cfg)) as db:
        assert before==[tuple(r) for r in db.execute('SELECT * FROM label_prefs ORDER BY label_id')]


@pytest.mark.parametrize('lang',['en','it','es','fr'])
def test_account_page_has_no_withdrawn_pst_link(instance,lang):
    from gmail_archive import __version__
    client,path,root,exchanged=instance
    add_account(client,path)
    page=client.get('/accounts',params={'lang':lang})
    assert page.status_code==200
    assert '/exports/pst' not in page.text and '/static/app.css?v='+__version__ in page.text


def test_backup_policy_probe_failure_preserves_previous(instance,monkeypatch):
    from gmail_archive import backup_policy
    from gmail_archive.backup_transport import Repository
    client,path,root,exchanged=instance
    form={'token':csrf(client.get('/backups')),'storage_kind':'local','storage_path':'instance-backups',
          'backup_time':'04:30','backup_timezone':'UTC','ack_local':'1'}
    backup_policy.save_policy(path,form)
    old=(path.parent/backup_policy.POLICY).read_bytes()
    def denied(self):raise OSError('synthetic write permission denied')
    monkeypatch.setattr(Repository,'probe',denied)
    with pytest.raises(OSError):backup_policy.save_policy(path,{**form,'backup_time':'05:30'})
    assert (path.parent/backup_policy.POLICY).read_bytes()==old


def test_backup_completion_reconciled_without_second_upload(instance,monkeypatch):
    from gmail_archive import backup_policy
    client,path,root,exchanged=instance
    cfg=account_config(path)
    assert core.do_sync(cfg,api_override=FakeGmail(),force_full=True)==0
    form={'token':csrf(client.get('/backups')),'storage_kind':'local','storage_path':'instance-backups',
          'backup_time':'04:30','backup_timezone':'UTC','ack_local':'1'}
    backup_policy.save_policy(path,form)
    backup_policy.queue_backup(path)
    real=backup_policy.save_json
    def interrupt(target,value):
        if target.name==backup_policy.STATUS and value['state']=='DONE':
            raise OSError('synthetic interruption after remote completion')
        return real(target,value)
    monkeypatch.setattr(backup_policy,'save_json',interrupt)
    with pytest.raises(OSError):backup_policy.tick(path)
    interrupted=backup_policy.status(path)
    assert interrupted['state']=='RUNNING'
    backup_id=interrupted['attempt_id']
    assert (root/'instance-backups'/'snapshots'/backup_id/'COMPLETE.json').is_file()
    monkeypatch.setattr(backup_policy,'save_json',real)
    assert backup_policy.tick(path)
    result=backup_policy.status(path)
    assert result['state']=='DONE' and result['completed'][0]['id']==backup_id
    assert result['completed'][0]['reconciled'] is True
    assert [p.name for p in (root/'instance-backups'/'snapshots').iterdir()]==[backup_id]


def test_resume_partial_account_with_fresh_oauth(instance, monkeypatch):
    from gmail_archive import accounts
    client, path, root, exchanged = instance
    before = path.read_bytes()
    form = add_form(client)
    draft, url = accounts.start_add(path, form)
    state = parse_qs(urlsplit(url).query)['state'][0]
    real = accounts.init_db
    def interrupt(cfg):
        raise OSError('synthetic interruption after marker and credentials')
    monkeypatch.setattr(accounts, 'init_db', interrupt)
    with pytest.raises(OSError):
        accounts.complete_add(path, draft, state, 'first-attempt', None)
    assert not list(account_ids(path))
    key, pending = next(accounts.pending_accounts(path))
    marker = (root/'second'/storage.MARKER).read_bytes()
    assert marker == storage.marker_bytes('second@example.net', pending['archive_id'])
    with pytest.raises(FileNotFoundError):
        accounts.complete_add(path, draft, state, 'replayed', None)
    assert exchanged[-1] == ('second@example.net', 'first-attempt')
    for conflicting in (add_form(client,email='other@example.net'),
                        add_form(client,target='different'),
                        add_form(client,email='other@example.net',target='second/nested')):
        with pytest.raises(core.ArchiveError):
            accounts.start_add(path, conflicting)
    monkeypatch.setattr(accounts, 'init_db', real)
    draft2, url2 = accounts.start_add(path, form)
    state2 = parse_qs(urlsplit(url2).query)['state'][0]
    assert draft2 != draft and state2 != state
    assert accounts.complete_add(path, draft2, state2, 'second-attempt', None) == key
    assert list(account_ids(path)) == [key] and not list(accounts.pending_accounts(path))
    assert account_config(path, key).archive_id == pending['archive_id']
    assert (root/'second'/storage.MARKER).read_bytes() == marker
    assert path.read_bytes() == before


def test_pending_onboarding_never_claims_foreign_marker(instance, monkeypatch):
    from gmail_archive import accounts
    client, path, root, _ = instance
    form = add_form(client)
    draft, url = accounts.start_add(path, form)
    state = parse_qs(urlsplit(url).query)['state'][0]
    storage.initialize_archive({'kind':'local','path':'second'}, 'foreign@example.net', 'f'*32)
    marker = (root/'second'/storage.MARKER).read_bytes()
    with pytest.raises(core.ArchiveError):
        accounts.complete_add(path, draft, state, 'first-attempt', None)
    draft, url = accounts.start_add(path, form)
    state = parse_qs(urlsplit(url).query)['state'][0]
    with pytest.raises(core.ArchiveError):
        accounts.complete_add(path, draft, state, 'retry', None)
    assert (root/'second'/storage.MARKER).read_bytes() == marker
    assert not list(account_ids(path))


def test_gui_mime_budgets_and_attachment_selection(instance, monkeypatch):
    from email.message import EmailMessage
    from gmail_archive import web
    message = EmailMessage()
    message.set_content('example body')
    message.add_attachment(b'first', maintype='application', subtype='octet-stream', filename='first.bin')
    message.add_attachment(b'second', maintype='application', subtype='octet-stream', filename='second.bin')
    raw = message.as_bytes()
    parsed = web._parse_gui_mime(raw)
    leaves = list(parsed.iter_attachments())
    def forbidden(*args, **kwargs):
        raise AssertionError('Attachment decoded during enumeration')
    original = leaves[0].get_payload
    monkeypatch.setattr(leaves[0], 'get_payload', forbidden)
    parts = web._downloadable_parts(parsed)
    monkeypatch.setattr(leaves[0], 'get_payload', original)
    assert [item[1] for item in parts] == ['first.bin', 'second.bin']
    assert parts[1][0].get_payload(decode=True) == b'second'
    monkeypatch.setattr(web, 'MIME_GUI_MAX', len(raw)-1)
    with pytest.raises(core.ArchiveError):
        web._parse_gui_mime(raw)
    monkeypatch.setattr(web, 'MIME_GUI_MAX', len(raw)+1)
    monkeypatch.setattr(web, 'MIME_PART_MAX', 3)
    with pytest.raises(core.ArchiveError):
        web._parse_gui_mime(raw)
    monkeypatch.setattr(web, 'MIME_PART_MAX', 512)
    monkeypatch.setattr(web, 'MIME_DEPTH_MAX', 0)
    with pytest.raises(core.ArchiveError):
        web._parse_gui_mime(raw)
    image = 'data:image/png;base64,AAAA'
    parser = web._EmailHTMLSanitizer({'x': image})
    parser.image_chars_remaining = len(image)
    parser.feed('<img src="cid:x"><img src="cid:x"><div style="width:100%;position:fixed;background:url(test);font-size:12px">ok</div>')
    rendered = parser.document()
    assert rendered.count(image) == 1
    assert 'position:' not in rendered and 'background:' not in rendered
    assert 'width:100%' in rendered and 'font-size:12px' in rendered


def test_missing_reusable_oauth_client_requires_explicit_credentials(instance):
    from gmail_archive.accounts import start_add
    client, path, root, exchanged = instance
    before=path.read_bytes()
    account_config(path).oauth_client.unlink()
    with pytest.raises((core.ArchiveError,OSError,ValueError,KeyError)):
        start_add(path,add_form(client))
    form=add_form(client)
    form.update(client_id='synthetic-client.apps.googleusercontent.com',client_secret='synthetic-secret')
    draft,url=start_add(path,form)
    assert draft and url.startswith(setup.AUTH_URL)
    assert path.read_bytes()==before
    assert not list(account_ids(path)) and not (root/'second').exists()


def test_managed_worker_cannot_claim_job_during_snapshot(instance):
    from gmail_archive.backup_lock import snapshot
    client,path,root,exchanged=instance
    cfg=account_config(path)
    accepted,job=worker.request_sync(cfg,'manual-web')
    assert accepted
    with snapshot(path.parent,exclusive=True):
        with pytest.raises(core.ArchiveError):
            worker.process_one(cfg,primary=path)
        with contextlib.closing(core.connection(cfg)) as db:
            assert db.execute('SELECT state FROM requests WHERE id=?',(job,)).fetchone()[0]=='QUEUED'


def test_expired_add_draft_removed_without_touching_pending_archive(instance,monkeypatch):
    from gmail_archive import accounts
    client,path,root,exchanged=instance
    draft,url=accounts.start_add(path,add_form(client))
    pending=path.parent/'account-add.pending.json'
    raw=json.loads(pending.read_text())
    raw['created']-=1900
    setup.save_json(pending,raw)
    partial=accounts.account_dir(path,raw['account_id'])
    partial.mkdir(parents=True,mode=0o700)
    setup.save_json(partial/'config.pending.json',raw['conf'])
    accounts.discard_expired_add(path)
    assert not pending.exists()
    assert (partial/'config.pending.json').exists()
    assert 'second@example.net' in client.get('/accounts').text
    with pytest.raises(core.ArchiveError):
        accounts.require_separate_destination(path,raw['conf']['storage'])


def test_request_body_mismatch_rejected_before_oauth(instance):
    client,path,root,exchanged=instance
    old=path.read_bytes()
    response=client.post('/accounts/add',content=b'account=invalid',
                         headers={'Content-Type':'application/x-www-form-urlencoded','Content-Length':'1'})
    assert response.status_code==413
    assert path.read_bytes()==old and not list(account_ids(path))
    assert not (path.parent/'account-add.pending.json').exists()


def test_dashboard_distinguishes_operation_states(instance):
    client,path,root,exchanged=instance
    cfg=account_config(path)
    with contextlib.closing(core.connection(cfg)) as db:
        sync=core.start_run(db,'manual','FULL')
        core.finish_run(db,sync,'FAILED','synthetic sync failure')
        audit=core.start_run(db,'manual','AUDIT')
        core.finish_run(db,audit,'SUCCESS','synthetic audit success')
        restore=core.start_run(db,'manual','RESTORE')
        core.finish_run(db,restore,'FAILED','synthetic restore failure')
        health=core.health_data(db,cfg)
    assert health['sync_state']=='FAILED' and health['audit_state']=='SUCCESS'
    assert health['restore_state']=='FAILED' and health['backup_state']=='IDLE'
    page=client.get('/?lang=en')
    assert page.status_code==200 and 'data-live="operation-states"' in page.text
    for label in ('Gmail synchronization','Instance backup'):
        assert label in page.text
    assert 'automatic deletion is not available' not in page.text.lower()

def test_streamed_zip_backup_and_failed_verification_never_complete(instance,monkeypatch):
    import hashlib
    import zipfile
    from gmail_archive import disaster_recovery as dr
    from gmail_archive.backup_lock import snapshot
    client,path,root,exchanged=instance
    cfg=account_config(path)
    fake=FakeGmail(payload=b'From: sender@example.test\r\nSubject: streamed ZIP\r\n\r\n'+b'x'*(3*1024*1024))
    assert core.do_sync(cfg,api_override=fake,force_full=True)==0
    opts={'kind':'local','path':'stream-backup'}
    original_get=storage.FilesystemBackend.get
    def no_eml_get(self,key,limit):
        assert not key.endswith('.eml'), 'Backup must stream EML instead of materializing it'
        return original_get(self,key,limit)
    monkeypatch.setattr(storage.FilesystemBackend,'get',no_eml_get)
    with snapshot(path.parent,exclusive=True):
        result=dr.backup(path,opts,allow_local=True)
    snapshots=root/'stream-backup'/'snapshots'
    complete=snapshots/result['id']
    assert (complete/'COMPLETE.json').is_file()
    assert result['messages']==1
    assert dr.verify_completed_receipt(path,opts,result['id'])==result
    parts=list(complete.glob('messages-*.zip'))
    assert len(parts)==1
    with zipfile.ZipFile(parts[0]) as z:
        names=[name for name in z.namelist() if name.endswith('.eml')]
        assert len(names)==1
        with z.open(names[0]) as eml:
            assert hashlib.file_digest(eml,'sha256').hexdigest()==hashlib.sha256(fake.raw).hexdigest()
    # Corrupt only the synthetic fixture: a hash mismatch must not publish
    # another completion marker or invalidate the preceding good snapshot.
    obj=root/'mail'/'objects'/fake.id[:2]/(fake.id+'.eml')
    assert obj.is_file()
    obj.write_bytes(fake.raw[:-1]+b'y')
    failed_id=dr.new_backup_id()
    with snapshot(path.parent,exclusive=True):
        with pytest.raises(core.ArchiveError):
            dr.backup(path,opts,allow_local=True,backup_id=failed_id)
    assert not (snapshots/failed_id/'COMPLETE.json').exists()
    assert (complete/'COMPLETE.json').is_file()
    assert dr.verify_completed_receipt(path,opts,result['id'])==result
    assert obj.read_bytes()==fake.raw[:-1]+b'y'



def test_manual_update_check_and_account_exclusions(instance,monkeypatch):
    from gmail_archive import update_check,exclusions
    client,path,root,exchanged=instance
    calls=[]
    def latest():
        calls.append(1)
        return '9.9.9'
    monkeypatch.setattr(update_check.CHECK,'last_attempt',None)
    monkeypatch.setattr(update_check.CHECK,'latest',None)
    monkeypatch.setattr(update_check.CHECK,'failed',False)
    monkeypatch.setattr(update_check,'latest_stable',latest)
    page=client.get('/updates?lang=en')
    assert page.status_code==200 and not calls
    sidebar=page.text.split('<aside class="sidebar">',1)[1].split('</aside>',1)[0]
    assert sidebar.index('href="/security"')<sidebar.index('href="/updates"')
    assert 'Check for updates' in sidebar
    assert client.post('/updates',data={'token':'bad'}).status_code==403
    result=client.post('/updates',data={'token':csrf(page)})
    assert result.status_code==200 and 'https://hub.docker.com/r/fdm91/gmail-backupper/tags' in result.text
    assert calls==[1]
    key=add_account(client,path)
    prefix='/a/'+key
    primary=client.get('/exclusions?lang=en')
    secondary=client.get(prefix+'/exclusions')
    assert primary.status_code==secondary.status_code==200
    data={'token':csrf(primary),'action':'add','field':'sender','operator':'contains','pattern':'synthetic.test','revision':exclusions.rule_revision([])}
    assert client.post(prefix+'/exclusions',data=data).status_code==403
    # Logout uses root CSRF even on the secondary account. Select the actual
    # account-scoped form token, not the first input in the document.
    form=secondary.text.split('action="'+prefix+'/exclusions"',1)[1]
    data['token']=re.search(r'name="token" value="([^"]+)"',form).group(1)
    assert data['token']!=csrf(primary)
    result=client.post(prefix+'/exclusions',data=data,follow_redirects=False)
    assert result.status_code==303 and result.headers['location'].startswith(prefix+'/exclusions')
    with contextlib.closing(core.connection(account_config(path,key))) as db:
        assert exclusions.read_rules(db)[0]['pattern']=='synthetic.test'
    with contextlib.closing(core.connection(account_config(path))) as db:
        assert exclusions.read_rules(db)==[]


def test_backup_barrier_returns_localized_response(instance):
    from gmail_archive.backup_lock import snapshot
    client,path,root,exchanged=instance
    page=client.get('/?lang=it')
    token=csrf(page)
    with snapshot(path.parent,exclusive=True):
        response=client.post('/sync',data={'token':token},follow_redirects=False)
        assert response.status_code==409
        assert 'Backup o ripristino in corso' in response.text
