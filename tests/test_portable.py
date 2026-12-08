"""Development tests for portable deployment. No real mailbox, NAS or cloud bucket."""
import contextlib
import dataclasses
import hashlib
import json
import os
import re
import secrets
import sys
import types
from pathlib import Path
from urllib.parse import parse_qs,urlsplit

import pytest
from fastapi.testclient import TestClient
from starlette.datastructures import FormData

from gmail_archive import core,setup,storage
from gmail_archive.core import ArchiveError,Storage,connection,do_sync,verify_archive
from test_archive import FakeGmail


def local_options(path='mail'):
    return {'kind':'local','path':path}


def managed_config(tmp_path,monkeypatch,options=None):
    root=tmp_path/'local';root.mkdir(exist_ok=True)
    monkeypatch.setenv('GB_LOCAL_ROOT',str(root))
    state=tmp_path/'state';state.mkdir(exist_ok=True)
    options=options or local_options()
    archive_id='f'*32
    cfg=core.Config(account='example@gmail.com',archive_root=tmp_path/'logical',db_path=state/'archive.sqlite3',
        health_path=state/'health.json',oauth_client=state/'client.json',oauth_token=state/'token.json',
        session_secret=state/'session.key',web_username='admin',web_password_hash='',enable_retention=False,
        retention_gate=state/'retention.gate',retention_years=2,max_trash_per_run=10,protected_labels=(),
        full_rescan_days=7,run_at='03:45',web_host='127.0.0.1',web_port=8766,storage=options,archive_id=archive_id)
    storage.initialize_archive(options,cfg.account,archive_id)
    return cfg


def row_for(cfg,msg_id):
    with contextlib.closing(connection(cfg)) as db:
        return db.execute('SELECT * FROM messages WHERE gmail_id=?',(msg_id,)).fetchone()


def test_local_full_incremental_audit_restore_delete(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    store=Storage(cfg);row=row_for(cfg,fake.id)
    assert store.read_verified(row)==fake.raw
    assert store.presence(fake.id)==(True,True)
    assert verify_archive(cfg)==0
    fake.label_ids=['INBOX']
    assert do_sync(cfg,api_override=fake)==0
    assert json.loads(row_for(cfg,fake.id)['labels_json'])==['INBOX']
    fake.present=False
    assert do_sync(cfg,api_override=fake)==0
    assert row_for(cfg,fake.id)['remote_present']==0
    assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]==0
    assert fake.calls_to_insert==1
    assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]!=0
    assert fake.calls_to_insert==1 and fake.calls_to_trash==0
    core.delete_local_message(cfg,fake.id)
    assert store.presence(fake.id)==(False,False)


def test_archive_identity_and_corruption(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    store=Storage(cfg);row=row_for(cfg,fake.id)
    root=tmp_path/'local'/'mail'
    with pytest.raises(ArchiveError):storage.initialize_archive(cfg.storage,cfg.account,'a'*32)
    p=root/'objects'/fake.id[:2]/(fake.id+'.eml');p.write_bytes(b'changed')
    assert not store.verified(row)
    with pytest.raises(ArchiveError):store.read_verified(row)
    assert verify_archive(cfg)!=0
    (root/storage.MARKER).unlink()
    assert do_sync(cfg,api_override=fake,force_full=True)!=0
    assert not (root/storage.MARKER).exists()


def test_nonempty_and_traversal_and_symlink(tmp_path,monkeypatch):
    base=tmp_path/'local';base.mkdir();monkeypatch.setenv('GB_LOCAL_ROOT',str(base))
    (base/'occupied').mkdir();(base/'occupied'/'other.txt').write_text('keep')
    with pytest.raises((ArchiveError,OSError)):storage.initialize_archive(local_options('occupied'),'example@gmail.com','a'*32)
    assert (base/'occupied'/'other.txt').read_text()=='keep'
    for value in ('../escape','a/../b','/../../etc','a//b',''):
        with pytest.raises(ArchiveError):storage.normalize_options('local',{'path':value})
    outside=tmp_path/'outside';outside.mkdir();(base/'link').symlink_to(outside,target_is_directory=True)
    with pytest.raises(ArchiveError):storage.initialize_archive(local_options('link/mail'),'example@gmail.com','a'*32)
    assert not list(outside.iterdir())


def test_nfs_no_local_fallback_then_simulated_mount(tmp_path,monkeypatch):
    root=tmp_path/'nfs';root.mkdir();monkeypatch.setenv('GB_NFS_ROOT',str(root))
    opts={'kind':'nfs','path':'mail'}
    monkeypatch.setattr(storage,'nfs_mount_type',lambda _: 'ext4')
    with pytest.raises(ArchiveError):storage.initialize_archive(opts,'example@gmail.com','a'*32)
    assert not list(root.iterdir())
    monkeypatch.setattr(storage,'nfs_mount_type',lambda _: 'nfs4')
    cfg=managed_config(tmp_path,monkeypatch,opts);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    assert verify_archive(cfg)==0
    monkeypatch.setattr(storage,'nfs_mount_type',lambda _: 'ext4')
    assert verify_archive(cfg)!=0


def test_managed_label_filter_keeps_existing_and_retention_disabled(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    core.set_label_enabled(cfg,'Label_1',False)
    assert core.purge_disabled_label(cfg,'Label_1')==0
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    assert Storage(cfg).verified(row_for(cfg,fake.id))
    assert row_for(cfg,fake.id)['sync_excluded']==0
    bad=dataclasses.replace(cfg,enable_retention=True)
    assert do_sync(bad,api_override=fake,force_full=True)!=0
    assert fake.calls_to_trash==0


def test_restore_ambiguous_insert_is_not_retried(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    fake.present=False
    def ambiguous(raw):
        fake.calls_to_insert+=1
        raise ArchiveError('outcome unknown')
    fake.insert_raw=ambiguous
    assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]!=0
    assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]!=0
    assert fake.calls_to_insert==1


def test_sftp_backend_roundtrip_and_pinning(tmp_path,monkeypatch):
    # Exercise SFTP client contract with a filesystem-backed fake transport.
    # This is not a real SSH server or a Paramiko integration test.
    root=tmp_path/'ssh';root.mkdir()
    host_key=b'test-host-key'
    import base64
    fingerprint='SHA256:'+base64.b64encode(hashlib.sha256(host_key).digest()).decode().rstrip('=')
    class Session:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def get_channel(self):return self
        def settimeout(self,*args):pass
        def local(self,p):return root/p.lstrip('/')
        def lstat(self,p):return self.local(p).lstat()
        def mkdir(self,p,mode=0o700):self.local(p).mkdir(mode=mode)
        def listdir(self,p):return os.listdir(self.local(p))
        def open(self,p,mode):return self.local(p).open('xb' if mode=='wx' else mode)
        def chmod(self,p,mode):self.local(p).chmod(mode)
        def posix_rename(self,a,b):os.replace(self.local(a),self.local(b))
        def remove(self,p):self.local(p).unlink()
    connections=[]
    class SSHClient:
        def set_missing_host_key_policy(self,p):self.policy=p
        def connect(self,host,**kwargs):
            assert not kwargs['allow_agent'] and not kwargs['look_for_keys']
            connections.append(host)
            self.policy.missing_host_key(self,host,types.SimpleNamespace(asbytes=lambda:host_key))
        def open_sftp(self):return Session()
        def close(self):pass
    monkeypatch.setitem(sys.modules,'paramiko',types.SimpleNamespace(SSHClient=SSHClient,MissingHostKeyPolicy=object))
    opts=storage.normalize_options('sftp',{'path':'/backup/mail','host':'nas.example.net','username':'backup','port':22,'password':'synthetic-password','fingerprint':fingerprint})
    with pytest.raises(ArchiveError):storage.initialize_archive({**opts,'fingerprint':'SHA256:'+'x'*43},'example@gmail.com','a'*32)
    assert not list(root.iterdir())
    cfg=managed_config(tmp_path,monkeypatch,opts);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    assert Storage(cfg).read_verified(row_for(cfg,fake.id))==fake.raw
    b=Storage(cfg).backend
    before=len(connections)
    with b.job_scope():
        assert b.get(storage.MARKER,1024)
        assert b.get(storage.MARKER,1024)
    assert len(connections)==before+1
    assert b._channel is None
    assert b.get(storage.MARKER,1024)
    assert len(connections)==before+2
    before=len(connections)
    assert verify_archive(cfg)==0
    assert len(connections)==before+1
    core.delete_local_message(cfg,fake.id)
    assert Storage(cfg).presence(fake.id)==(False,False)


def test_s3_backend_roundtrip(tmp_path,monkeypatch):
    import boto3,io
    from botocore.exceptions import ClientError
    objects={}
    def failure(code):return ClientError({'Error':{'Code':code}},'fake')
    class S3:
        def list_objects_v2(self,**kw):return {'Contents':[{'Key':k} for k in objects if k.startswith(kw['Prefix'])][:1]}
        def get_object(self,**kw):
            try:v=objects[kw['Key']]
            except KeyError:raise failure('NoSuchKey')
            return {'Body':io.BytesIO(v),'ContentLength':len(v)}
        def head_object(self,**kw):
            if kw['Key'] not in objects:raise failure('404')
            return {}
        def put_object(self,**kw):
            if kw.get('IfNoneMatch')=='*' and kw['Key'] in objects:raise failure('412')
            objects[kw['Key']]=bytes(kw['Body']);return {}
        def delete_object(self,**kw):objects.pop(kw['Key'],None);return {}
    def client(name,**kw):
        assert name=='s3' and kw['endpoint_url']=='https://s3.example.net' and 'verify' not in kw
        return S3()
    monkeypatch.setattr(boto3,'client',client)
    opts=storage.normalize_options('s3',{'bucket':'test-bucket','prefix':'archive/mail','endpoint':'https://s3.example.net','region':'us-east-1','access_key':'synthetic-access','secret_key':'synthetic-secret'})
    cfg=managed_config(tmp_path,monkeypatch,opts);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    assert Storage(cfg).read_verified(row_for(cfg,fake.id))==fake.raw
    assert verify_archive(cfg)==0
    core.delete_local_message(cfg,fake.id)
    assert list(objects)==['archive/mail/'+storage.MARKER]
    with pytest.raises(ArchiveError):storage.normalize_options('s3',{**opts,'endpoint':'http://s3.example.net'})


def test_s3_sdk_conditional_put_and_access_denied(monkeypatch):
    import boto3
    from botocore.stub import Stubber
    c=boto3.client('s3',region_name='us-east-1',aws_access_key_id='example',aws_secret_access_key='example')
    monkeypatch.setattr(boto3,'client',lambda *a,**k:c)
    b=storage.S3Backend({'bucket':'test-bucket','prefix':'mail','region':'us-east-1','access_key':'example','secret_key':'example'})
    with Stubber(c) as stub:
        stub.add_response('put_object',{}, {'Bucket':'test-bucket','Key':'mail/'+storage.MARKER,'Body':b'test','IfNoneMatch':'*'})
        b.put(storage.MARKER,b'test',exclusive=True)
        stub.add_client_error('head_object','AccessDenied',http_status_code=403,expected_params={'Bucket':'test-bucket','Key':'mail/'+storage.MARKER})
        with pytest.raises(ArchiveError):b.exists(storage.MARKER)
        stub.assert_no_pending_responses()


def csp_form_action(response):
    directives = [part.strip().split() for part in response.headers['content-security-policy'].split(';') if part.strip()]
    return next(parts[1:] for parts in directives if parts[0] == 'form-action')


def csrf(page):
    return re.search(r'name="token" value="([^"]+)"',page.text).group(1)


def setup_form(token):
    return {'token':token,'admin':'admin','password':'strong-test-password','confirm_password':'strong-test-password',
        'account':'example@gmail.com','client_id':'synthetic-testing-client.apps.googleusercontent.com',
        'client_secret':'synthetic-client-secret','storage_kind':'local','storage_path':'mail', 'timezone':'UTC','run_at':'03:45'}


@pytest.mark.parametrize("auto_lan,origin", [(False, 'http://localhost:8766'), (True, 'http://localhost:8766'), (False, 'https://backup.example.net')])
def test_first_run_setup_and_settings_web(tmp_path,monkeypatch,auto_lan,origin):
    from gmail_archive.runtime import create_app
    root=tmp_path/'local';root.mkdir();state=tmp_path/'state'
    path=state/'config.json'
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(path));monkeypatch.setenv('GB_LOCAL_ROOT',str(root))
    monkeypatch.setenv('GB_PORT','8766')
    monkeypatch.setenv('GB_PUBLIC_URL','' if auto_lan else origin)
    monkeypatch.delitem(sys.modules,'gmail_archive.web',raising=False)
    calls=[]
    def exchange(draft,code):
        calls.append(code)
        return {'token':'test-access-'+code,'refresh_token':'test-refresh','client_id':draft['client_id'],'client_secret':draft['client_secret']},FakeGmail().labels()
    monkeypatch.setattr(setup,'exchange_code',exchange)
    app=create_app()
    if auto_lan:
        with TestClient(app,base_url='http://10.23.1.4:8766',client=('10.23.1.5',50000)) as lan:
            assert lan.get('/healthz').text=='setup required'
            first_lan=lan.get('/')
            assert first_lan.status_code==200 and 'Interfaccia raggiungibile dalla rete' in first_lan.text
            assert (state/'bootstrap-token').read_text().strip() not in first_lan.text
            assert 'action="/setup/unlock"' not in first_lan.text
            assert lan.post('/setup/unlock',data={'bootstrap':'invalid'}).status_code==403
            assert lan.get('/setup/oauth/callback?state=bad&code=x').status_code==403
            assert not path.exists()
    with TestClient(app,base_url=origin,client=('127.0.0.1',50000)) as client:
        assert client.get('/healthz').text=='setup required'
        assert client.get('/setup',headers={'Host':'evil.example'}).status_code==400
        first=client.get('/setup');assert 'Sblocca il setup' in first.text
        assert client.post('/setup/configure',data=setup_form(csrf(first))).status_code==403
        assert client.post('/setup/unlock',data={'token':'bad','bootstrap':'bad'}).status_code==403
        token=(state/'bootstrap-token').read_text().strip()
        assert token not in first.text
        page=client.post('/setup/unlock',data={'token':csrf(first),'bootstrap':token});assert 'Account Google' in page.text
        assert csp_form_action(page)==["'self'", 'https://accounts.google.com']
        r=client.post('/setup/configure',data=setup_form(csrf(page)),follow_redirects=False)
        assert r.status_code==303
        assert csp_form_action(r)==["'self'", 'https://accounts.google.com']
        assert r.headers['location'].startswith(setup.AUTH_URL+'?')
        query=parse_qs(urlsplit(r.headers['location']).query)
        assert query['code_challenge_method']==['S256'] and query['redirect_uri']==[origin+'/setup/oauth/callback']
        assert 'synthetic-client-secret' not in r.headers['location']
        assert client.get('/setup/oauth/callback?state=bad&code=x').status_code==403
        assert not calls and not path.exists()
        r=client.get('/setup/oauth/callback',params={'state':query['state'][0],'code':'test-code'})
        assert 'Account Google verificato' in r.text and calls==['test-code']
        assert client.get('/setup/oauth/callback',params={'state':query['state'][0],'code':'test-code'}).status_code==403
        assert not path.exists()
        r=client.post('/setup/finish',data={'token':csrf(client.get('/setup')),'label':['INBOX','Label_1','Label_2']},follow_redirects=False)
        assert r.status_code==303 and r.headers['location']=='/login'
        assert path.exists() and path.stat().st_mode & 0o077==0
        assert (state/'token.json').stat().st_mode & 0o077==0
        assert not (state/'bootstrap-token').exists() and not (state/'setup.pending.json').exists()
        assert client.get('/healthz').text=='configured'
        assert client.get('/setup',follow_redirects=False).headers['location']=='/login'
        assert client.get('/settings',follow_redirects=False).headers['location']=='/login'
        login=client.get('/login');assert login.status_code==200
        assert csp_form_action(login)==["'self'"]
        r=client.post('/login',data={'token':csrf(login),'username':'admin','password':'strong-test-password'})
        assert r.status_code==200 and 'Impostazioni' in r.text
        settings=client.get('/settings');assert 'synthetic-client-secret' not in settings.text and 'mail' in settings.text
        assert csp_form_action(settings)==["'self'", 'https://accounts.google.com']
        renew=client.post('/settings/oauth/start',data={'token':csrf(settings)},follow_redirects=False)
        assert renew.status_code==303
        assert csp_form_action(renew)==["'self'", 'https://accounts.google.com']
        assert renew.headers['location'].startswith(setup.AUTH_URL+'?')
        q=parse_qs(urlsplit(renew.headers['location']).query)
        assert q['redirect_uri']==[origin+'/setup/oauth/callback']
        assert client.get('/setup/oauth/callback?state=bad&code=x').status_code==403
        renewed=client.get('/setup/oauth/callback',params={'state':q['state'][0],'code':'renewed'})
        assert 'Autorizzazione Google rinnovata' in renewed.text
        assert json.loads(core.load_config(path).oauth_token.read_text())['token']=='test-access-renewed'
        assert not (state/'oauth.pending.json').exists()
        r=client.post('/settings',data={'token':csrf(settings),'storage_kind':'local','storage_path':'other','timezone':'Europe/Rome','run_at':'04:00'})
        assert 'Configurazione verificata' in r.text
        cfg=core.load_config(path);assert cfg.storage['path']=='other' and cfg.timezone=='Europe/Rome' and not cfg.enable_retention
        fake=FakeGmail();assert do_sync(cfg,api_override=fake,force_full=True)==0
        # GUI reads from the selected backend after settings change without a process restart.
        download=client.get('/messages/'+fake.id+'/download');assert download.content==fake.raw
        assert csp_form_action(download)==["'self'"]
        preview=client.get('/messages/'+fake.id+'/preview')
        assert preview.status_code==200 and csp_form_action(preview)==["'none'"]
        settings=client.get('/settings')
        r=client.post('/settings',data={'token':csrf(settings),'storage_kind':'local','storage_path':'wrong','timezone':'UTC','run_at':'03:45'})
        assert 'Destinazione bloccata' in r.text and core.load_config(path).storage['path']=='other'
        bad=json.loads(path.read_text());bad['enable_retention']=True
        with pytest.raises(ArchiveError):
            candidate=state/'bad.json';candidate.write_text(json.dumps(bad));core.load_config(candidate)
    # New process-like app initialization with the existing persistent configuration.
    monkeypatch.delitem(sys.modules,'gmail_archive.web',raising=False)
    restarted=create_app()
    with TestClient(restarted,base_url=origin,client=('127.0.0.1',50000)) as client:
        assert client.get('/healthz').text=='configured'
        assert client.get('/setup',follow_redirects=False).headers['location']=='/login'
    if auto_lan:
        with TestClient(restarted,base_url='http://10.23.1.4:8766',client=('10.23.1.5',50000)) as lan:
            assert lan.get('/healthz').text=='configured'
            login=lan.get('/login')
            assert login.status_code==200 and 'Accesso HTTP solo su una rete fidata' in login.text
            result=lan.post('/login',data={'token':csrf(login),'username':'admin','password':'strong-test-password'})
            assert result.status_code==200 and 'Impostazioni' in result.text
            settings=lan.get('/settings')
            assert settings.status_code==200 and 'http://localhost:8766' in settings.text
            assert 'action="/settings/oauth/start"' not in settings.text
            assert lan.post('/settings/oauth/start',data={'token':csrf(settings)}).status_code==403
            assert not (state/'oauth.pending.json').exists()
            assert lan.get('/messages/'+fake.id+'/download').content==fake.raw


def test_automatic_lan_host_validation(tmp_path,monkeypatch):
    from gmail_archive.runtime import create_app
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(tmp_path/'state'/'config.json'))
    monkeypatch.setenv('GB_PUBLIC_URL','')
    monkeypatch.setenv('GB_PORT','9888')
    assert setup.public_origin()=='http://localhost:9888'
    app=create_app()
    with TestClient(app,base_url='http://localhost:9888',client=('10.23.1.5',50000)) as client:
        for host in ['localhost:9888','10.23.1.4:9888','172.16.0.2:9888','100.64.1.2:9888','[fd00::1]:9888','127.0.0.1:9888']:
            assert client.get('/healthz',headers={'Host':host}).text=='setup required',host
        for host in ['evil.example:9888','8.8.8.8:9888','localhost:8766','0.0.0.0:9888','localhost:0','localhost@10.23.1.4:9888','10.23.1.4:9888/path','10.23.1.4:9888,localhost:9888','localhost:65536','localhost','localhost.:9888']:
            assert client.get('/healthz',headers={'Host':host}).status_code==400,host
        assert client.get('/healthz',headers=[('Host','localhost:9888'),('Host','evil.example')]).status_code==400
        assert 'http://localhost:9888' in client.get('/setup',headers={'Host':'10.23.1.4:9888'}).text
    with TestClient(app,base_url='http://10.23.1.4:9888',client=('8.8.8.8',50000)) as remote:
        assert remote.get('/healthz',headers={'X-Forwarded-For':'10.23.1.5'}).status_code==403


def test_explicit_https_origin_still_strict(tmp_path,monkeypatch):
    from gmail_archive.runtime import create_app
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(tmp_path/'state'/'config.json'))
    monkeypatch.setenv('GB_PUBLIC_URL','https://backup.example.net')
    monkeypatch.setenv('GB_PORT','8766')
    with TestClient(create_app(),base_url='https://backup.example.net') as client:
        first=client.get('/setup')
        assert first.status_code==200 and 'Sblocca il setup' in first.text
        assert 'secure' in first.headers['set-cookie'].lower()
        assert client.get('/setup',headers={'Host':'10.23.1.4:8766'}).status_code==400
        assert client.get('/setup',headers={'Host':'localhost:8766'}).status_code==400


def test_google_token_exchange_identity_check(monkeypatch,tmp_path):
    d=setup.make_draft(setup_form('csrf'),'http://localhost:8766',tmp_path)
    def response(data,status=200):return types.SimpleNamespace(status_code=status,json=lambda:data)
    def post(url,**kw):
        assert url==setup.TOKEN_URL and kw['data']['code_verifier']==d['verifier'] and not kw['allow_redirects']
        return response({'refresh_token':'test-refresh','access_token':'test-access','scope':core.GMAIL_SCOPE,'expires_in':3600})
    monkeypatch.setattr(setup.requests,'post',post)
    monkeypatch.setattr(setup.requests,'get',lambda url,**kw:response({'emailAddress':'wrong@example.com'} if url.endswith('/profile') else {'labels':[]}))
    with pytest.raises(ArchiveError):setup.exchange_code(d,'test-code')
    monkeypatch.setattr(setup.requests,'get',lambda url,**kw:response({'emailAddress':'example@gmail.com'} if url.endswith('/profile') else {'labels':[{'id':'INBOX','name':'INBOX','type':'system'}]}))
    token,labels=setup.exchange_code(d,'test-code');assert token['refresh_token']=='test-refresh' and 'INBOX' in labels


@pytest.mark.parametrize('which',['original','restored'])
def test_restore_transient_404_cannot_duplicate(tmp_path,monkeypatch,which):
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    monkeypatch.setattr(core,'SYNC_404_RETRY_DELAYS',(0,0))
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    target=fake.id
    if which=='restored':
        fake.present=False
        assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]==0
        target=fake.restored_id
    reads=[]
    get=fake.get
    def transient(msg_id,fmt='raw'):
        if msg_id==target and fmt=='metadata' and not reads:
            reads.append(msg_id)
            raise core.GmailMissing('transient')
        return get(msg_id,fmt)
    fake.get=transient
    before=fake.calls_to_insert
    assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]!=0
    assert fake.calls_to_insert==before


def test_restore_inconclusive_history_blocks_insert(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    monkeypatch.setattr(core,'SYNC_404_RETRY_DELAYS',(0,0))
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    fake.present=False
    def no_history(cursor):raise core.GmailMissing('expired')
    fake.changes=no_history
    assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]!=0
    assert fake.calls_to_insert==0


def test_reconcile_requires_positive_verified_raw(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    monkeypatch.setattr(core,'SYNC_404_RETRY_DELAYS',(0,0))
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    fake.present=False
    insert=fake.insert_raw
    def ambiguous(raw):
        insert(raw)
        raise ArchiveError('outcome unknown')
    fake.insert_raw=ambiguous
    assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]!=0
    remote_id=fake.restored_id
    key='restore_pending:'+fake.id
    original=fake.inserted_raw
    fake.inserted_raw=b'different EML'
    with pytest.raises(ArchiveError):core.reconcile_gmail_restore(cfg,fake.id,remote_id,api_override=fake)
    with contextlib.closing(connection(cfg)) as db:assert core.get_state(db,key)
    fake.inserted_raw=original
    core.reconcile_gmail_restore(cfg,fake.id,remote_id,api_override=fake)
    with contextlib.closing(connection(cfg)) as db:
        assert not core.get_state(db,key)
        assert db.execute('SELECT restored_gmail_id FROM gmail_restores WHERE source_gmail_id=?',(fake.id,)).fetchone()[0]==remote_id
    assert core.restore_message_to_gmail(cfg,fake.id,api_override=fake)[0]!=0
    assert fake.calls_to_insert==1


def test_save_intent_recovers_after_eml_before_sidecar(tmp_path,monkeypatch):
    from gmail_archive import archive_journal as journal
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    cls=type(Storage(cfg).backend);put=cls.put
    def interrupt(self,key,data,**kwargs):
        if key.startswith('metadata/'):raise OSError('synthetic interruption')
        return put(self,key,data,**kwargs)
    monkeypatch.setattr(cls,'put',interrupt)
    assert do_sync(cfg,api_override=fake,force_full=True)!=0
    assert row_for(cfg,fake.id) is None
    assert Storage(cfg).presence(fake.id)==(True,False)
    monkeypatch.setattr(cls,'put',put)
    with contextlib.closing(connection(cfg)) as db:
        assert len(journal.pending(db))==1
        assert journal.reconcile(db,cfg)==1
        assert not journal.pending(db)
        assert core.get_state(db,'full_verified_cycles')=='0'
    assert Storage(cfg).read_verified(row_for(cfg,fake.id))==fake.raw


def test_relabel_intent_recovers_protected_remote_absent_copy(tmp_path,monkeypatch):
    from gmail_archive import archive_journal as journal
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    with contextlib.closing(connection(cfg)) as db:
        db.execute("UPDATE messages SET retention_protected_at=1,retention_labels_json=labels_json WHERE gmail_id=?",(fake.id,))
        db.commit()
    fake.label_ids=['INBOX']
    cls=type(Storage(cfg).backend);put=cls.put
    def interrupt(self,key,data,**kwargs):
        result=put(self,key,data,**kwargs)
        if key.startswith('metadata/'):raise OSError('synthetic interruption after relabel')
        return result
    monkeypatch.setattr(cls,'put',interrupt)
    assert do_sync(cfg,api_override=fake,force_full=True)!=0
    fake.present=False
    monkeypatch.setattr(cls,'put',put)
    with contextlib.closing(connection(cfg)) as db:
        assert journal.reconcile(db,cfg)==1
    row=row_for(cfg,fake.id)
    assert row['retention_protected_at']==1 and row['local_deleted']==0
    assert Storage(cfg).read_verified(row)==fake.raw
    assert json.loads(row['labels_json'])==['INBOX']


def test_partial_delete_intent_never_replays_destructive_action(tmp_path,monkeypatch):
    from gmail_archive import archive_journal as journal
    cfg=managed_config(tmp_path,monkeypatch);fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    cls=type(Storage(cfg).backend);delete=cls.delete
    def interrupt(self,key):
        if key.startswith('metadata/'):raise OSError('synthetic interruption after EML deletion')
        return delete(self,key)
    monkeypatch.setattr(cls,'delete',interrupt)
    with pytest.raises(OSError):core.delete_local_message(cfg,fake.id)
    assert Storage(cfg).presence(fake.id)==(False,True)
    monkeypatch.setattr(cls,'delete',delete)
    with contextlib.closing(connection(cfg)) as db:
        with pytest.raises(ArchiveError,match='Partial or ambiguous'):journal.reconcile(db,cfg)
        assert len(journal.pending(db))==1
    assert Storage(cfg).presence(fake.id)==(False,True)
    assert row_for(cfg,fake.id)['local_deleted']==0


def test_health_cleanup_off_and_restore_does_not_hide_sync_failure(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch)
    core.init_db(cfg)
    with contextlib.closing(connection(cfg)) as db:
        sync=core.start_run(db,'manual','FULL')
        db.execute("UPDATE runs SET state='FAILED' WHERE id=?",(sync,))
        restore=core.start_run(db,'manual','RESTORE')
        db.execute("UPDATE runs SET state='SUCCESS' WHERE id=?",(restore,))
        db.commit()
        health=core.health_data(db,cfg)
        assert health['state']==core.STATES['FAILED']
        assert health['sync_state']=='FAILED'
        assert health['restore_state']=='SUCCESS'
        assert health['pending_retention']==0


def test_streaming_archive_verification_and_backup(tmp_path,monkeypatch):
    from gmail_archive import disaster_recovery
    import io
    cfg=managed_config(tmp_path,monkeypatch)
    fake=FakeGmail(payload=b'From: sender@example.net\\r\\nSubject: streaming\\r\\n\\r\\n'+b'x'*(3*1024*1024))
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    row=row_for(cfg,fake.id)
    store=Storage(cfg)
    # Verification and ZIP copy must use the streaming object API, not get().
    original=storage.FilesystemBackend.get
    def no_eml_get(self,key,limit):
        assert not key.endswith('.eml')
        return original(self,key,limit)
    monkeypatch.setattr(storage.FilesystemBackend,'get',no_eml_get)
    assert store.verified(row)
    with io.BytesIO() as out:
        assert store.copy_verified_eml(row,out)==(hashlib.sha256(fake.raw).hexdigest(),len(fake.raw))
        assert out.getvalue()==fake.raw
    assert verify_archive(cfg)==0


def test_streaming_digest_rejects_excess_and_short_reads():
    import io
    class ShortRead(io.BytesIO):
        def read(self,n):
            assert 0<n<=storage.READ_CHUNK
            return super().read(min(n,17))
    payload=b'x'*100
    with io.BytesIO() as out:
        assert storage.digest_stream(ShortRead(payload),100,out)==(hashlib.sha256(payload).hexdigest(),100)
        assert out.getvalue()==payload
    with pytest.raises(ArchiveError):
        storage.digest_stream(ShortRead(payload),99)


@pytest.mark.parametrize('observation', ['absent','listed','incomplete','changed','orphan'])
def test_uncatalogued_stale_history_reconciliation(tmp_path,monkeypatch,observation):
    cfg=managed_config(tmp_path,monkeypatch)
    monkeypatch.setattr(core,'SYNC_404_RETRY_DELAYS',(0,0))
    fake=FakeGmail()
    assert do_sync(cfg,api_override=fake,force_full=True)==0
    before=Storage(cfg).read_verified(row_for(cfg,fake.id))
    missing='uncatalogued9876'
    fake.profile=lambda:{'emailAddress':cfg.account,'historyId':'1200'}
    fake.changes=lambda cursor: ({missing},set(),'1200') if cursor=='1000' else (({missing} if observation=='changed' else set()),set(),'1300')
    def inventory():
        yield fake.id
        if observation=='listed':
            yield missing
        if observation=='incomplete':
            raise ArchiveError('synthetic incomplete inventory')
    fake.list_ids=inventory
    if observation=='orphan':
        root=tmp_path/'local'/'mail'/'objects'/missing[:2]
        root.mkdir(parents=True,exist_ok=True)
        (root/(missing+'.eml')).write_bytes(b'orphan')
    cfg=dataclasses.replace(cfg,cleanup_days=365)
    # Keep this an incremental scan, with an already verified cleanup epoch.
    with contextlib.closing(connection(cfg)) as db:
        core.set_state(db,'cleanup_verification_days',365)
        core.set_state(db,'full_verified_cycles',2)
        db.commit()
    assert do_sync(cfg,api_override=fake)==(0 if observation=='absent' else 1)
    with contextlib.closing(connection(cfg)) as db:
        assert core.unavailable_count(db)==(1 if observation=='absent' else 0)
        assert core.get_state(db,'history_id')==('1200' if observation=='absent' else '1000')
        assert db.execute('SELECT state FROM runs ORDER BY id DESC LIMIT 1').fetchone()[0]==('SUCCESS_WARN' if observation=='absent' else 'FAILED')
    assert fake.calls_to_trash==0
    assert Storage(cfg).read_verified(row_for(cfg,fake.id))==before
    if observation=='absent':
        # The next incremental completes without revisiting the stale reference.
        fake.changes=lambda cursor:(set(),set(),'1400')
        assert do_sync(cfg,api_override=fake)==0
        with contextlib.closing(connection(cfg)) as db:
            assert core.unavailable_count(db)==1
            assert core.get_state(db,'history_id')=='1400'
            assert not core.health_data(db,cfg)['cleanup_ready']
        assert fake.calls_to_trash==0


def test_unavailable_warning_clears_only_after_verified_acquisition(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch)
    fake=FakeGmail()
    assert do_sync(cfg,api_override=fake)==0
    with contextlib.closing(connection(cfg)) as db:
        core.set_state(db,'sync_unavailable:'+fake.id,core.now())
        db.commit()
    fake.changes=lambda cursor:({fake.id},set(),'1200')
    assert do_sync(cfg,api_override=fake)==0
    with contextlib.closing(connection(cfg)) as db:
        assert core.unavailable_count(db)==0
        assert db.execute('SELECT state FROM runs ORDER BY id DESC LIMIT 1').fetchone()[0]=='SUCCESS'
    assert Storage(cfg).verified(row_for(cfg,fake.id))
