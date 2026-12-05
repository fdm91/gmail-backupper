"""MFA and multilingual regressions; no real email, external service or secret."""
import importlib
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from html.parser import HTMLParser

import pytest
from fastapi.testclient import TestClient
from gmail_archive import mfa
from test_accounts_live import instance, add_account
from test_portable import csrf

PASSWORD='strong-test-password'


def test_totp_rfc_vector():
    # RFC 6238 SHA-1 vector at 59 seconds; six least significant digits.
    import base64
    key=base64.b32encode(b'12345678901234567890').decode()
    assert mfa.totp(key,1)=='287082'
    assert mfa.matching_step(key,'287082',59,-1)==1
    assert mfa.matching_step(key,'287082',59,1) is None


def test_mfa_store_concurrent_replay_expiration_and_recovery(tmp_path):
    store=mfa.AuthStore(tmp_path/'auth.sqlite3')
    assert store.status()==(False,0)
    assert store.enroll('browser',0,now=10000)
    assert store.pending('other',0,now=10001) is None
    assert store.pending('browser',0,now=10600) is None
    key=store.pending('browser',0,now=10001)
    epoch,codes=store.confirm('browser',0,mfa.totp(key,10001//30),now=10001)
    assert epoch==1 and len(codes)==10 and len(set(codes))==10
    assert store.path.stat().st_mode & 0o077==0
    assert not store.authorized({'authenticated':True})
    token=store.new_session(1,True)
    assert store.authorized({'authenticated':True,'auth_epoch':1,'auth_session':token})
    store.revoke_session(token)
    assert not store.authorized({'authenticated':True,'auth_epoch':1,'auth_session':token})
    a=store.begin_login(now=10060)[1];b=store.begin_login(now=10060)[1]
    code=mfa.totp(key,10060//30)
    with ThreadPoolExecutor(2) as pool:
        result=list(pool.map(lambda challenge:store.finish_login(challenge,epoch,code,now=10060),(a,b)))
    assert sorted(result)==[False,True]
    first=store.begin_login(now=10061)[1]
    assert store.finish_login(first,epoch,codes[0],now=10061)
    assert not store.finish_login(first,epoch,codes[1],now=10061)
    second=store.begin_login(now=10061)[1]
    assert not store.finish_login(second,epoch,codes[0],now=10062)
    assert not store.finish_login(second,epoch,codes[1],now=10361)
    expired=store.begin_login(now=10400)[1]
    store.cancel_login(expired)
    assert not store.finish_login(expired,epoch,codes[1],now=10401)
    # Persistent rate limit across new AuthStore instances; no raw recovery codes in DB.
    third=store.begin_login(now=11000)[1]
    for _ in range(mfa.MAX_FAILURES):assert not store.finish_login(third,epoch,'bad',now=11001)
    restarted=mfa.AuthStore(store.path)
    assert restarted.begin_login(now=11002)[1]==''
    assert restarted.begin_login(now=11902)[1]
    with restarted.connect() as db:
        hashes=[x[0] for x in db.execute('SELECT hash FROM recovery')]
        assert len(hashes)==9 and all(re.fullmatch(r'[0-9a-f]{64}',x) for x in hashes)
    restarted.reset()
    assert restarted.status()==(False,2)
    assert not restarted.authorized({'authenticated':True,'auth_epoch':1,'mfa_verified':True})


def test_mfa_web_flow_and_cross_account_scope(instance,monkeypatch):
    client,path,root,exchanged=instance
    web=importlib.import_module('gmail_archive.web')
    initial_epoch=web.AUTH.status()[1]
    key=add_account(client,path)
    primary=path.read_bytes()
    original_cookie=client.cookies.get('gmail_archive_session')
    old_session=client.get('/security');token=csrf(old_session)
    assert 'Disattivata' in old_session.text
    assert client.post('/security',data={'token':'bad','action':'enroll','password':PASSWORD}).status_code==403
    wrong=client.post('/security',data={'token':token,'action':'enroll','password':'wrong'})
    assert 'Credenziali non valide' in wrong.text
    pending=client.post('/security',data={'token':token,'action':'enroll','password':PASSWORD})
    assert pending.status_code==200
    secret=re.search(r'<code>([A-Z2-7]{32})</code>',pending.text).group(1)
    assert secret not in client.cookies.get('gmail_archive_session')
    qr=client.get('/security/qr');assert qr.status_code==200 and qr.headers['content-type'].startswith('image/svg+xml')
    assert 'no-store'==qr.headers['cache-control']
    # Isolate the MFA clock without changing the session signer's wall clock.
    from types import SimpleNamespace
    now=int(time.time())
    monkeypatch.setattr(mfa,'time',SimpleNamespace(time=lambda:now))
    code=mfa.totp(secret,now//30)
    result=client.post('/security',data={'token':csrf(pending),'action':'confirm','code':code})
    assert 'Codici di recupero' in result.text
    codes=re.findall(r'<code>([0-9A-F]{8}(?:-[0-9A-F]{8}){3})</code>',result.text)
    assert len(codes)==10 and secret not in result.text
    assert web.AUTH.status()==(True,initial_epoch+1) and path.read_bytes()==primary
    assert client.get('/security/qr').status_code==403
    assert codes[0] not in client.get('/security').text
    with TestClient(web.app,base_url='https://backup.example.net',client=('127.0.0.1',50000)) as stale:
        stale.cookies.set('gmail_archive_session',original_cookie,domain='backup.example.net',path='/')
        assert stale.get('/',follow_redirects=False).headers['location']=='/login'
        assert stale.get('/security/qr').status_code==403
    client.post('/logout',data={'token':csrf(client.get('/'))})
    login=client.post('/login',data={'token':csrf(client.get('/login')),'username':'admin','password':PASSWORD},follow_redirects=False)
    assert login.headers['location']=='/login/mfa'
    partial_cookie=client.cookies.get('gmail_archive_session')
    for route in ('/','/accounts','/settings','/messages','/runs','/a/'+key+'/', '/a/'+key+'/messages/abcd/download'):
        assert client.get(route,follow_redirects=False).headers['location']=='/login'
    assert client.get('/setup/oauth/callback?state=bad&code=x').status_code==403
    assert client.post('/sync',data={'token':csrf(client.get('/login/mfa')),'full':'1'}).status_code==403
    second=client.get('/login/mfa')
    denied=client.post('/login/mfa',data={'token':csrf(second),'code':code})
    assert 'Codice non valido' in denied.text
    now+=30
    logged=client.post('/login/mfa',data={'token':csrf(denied),'code':mfa.totp(secret,now//30)},follow_redirects=False)
    assert logged.headers['location']=='/'
    assert client.get('/a/'+key+'/').status_code==200
    with TestClient(web.app,base_url='https://backup.example.net',client=('127.0.0.1',50000)) as replay:
        replay.cookies.set('gmail_archive_session',partial_cookie,domain='backup.example.net',path='/')
        r=replay.get('/login/mfa');rr=replay.post('/login/mfa',data={'token':csrf(r),'code':codes[1]})
        assert 'Codice non valido' in rr.text
    # Disable only after reauth with a fresh factor; old auth epoch revoked.
    security=client.get('/security')
    result=client.post('/security',data={'token':csrf(security),'action':'disable','password':PASSWORD,'code':codes[0]})
    assert 'Disattivata' in result.text and web.AUTH.status()==(False,initial_epoch+2)
    assert path.read_bytes()==primary


@pytest.mark.parametrize('lang,overview,history,security,full,login',[
    ('en','Overview','History','Security','Full backup','Sign in'),
    ('es','Resumen','Historial','Seguridad','Copia completa','Iniciar sesión'),
    ('fr','Vue d’ensemble','Historique','Sécurité','Sauvegarde complète','Se connecter'),
    ('it','Panoramica','Storico','Sicurezza','Backup completo','Accedi')])
def test_four_locales_persist_and_scope(instance,lang,overview,history,security,full,login):
    client,path,root,exchanged=instance
    r=client.get('/?lang='+lang)
    assert r.status_code==200 and 'lang="'+lang+'"' in r.text and full in r.text and overview in r.text
    assert client.cookies.get('gb_language')==lang
    for url,label in [('/runs',history),('/security',security),('/settings',security),('/accounts','Gmail'),('/messages','Gmail'),('/labels','Gmail')]:
        page=client.get(url)
        assert page.status_code==200 and 'lang="'+lang+'"' in page.text and label in page.text
    live=client.get('/',headers={'X-GB-Live':'1','X-GB-Language':lang})
    assert full in live.text and 'data-lang="'+lang+'"' in live.text and 'set-cookie' not in live.headers
    client.post('/logout',data={'token':csrf(client.get('/'))})
    assert login in client.get('/login').text


@pytest.mark.parametrize('lang,unlock,admin,storage',[
    ('en','Unlock setup','Administrator','Backup destination'),
    ('es','Desbloquear configuración','Administrador','Destino de la copia'),
    ('fr','Déverrouiller la configuration','Administrateur','Destination de sauvegarde'),
    ('it','Sblocca il setup','Amministratore','Destinazione del backup')])
def test_first_run_locale_selection(tmp_path,monkeypatch,lang,unlock,admin,storage):
    from gmail_archive.runtime import create_app
    root=tmp_path/'local';root.mkdir()
    state=tmp_path/'state'
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(state/'config.json'))
    monkeypatch.setenv('GB_LOCAL_ROOT',str(root))
    monkeypatch.setenv('GB_PUBLIC_URL','https://backup.example.net')
    with TestClient(create_app(),base_url='https://backup.example.net',client=('127.0.0.1',50000)) as client:
        initial=client.get('/setup',headers={'Accept-Language':lang+';q=1,en;q=0.1'})
        assert unlock in initial.text and 'lang="'+lang+'"' in initial.text
        assert_language_menu(initial.text,lang,'/setup')
        initial=client.get('/setup?lang='+lang)
        assert client.cookies.get('gb_language')==lang
        unlocked=client.post('/setup/unlock',data={'token':csrf(initial),'bootstrap':(state/'bootstrap-token').read_text().strip()})
        assert unlocked.status_code==200 and admin in unlocked.text and storage in unlocked.text
        assert '/security' not in unlocked.text
        assert 'GB_ARCHIVE_PATH' in unlocked.text


def test_mfa_restart_and_regenerate_codes(tmp_path):
    store=mfa.AuthStore(tmp_path/'auth.sqlite3')
    assert store.enroll('browser',0,now=10000)
    secret=store.pending('browser',0,now=10001)
    epoch,codes=store.confirm('browser',0,mfa.totp(secret,10001//30),now=10001)
    restarted=mfa.AuthStore(store.path)
    assert restarted.status()==(True,epoch)
    epoch2,newcodes=restarted.change(epoch,codes[0],False,now=10030)
    assert epoch2==epoch+1 and len(newcodes)==10
    c=restarted.begin_login(now=10031)[1]
    assert not restarted.finish_login(c,epoch2,codes[1],now=10031)
    assert restarted.finish_login(c,epoch2,newcodes[0],now=10031)


class LanguageMenu(HTMLParser):
    def __init__(self, html):
        super().__init__();self.in_picker=False;self.disclosures=[];self.links=[];self.summaries=[]
        self.feed(html)
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if tag=='details' and a.get('class')=='language-picker':
            self.in_picker=True;self.disclosures.append(a)
        if self.in_picker and tag=='summary':self.summaries.append(a)
        if self.in_picker and tag=='a':self.links.append(a)
    def handle_endtag(self,tag):
        if tag=='details' and self.in_picker:self.in_picker=False


def assert_language_menu(html,lang,path):
    menu=LanguageMenu(html)
    assert len(menu.disclosures)==1 and 'open' not in menu.disclosures[0]
    assert len(menu.summaries)==1 and menu.summaries[0]['aria-label']
    assert [a['hreflang'] for a in menu.links]==['en','es','fr','it']
    assert [a['hreflang'] for a in menu.links if a.get('aria-current')=='true']==[lang]
    assert [a['href'] for a in menu.links]==[path+'?lang='+x for x in ('en','es','fr','it')]
    from gmail_archive import __version__
    assert '/static/app.css?v='+__version__ in html


def test_compact_language_menu_on_login_and_account_routes(instance):
    client,path,root,exchanged=instance
    assert_language_menu(client.get('/?lang=fr').text,'fr','/')
    key=add_account(client,path)
    assert_language_menu(client.get('/a/'+key+'/runs?lang=es').text,'es','/a/'+key+'/runs')
    client.post('/logout',data={'token':csrf(client.get('/'))})
    assert_language_menu(client.get('/login?lang=it').text,'it','/login')


def test_origin_change_revokes_session_without_resetting_mfa(tmp_path):
    store=mfa.AuthStore(tmp_path/'origin.sqlite3')
    store.bind_origin('http://localhost:8766')
    epoch=store.status()[1]
    token=store.new_session(epoch,False)
    session={'authenticated':True,'auth_session':token,'auth_epoch':epoch}
    assert store.authorized(session)
    store.bind_origin('http://localhost:8766')
    assert store.authorized(session)
    store.bind_origin('https://backup.example.net')
    assert not store.authorized(session)
    assert store.status()[1]==epoch+1
