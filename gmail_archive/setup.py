"""Protected first-run setup and validated settings for the container deployment."""
from __future__ import annotations

import base64
import contextlib
import datetime as dt
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import uuid
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from zoneinfo import ZoneInfo

import requests
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from .i18n import tr, configure_templates, locale_context, locale_cookie
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

from .core import (ArchiveError, GMAIL_SCOPE, connection, init_db, load_config,
                   refresh_label_preferences, set_state, write_atomic)
from .storage import backend, initialize_archive, marker_bytes, normalize_options, probe, MARKER, MAX_META

BASE = Path(__file__).resolve().parent.parent
TEMPLATES = Jinja2Templates(directory=str(BASE / 'templates'))
configure_templates(TEMPLATES)
AUTH_URL = 'https://accounts.google.com/o/oauth2/v2/auth'
TOKEN_URL = 'https://oauth2.googleapis.com/token'
API = 'https://gmail.googleapis.com/gmail/v1/users/me'


def config_path():
    return Path(os.environ.get('GMAIL_ARCHIVE_CONFIG','/data/config.json'))


def public_origin():
    # Automatic LAN mode still has a fixed loopback origin for Google OAuth.
    port = os.environ.get('GB_PORT', '8766')
    if not port.isascii() or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise ArchiveError('GB_PORT must be a port number from 1 to 65535')
    origin = (os.environ.get('GB_PUBLIC_URL') or f'http://localhost:{int(port)}').rstrip('/')
    parsed=urlsplit(origin)
    try:
        parsed.port
    except ValueError:
        raise ArchiveError('Invalid GB_PUBLIC_URL port') from None
    if (parsed.scheme not in ('http','https') or not parsed.hostname or parsed.username or parsed.password or
        parsed.path or parsed.query or parsed.fragment or
        (parsed.scheme=='http' and parsed.hostname not in ('localhost','127.0.0.1','::1'))):
        raise ArchiveError('GB_PUBLIC_URL must be an HTTPS origin or HTTP loopback origin')
    return origin


def private_once(path, value):
    try:
        fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    except FileExistsError:
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
            raise ArchiveError('Invalid private state file')
        value=path.read_text().strip()
        if len(value)<32:raise ArchiveError('Invalid private state file')
        return value
    with os.fdopen(fd,'w') as f:
        f.write(value+'\n');f.flush();os.fsync(f.fileno())
    return value


@contextlib.contextmanager
def exclusive(path):
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'a+') as f:
        try:
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise ArchiveError('Another setup or backup operation is running') from None
        yield


def password_hash(password):
    if not 12<=len(password)<=256:
        raise ArchiveError('La password deve contenere da 12 a 256 caratteri.')
    salt=secrets.token_bytes(24); rounds=600000
    hashed=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,rounds)
    return f'pbkdf2_sha256${rounds}${salt.hex()}${hashed.hex()}'


def storage_fields(form, previous=None):
    kind=str(form.get('storage_kind',''))
    names=('path','host','port','username','fingerprint','password','private_key','key_passphrase','endpoint','bucket','region','prefix','access_key','secret_key')
    fields={n:str(form.get('storage_'+n,'')) for n in names}
    # Blank credentials may be kept only for the same backend identity.
    if previous and kind==previous['kind']:
        identity=('path',) if kind in ('local','nfs') else ('host','port','username','path','fingerprint') if kind=='sftp' else ('endpoint','bucket','region','prefix')
        normalized={n:str(fields[n]).strip().strip('/') if n in ('path','prefix','endpoint') else str(fields[n]).strip() for n in identity}
        old={n:str(previous.get(n,'')).strip().strip('/') if n in ('path','prefix','endpoint') else str(previous.get(n,'')).strip() for n in identity}
        if old==normalized:
            for n in ('password','private_key','key_passphrase','access_key','secret_key'):
                if not fields[n]: fields[n]=previous.get(n,'')
            if kind=='sftp' and form.get('storage_auth')=='password':
                fields['private_key']=fields['key_passphrase']=''
            elif kind=='sftp' and form.get('storage_auth')=='key':
                fields['password']=''
    if kind=='sftp':
        if form.get('storage_auth','password')=='password':
            fields['private_key']=fields['key_passphrase']=''
        else:
            fields['password']=''
    return normalize_options(kind,fields)


def storage_public(options):
    return {k:v for k,v in options.items() if k not in ('password','private_key','key_passphrase','access_key','secret_key')}


def target_identity(options):
    # Include the pinned key and all destination coordinates; do not treat a changed host as credential rotation.
    return storage_public(options)


def schedule_fields(form):
    run_at=str(form.get('run_at','03:45'))
    timezone=str(form.get('timezone','UTC'))
    if not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',run_at):
        raise ArchiveError('Orario non valido; formato HH:MM.')
    if len(timezone)>100:
        raise ArchiveError('Fuso orario non valido.')
    ZoneInfo(timezone)
    from .scheduling import normalize_schedule
    try:
        mode, weekday, monthday = normalize_schedule(
            form.get('schedule_mode','daily'), form.get('schedule_weekday','0'),
            form.get('schedule_monthday','1'))
    except ValueError as exc:
        raise ArchiveError('Pianificazione non valida.') from exc
    return {'run_at':run_at,'timezone':timezone,'schedule_enabled':form.get('schedule_enabled')=='on',
            'schedule_mode':mode,'schedule_weekday':weekday,'schedule_monthday':monthday}


def make_draft(form, origin, state_dir):
    account=str(form.get('account','')).strip().lower()
    username=str(form.get('admin','')).strip()
    password=str(form.get('password',''))
    if not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+',account) or len(account)>254:
        raise ArchiveError('Account Gmail non valido.')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',username) or password!=form.get('confirm_password'):
        raise ArchiveError('Nome amministratore o conferma password non validi.')
    client_id=str(form.get('client_id','')).strip()
    client_secret=str(form.get('client_secret','')).strip()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{10,250}\.apps\.googleusercontent\.com',client_id) or not 8<=len(client_secret)<=512:
        raise ArchiveError('Inserire le credenziali del client OAuth Web di Google.')
    archive_id=uuid.uuid4().hex
    conf={'account':account,'archive_root':'/storage/logical-archive', 'db_path':str(state_dir/'archive.sqlite3'),
          'health_path':str(state_dir/'health.json'),'oauth_client':str(state_dir/'client_secret.json'),
          'oauth_token':str(state_dir/'token.json'),'session_secret':str(state_dir/'session.key'),
          'web_username':username,'web_password_hash':password_hash(password),
          'enable_retention':False,'retention_gate':str(state_dir/'retention.gate'),
          'retention_years':2,'max_trash_per_run':10,'protected_labels':['KEEP_FOREVER'],
          'full_rescan_days':7,'web_host':'127.0.0.1','web_port':8766,
          'secure_cookie':origin.startswith('https://'),'archive_id':archive_id,
          'storage':storage_fields(form),**schedule_fields(form)}
    return {'id':secrets.token_urlsafe(24),'created':time.time(),'conf':conf,
            'client_id':client_id,'client_secret':client_secret,'redirect_uri':origin+'/setup/oauth/callback',
            'state':secrets.token_urlsafe(32),'verifier':secrets.token_urlsafe(64)}


def auth_url(draft):
    challenge=base64.urlsafe_b64encode(hashlib.sha256(draft['verifier'].encode()).digest()).decode().rstrip('=')
    params={'client_id':draft['client_id'],'redirect_uri':draft['redirect_uri'],
        'response_type':'code','scope':GMAIL_SCOPE,'access_type':'offline','prompt':'consent',
        'state':draft['state'],'code_challenge':challenge,'code_challenge_method':'S256'}
    if draft.get('login_hint'):
        params['login_hint']=draft['login_hint']
    return AUTH_URL+'?'+urlencode(params)


def exchange_code(draft,code):
    # Fixed Google endpoints, no redirects and no response bodies in error messages.
    try:
        r=requests.post(TOKEN_URL,data={'code':code,'client_id':draft['client_id'],'client_secret':draft['client_secret'],
                'redirect_uri':draft['redirect_uri'],'grant_type':'authorization_code','code_verifier':draft['verifier']},
                timeout=(10,30),allow_redirects=False)
        if r.status_code!=200: raise ArchiveError('Google OAuth token exchange failed')
        token=r.json()
        if not token.get('refresh_token') or not token.get('access_token') or GMAIL_SCOPE not in token.get('scope',GMAIL_SCOPE).split():
            raise ArchiveError('Google did not grant offline Gmail access')
        headers={'Authorization':'Bearer '+token['access_token']}
        profile=requests.get(API+'/profile',headers=headers,timeout=(10,30),allow_redirects=False)
        labels=requests.get(API+'/labels',headers=headers,timeout=(10,30),allow_redirects=False)
        if profile.status_code!=200 or labels.status_code!=200 or profile.json().get('emailAddress','').lower()!=draft['conf']['account']:
            raise ArchiveError('Gmail API unavailable or authorized account differs')
        catalog={x['id']:{'name':x['name'],'type':x.get('type','user')} for x in labels.json()['labels']}
        expires=dt.datetime.now(dt.timezone.utc)+dt.timedelta(seconds=int(token.get('expires_in',3600)))
        authorized={'token':token['access_token'],'refresh_token':token['refresh_token'],'token_uri':TOKEN_URL,
                    'client_id':draft['client_id'],'client_secret':draft['client_secret'],'scopes':[GMAIL_SCOPE],
                    'expiry':expires.isoformat().replace('+00:00','Z')}
        return authorized,catalog
    except ArchiveError: raise
    except Exception:
        raise ArchiveError('Google authorization failed; restart OAuth setup') from None


def save_json(path, value):
    write_atomic(path,json.dumps(value,ensure_ascii=False,indent=2).encode(),mode=0o600)


def update_settings(form, path=None):
    path=path or config_path()
    # Same lock as sync, audit, restore and delete. The worker reloads config at each job.
    with exclusive(path.parent/'gmail-sync.lock'):
        cfg=load_config(path)
        if cfg.storage is None: raise ArchiveError('Legacy configuration is not managed by the wizard')
        with contextlib.closing(connection(cfg)) as db:
            if db.execute("SELECT 1 FROM requests WHERE state IN ('QUEUED','RUNNING') LIMIT 1").fetchone():
                raise ArchiveError('Attendere la fine dei processi in coda o in esecuzione.')
            raw=json.loads(path.read_text())
            updated=storage_fields(form,cfg.storage)
            schedule=schedule_fields(form)
            if target_identity(updated)!=target_identity(cfg.storage):
                if db.execute('SELECT 1 FROM messages LIMIT 1').fetchone() or db.execute('SELECT 1 FROM runs LIMIT 1').fetchone():
                    raise ArchiveError('Destinazione bloccata dopo il primo processo: serve una migrazione esplicita.')
                stage=path.parent/'storage-change.pending.json'
                identity=target_identity(updated)
                try:previous=json.loads(stage.read_text())
                except FileNotFoundError:previous={}
                archive_id=previous.get('archive_id') if previous.get('identity')==identity else uuid.uuid4().hex
                save_json(stage,{'identity':identity,'archive_id':archive_id})
                initialize_archive(updated,cfg.account,archive_id)
                raw['archive_id']=archive_id
            else:
                b=backend(updated)
                if not hmac.compare_digest(b.get(MARKER,MAX_META),marker_bytes(cfg.account,cfg.archive_id)):
                    raise ArchiveError('Identit\u00e0 archivio non corrispondente.')
                probe(b)
            raw.update(storage=updated,**schedule)
            save_json(path,raw)
            (path.parent/'storage-change.pending.json').unlink(missing_ok=True)


def create_setup_app(path=None, origin=None):
    path=path or config_path(); origin=origin or public_origin()
    state_dir=path.parent
    state_dir.mkdir(mode=0o700,parents=True,exist_ok=True)
    if state_dir.is_symlink(): raise ArchiveError('State directory is a symlink')
    os.chmod(state_dir,0o700)
    bootstrap=state_dir/'bootstrap-token'
    pending=state_dir/'setup.pending.json'
    session_key=private_once(state_dir/'bootstrap-session.key',secrets.token_urlsafe(64))
    if not path.exists(): private_once(bootstrap,secrets.token_urlsafe(32))
    app=FastAPI(docs_url=None,redoc_url=None,openapi_url=None)
    app.add_middleware(SessionMiddleware,secret_key=session_key,session_cookie='gb_setup',same_site='lax',
                       https_only=origin.startswith('https://'),max_age=3600)
    app.mount('/static',StaticFiles(directory=str(BASE/'static')),name='static')
    attempts=[]
    def csrf(request):
        return request.session.setdefault('csrf',secrets.token_urlsafe(32))
    def valid(request,form):
        return bool(form.get('token')) and hmac.compare_digest(csrf(request),str(form.get('token')))
    def allowed(request):
        return not path.exists() and request.session.get('setup_authorized') is True
    def render(request,stage,error='',**kw):
        return TEMPLATES.TemplateResponse(request,'setup.html',{'stage':stage,'error':error,'csrf':csrf(request),
            'callback':origin+'/setup/oauth/callback','storage':{},'auth':'password','run_at':'03:45','timezone':'UTC','schedule_enabled':False,**kw})
    def draft_for(request):
        d=json.loads(pending.read_text())
        if d['id']!=request.session.get('draft') or time.time()-d['created']>1800:
            raise ArchiveError('Sessione di configurazione scaduta. Ripetere il setup.')
        return d
    @app.middleware('http')
    async def headers(request,call_next):
        if path.exists(): return RedirectResponse('/login',status_code=303)
        with locale_context(request):
            response=await call_next(request)
            locale_cookie(request,response,origin.startswith('https://'))
        response.headers.update({'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff',
            'X-Frame-Options':'DENY','Content-Security-Policy':"default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self' https://accounts.google.com; base-uri 'none'; frame-ancestors 'none'"})
        return response
    @app.get('/')
    def root(): return RedirectResponse('/setup',status_code=303)
    @app.get('/setup')
    def setup_page(request:Request):
        if request.headers.get('host','').lower()!=urlsplit(origin).netloc.lower():
            return render(request,'network')
        if not allowed(request): return render(request,'unlock')
        if request.session.get('draft'):
            try:
                d=draft_for(request)
                if d.get('authorized'):
                    return render(request,'finish',catalog=d['catalog'],account=d['conf']['account'],storage=storage_public(d['conf']['storage']),auth='key' if d['conf']['storage'].get('private_key') else 'password',run_at=d['conf']['run_at'],timezone=d['conf']['timezone'],schedule_enabled=d['conf']['schedule_enabled'],schedule_mode=d['conf'].get('schedule_mode','daily'),schedule_weekday=d['conf'].get('schedule_weekday',0),schedule_monthday=d['conf'].get('schedule_monthday',1))
            except (OSError,ValueError,ArchiveError,KeyError): pass
        return render(request,'configure')
    def restore_page(request,error=''):
        return TEMPLATES.TemplateResponse(request,'restore_setup.html',{'csrf':csrf(request),'error':error})
    @app.get('/setup/restore')
    def restore_form(request:Request):
        if not allowed(request):return RedirectResponse('/setup',303)
        return restore_page(request)
    @app.post('/setup/restore')
    async def restore_submit(request:Request):
        form=await request.form()
        if not allowed(request) or not valid(request,form):return HTMLResponse(tr('Richiesta non autorizzata'),403)
        def work():
            from .backup_lock import snapshot
            from .backup_transport import Repository
            from .disaster_recovery import load_manifest,restore
            with snapshot(state_dir.absolute(),exclusive=True),exclusive(state_dir/'setup.lock'):
                if path.exists() or form.get('confirm_fresh')!='1':raise ArchiveError('Fresh-instance confirmation required')
                password=str(form.get('new_password',''))
                if password!=form.get('repeat_password'):raise ArchiveError('Password confirmation differs')
                def storage_part(prefix):
                    return storage_fields({str(k)[len(prefix):]:v for k,v in form.items() if str(k).startswith(prefix)})
                source=storage_part('source_');target=storage_part('target_')
                backup_id=str(form.get('backup_id',''));sha=str(form.get('manifest_sha256',''))
                manifest=load_manifest(Repository(source),backup_id,sha)
                field='prefix' if target['kind']=='s3' else 'path'
                targets={a['key']:{**target,field:target[field]+'/'+a['key']} for a in manifest['accounts']}
                restore(path,source,backup_id,sha,targets,new_admin_password=password)
                bootstrap.unlink(missing_ok=True)
                request.session.clear()
                return RedirectResponse('/login',303)
        try:return await run_in_threadpool(work)
        except Exception as error:
            # Never render storage credentials or arbitrary provider messages.
            print(f'Restore failed ({type(error).__name__})',flush=True)
            return restore_page(request,'Ripristino non completato. Verifica checksum, spazio, credenziali e destinazioni vuote.')
    @app.post('/setup/unlock')
    async def unlock(request:Request):
        form=await request.form()
        if not valid(request,form): return HTMLResponse(tr('Richiesta non autorizzata'),403)
        attempts[:]=[t for t in attempts if time.time()-t<900]
        if len(attempts)>=10: return render(request,'unlock','Troppi tentativi. Riprovare tra 15 minuti.')
        if not hmac.compare_digest(bootstrap.read_text().strip(),str(form.get('bootstrap',''))):
            attempts.append(time.time());return render(request,'unlock','Codice di configurazione non valido.')
        attempts.clear();request.session.clear();request.session['setup_authorized']=True
        return RedirectResponse('/setup',303)
    @app.post('/setup/configure')
    async def configure(request:Request):
        form=await request.form()
        if not allowed(request) or not valid(request,form): return HTMLResponse(tr('Richiesta non autorizzata'),403)
        def work():
            with exclusive(state_dir/'setup.lock'):
                if path.exists(): raise ArchiveError('Setup already completed')
                d=make_draft(form,origin,state_dir)
                save_json(pending,d)
                request.session['draft']=d['id']
                return RedirectResponse(auth_url(d),303)
        try: return await run_in_threadpool(work)
        except ArchiveError as e:return render(request,'configure',str(e))
        except (OSError,ValueError,KeyError):return render(request,'configure','Configurazione non valida. Controllare i campi, le credenziali e il fuso orario.')
    @app.get('/setup/oauth/callback')
    def callback(request:Request, state:str='', code:str='', error:str=''):
        if not allowed(request): return HTMLResponse(tr('Richiesta non autorizzata'),403)
        try:
            with exclusive(state_dir/'setup.lock'):
                d=draft_for(request)
                if not state or not d.get('state') or not hmac.compare_digest(d['state'],state):
                    return HTMLResponse(tr('OAuth state non valido'),403)
                d.pop('state',None);save_json(pending,d)
                if error or not code: raise ArchiveError('OAuth consent not granted')
                d['authorized'],d['catalog']=exchange_code(d,code)
                d.pop('verifier',None);save_json(pending,d)
            return RedirectResponse('/setup',303)
        except (ArchiveError,OSError,ValueError,KeyError): return RedirectResponse('/setup?oauth=failed',303)
    @app.post('/setup/finish')
    async def finish(request:Request):
        form=await request.form()
        if not allowed(request) or not valid(request,form): return HTMLResponse(tr('Richiesta non autorizzata'),403)
        def work():
            with exclusive(state_dir/'setup.lock'):
                if path.exists(): raise ArchiveError('Setup already completed')
                d=draft_for(request)
                if not d.get('authorized'): raise ArchiveError('OAuth not complete')
                selected=set(form.getlist('label'))
                if not selected or not selected<=set(d['catalog']): raise ArchiveError('Select at least one valid label')
                conf=d['conf']
                if 'storage_kind' in form:
                    updated=storage_fields(form,conf['storage'])
                    if target_identity(updated)!=target_identity(conf['storage']):
                        conf['archive_id']=uuid.uuid4().hex
                    conf.update(storage=updated,**schedule_fields(form))
                    save_json(pending,d)
                # Probe actual storage before making configuration visible to the worker.
                if Path(conf['db_path']).exists():
                    import sqlite3
                    with contextlib.closing(sqlite3.connect(conf['db_path'])) as db:
                        if db.execute("SELECT 1 FROM sqlite_master WHERE name='messages'").fetchone() and db.execute('SELECT 1 FROM messages LIMIT 1').fetchone():
                            raise ArchiveError('Existing catalog found; refusing reset')
                initialize_archive(conf['storage'],conf['account'],conf['archive_id'])
                private_once(Path(conf['session_secret']),secrets.token_urlsafe(64))
                save_json(Path(conf['oauth_client']),{'web':{'client_id':d['client_id'],'client_secret':d['client_secret'],
                          'auth_uri':AUTH_URL,'token_uri':TOKEN_URL,'redirect_uris':[d['redirect_uri']]}})
                save_json(Path(conf['oauth_token']),d['authorized'])
                staged=state_dir/'config.pending.json';save_json(staged,conf)
                cfg=load_config(staged);init_db(cfg)
                with contextlib.closing(connection(cfg)) as db:
                    if db.execute('SELECT 1 FROM messages LIMIT 1').fetchone() or db.execute('SELECT 1 FROM runs LIMIT 1').fetchone():
                        raise ArchiveError('Existing catalog found; refusing reset')
                    refresh_label_preferences(db,d['catalog'])
                    db.executemany('UPDATE label_prefs SET enabled=? WHERE label_id=?',((int(i in selected),i) for i in d['catalog']))
                    set_state(db,'labels_catalog',json.dumps(d['catalog'],ensure_ascii=False))
                    set_state(db,'labels_live_catalog',json.dumps(d['catalog'],ensure_ascii=False));db.commit()
                # Publish only after successful OAuth, archive probe and catalog initialization.
                save_json(path,conf)
                for f in (staged,pending,bootstrap):
                    try:f.unlink()
                    except OSError:pass
                request.session.clear()
                return RedirectResponse('/login',303)
        try:return await run_in_threadpool(work)
        except (ArchiveError,OSError,ValueError,KeyError,ImportError) as e:
            try:
                d=draft_for(request)
                return render(request,'finish',str(e) if isinstance(e,ArchiveError) else 'Configurazione non completata. Verificare destinazione, permessi e credenziali.',catalog=d.get('catalog',{}),account=d['conf']['account'],storage=storage_public(d['conf']['storage']),auth='key' if d['conf']['storage'].get('private_key') else 'password',run_at=d['conf']['run_at'],timezone=d['conf']['timezone'],schedule_enabled=d['conf']['schedule_enabled'],schedule_mode=d['conf'].get('schedule_mode','daily'),schedule_weekday=d['conf'].get('schedule_weekday',0),schedule_monthday=d['conf'].get('schedule_monthday',1))
            except Exception:return render(request,'configure','Configurazione scaduta o non valida.')
    return app
