"""GUI privata FastAPI. Login PBKDF2, sessioni firmate, CSRF e bind loopback."""
from __future__ import annotations

import base64
import contextlib
import contextvars
import email.parser
import email.policy
import hashlib
import html
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
import threading
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, urlsplit
from zoneinfo import ZoneInfo

from fastapi import FastAPI, Form, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.sessions import SessionMiddleware

from .core import (
    ArchiveError,
    Config,
    GmailAPI,
    gmail_restore_presence,
    get_state,
    health_data,
    Storage,
    connection,
    init_db,
    load_config,
    request_local_restore,
    set_label_enabled,
)
from .mfa import AuthStore, uri as mfa_uri
from .i18n import tr, configure_templates, locale_context, locale_cookie
from .worker import request_gmail_restore, request_label_cleanup, request_local_delete_batch, request_sync

INITIAL_CFG = load_config()
_cfg_context = contextvars.ContextVar('request_config', default=INITIAL_CFG)
class _ConfigProxy:
    def __getattr__(self, name):
        return getattr(_cfg_context.get(), name)
CFG = _ConfigProxy() if INITIAL_CFG.storage is not None else INITIAL_CFG
init_db(INITIAL_CFG)
# Migrate existing secondary accounts before the first web read, independently
# of the worker startup. A broken account does not take down the primary.
if INITIAL_CFG.storage is not None:
    from .accounts import account_ids, account_config
    for account_id in account_ids(INITIAL_CFG.config_source):
        try:
            init_db(account_config(INITIAL_CFG.config_source,account_id))
        except (ArchiveError, OSError, sqlite3.Error, ValueError, KeyError):
            pass
BASE = Path(__file__).resolve().parent.parent
TEMPLATES = Jinja2Templates(directory=str(BASE / 'templates'))
configure_templates(TEMPLATES)
TEMPLATES.env.filters['fmtdate'] = lambda n: datetime.fromtimestamp(int(n), ZoneInfo(CFG.timezone)).strftime('%d/%m/%Y %H:%M:%S') if n else '—'
from .exclusions import rule_revision
TEMPLATES.env.filters['rule_revision']=rule_revision
TEMPLATES.env.filters.update(
    mode_label=lambda s: tr({'FULL':'Completo','INCREMENTAL':'Incrementale','AUDIT':'Verifica integrità','RESTORE':'Ripristino'}.get(s,s)),
    state_label=lambda s: tr({'SUCCESS':'Completato','FAILED':'Fallito','RUNNING':'In esecuzione','QUEUED':'In coda','DONE':'Completato','SUCCESS_WARN':'Completato con avvisi','MISSING':'Mai eseguito','IDLE':'Inattivo','UNKNOWN':'Non verificabile'}.get(s,s)),
    origin_label=lambda s: tr({'manual-web':'Manuale','manual-web-full':'Manuale','manual-audit':'Manuale','scheduled':'Pianificato','manual':'Manuale'}.get(s,s)),
    level_label=lambda s: tr({'INFO':'Informazione','WARNING':'Avviso','ERROR':'Errore'}.get(s,s)),
)
app = FastAPI(title='Gmail Backupper', docs_url=None, redoc_url=None, openapi_url=None)
secret = CFG.session_secret.read_text(encoding='utf-8').strip()
if len(secret) < 48:
    raise RuntimeError('La chiave di sessione richiede almeno 48 caratteri casuali')
AUTH = AuthStore(INITIAL_CFG.config_source.parent/'web-auth.sqlite3') if INITIAL_CFG.storage is not None else None
COOKIE_SECURE = INITIAL_CFG.secure_cookie
if AUTH is not None:
    from .setup import public_origin
    origin = public_origin()
    COOKIE_SECURE = urlsplit(origin).scheme == 'https'
    AUTH.bind_origin(origin)
app.add_middleware(SessionMiddleware, secret_key=secret, session_cookie='gmail_archive_session',
                   same_site='lax' if INITIAL_CFG.storage is not None else 'strict', https_only=COOKIE_SECURE, max_age=8 * 3600)
app.mount('/static', StaticFiles(directory=str(BASE / 'static')), name='static')


class LoginBudget:
    """Reserve attempts before PBKDF2; bound concurrent work and source state."""
    def __init__(self, sources=1024, attempts=8, window=900, parallel=4):
        self.sources=sources
        self.attempts=attempts
        self.window=window
        self._lock=threading.Lock()
        self._work=threading.BoundedSemaphore(parallel)
        self._entries={}

    @contextlib.contextmanager
    def reserve(self, ip):
        if not self._work.acquire(blocking=False):
            yield None
            return
        try:
            now=time.monotonic()
            ticket=object()
            with self._lock:
                for key, entries in list(self._entries.items()):
                    live={t:at for t,at in entries.items() if now-at<self.window}
                    if live:self._entries[key]=live
                    else:del self._entries[key]
                entries=self._entries.get(ip)
                allowed=(entries is not None and len(entries)<self.attempts or
                         entries is None and len(self._entries)<self.sources)
                if allowed:self._entries.setdefault(ip,{})[ticket]=now
            yield ticket if allowed else None
        finally:
            self._work.release()

    def success(self,ip,ticket):
        with self._lock:
            entries=self._entries.get(ip)
            if entries is not None:
                entries.pop(ticket,None)
                if not entries:del self._entries[ip]


LOGIN_BUDGET=LoginBudget()


class _EmailHTMLSanitizer(HTMLParser):
    """Renderer HTML email: markup utile, nessun contenuto attivo o URL remoto."""
    ALLOWED = {
        'a','b','blockquote','br','center','code','del','div','em','font','h1','h2','h3','h4','h5','h6',
        'hr','i','img','ins','li','ol','p','pre','small','span','strong','sub','sup','table','tbody',
        'td','tfoot','th','thead','tr','u','ul'
    }
    VOID = {'br','hr','img'}
    BLOCKED_VOID = {'meta','base','link','input','embed','source'}
    BLOCKED = {'script','style','iframe','object','embed','form','input','button','textarea','select','option','meta','base','link','video','audio','source','svg','math'}
    GLOBAL_ATTRS = {'style','title','dir','lang','align','class'}
    TAG_ATTRS = {
        'img': {'src','alt','width','height','title'},
        'table': {'width','height','cellpadding','cellspacing','border','align'},
        'td': {'width','height','colspan','rowspan','align','valign'},
        'th': {'width','height','colspan','rowspan','align','valign'},
        'tr': {'align','valign'},
        'font': {'size','face'},
        'a': {'title'},
    }
    SAFE_IMAGE_TYPES = {'image/png','image/jpeg','image/gif','image/webp','image/bmp'}

    def __init__(self, cid_map: dict[str, str]):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.blocked_stack: list[str] = []
        self.open_tags: list[str] = []
        self.cid_map = cid_map
        # Count every emitted image URL, including repeated references.
        self.image_chars_remaining = 7 * 1024 * 1024

    @staticmethod
    def _css(value: str) -> str:
        value = re.sub(r'(?is)@import\s+[^;]+;?', '', value)
        value = re.sub(r'(?is)url\s*\([^)]*\)', 'none', value)
        value = re.sub(r'(?is)expression\s*\([^)]*\)', '', value)
        allowed = {'width','height','max-width','min-width','max-height','min-height',
                   'margin','margin-top','margin-bottom','margin-left','margin-right',
                   'padding','padding-top','padding-bottom','padding-left','padding-right',
                   'border','border-width','border-style','border-color','border-collapse',
                   'border-spacing','text-align','vertical-align','font-size','font-weight',
                   'font-style','font-family','line-height','white-space','text-decoration',
                   'letter-spacing','word-spacing','list-style-type'}
        clean: list[str] = []
        for declaration in value.split(';'):
            if ':' not in declaration:
                continue
            prop, raw = declaration.split(':', 1)
            prop = prop.strip().lower()
            raw = raw.strip()
            if prop not in allowed or not re.fullmatch(r'[A-Za-z0-9 .,%#_!+\-]+', raw):
                continue
            if prop == 'font-size' and re.fullmatch(r'(?i)0(?:px|pt|em|rem|%)?\s*(?:!important)?', raw):
                continue
            clean.append(f'{prop}:{raw}')
        return ';'.join(clean)[:20000]

    def _img_src(self, value: str) -> str | None:
        source = value.strip()
        if source.lower().startswith('cid:'):
            source = self.cid_map.get(source[4:].strip('<>'), '')
        lower = source.lower()
        if (len(source) > self.image_chars_remaining or
                not any(lower.startswith(f'data:{kind};base64,') for kind in self.SAFE_IMAGE_TYPES)):
            return None
        if not re.fullmatch(r'[A-Za-z0-9+/=\s]*', source.split(',', 1)[1]):
            return None
        self.image_chars_remaining -= len(source)
        return source

    def handle_starttag(self, tag: str, attrs) -> None:
        tag = tag.lower()
        if tag in self.BLOCKED_VOID:
            return
        if self.blocked_stack:
            if tag in self.BLOCKED:
                self.blocked_stack.append(tag)
            return
        if tag in self.BLOCKED:
            self.blocked_stack.append(tag)
            return
        if tag not in self.ALLOWED:
            return
        permitted = self.GLOBAL_ATTRS | self.TAG_ATTRS.get(tag, set())
        clean: list[tuple[str,str]] = []
        seen = set()
        for key, value in attrs:
            key = key.lower()
            if value is None or key in seen or key.startswith('on') or key not in permitted:
                continue
            seen.add(key)
            if key == 'src' and tag == 'img':
                value = self._img_src(str(value))
                if not value:
                    continue
            elif key == 'style':
                value = self._css(str(value))
            clean.append((key, str(value)))
        rendered = ''.join(f' {key}="{html.escape(value, quote=True)}"' for key, value in clean)
        self.parts.append(f'<{tag}{rendered}>')
        if tag not in self.VOID:
            self.open_tags.append(tag)

    def handle_startendtag(self, tag: str, attrs) -> None:
        self.handle_starttag(tag, attrs)
        tag = tag.lower()
        if self.blocked_stack and self.blocked_stack[-1] == tag:
            self.blocked_stack.pop()
            return
        if tag not in self.VOID and self.open_tags and self.open_tags[-1] == tag:
            self.open_tags.pop()
            self.parts.append(f'</{tag}>')

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if self.blocked_stack:
            if tag == self.blocked_stack[-1]:
                self.blocked_stack.pop()
            return
        if tag not in self.ALLOWED or tag in self.VOID:
            return
        if tag in self.open_tags:
            while self.open_tags:
                current = self.open_tags.pop()
                self.parts.append(f'</{current}>')
                if current == tag:
                    break

    def handle_data(self, data: str) -> None:
        if self.blocked_stack:
            return
        if self.open_tags and self.open_tags[-1] == 'style':
            self.parts.append(self._css(data))
        else:
            self.parts.append(html.escape(data))

    def document(self) -> str:
        while self.open_tags:
            self.parts.append(f'</{self.open_tags.pop()}>')
        return ''.join(self.parts)


@app.middleware('http')
async def security_headers(request: Request, call_next):
    config_token = None
    if INITIAL_CFG.storage is not None:
        from .accounts import account_config
        try:
            config_token = _cfg_context.set(account_config(INITIAL_CFG.config_source, request.scope.get('gb_account_id', '')))
        except (ArchiveError, OSError, ValueError, KeyError):
            with locale_context(request):
                return HTMLResponse(tr('Account non disponibile. Controllare la configurazione.'), status_code=503, headers={'Cache-Control': 'no-store'})
    try:
        with locale_context(request):
            route=request.url.path
            if (INITIAL_CFG.storage is not None and CFG.restore_pending and request.method=='POST'
                    and (route in ('/sync','/settings','/settings/cleanup','/exclusions','/labels','/messages')
                         or route.startswith('/labels/') or route.startswith('/messages/'))):
                response=HTMLResponse(tr('Riconfigura OAuth prima di modificare gli archivi ripristinati.'),409)
            elif (request.method == 'GET' and
                  re.fullmatch(r'/messages/[^/]+(?:/preview|/attachments/[^/]+)?', route)):
                if not MIME_GUI_BUDGET.acquire(blocking=False):
                    response = HTMLResponse(tr('Anteprima EML non disponibile'), 503,
                                            headers={'Retry-After': '2'})
                else:
                    try:
                        response = await call_next(request)
                    finally:
                        MIME_GUI_BUDGET.release()
            else:
                response = await call_next(request)
            locale_cookie(request, response, COOKIE_SECURE)
    finally:
        if config_token is not None:
            _cfg_context.reset(config_token)
    # Polling must not overwrite OAuth/session cookies from another browser tab.
    if request.method == 'GET' and request.headers.get('x-gb-live') == '1' and (request.url.path == '/' or request.url.path == '/runs' or request.url.path.startswith('/runs/')):
        if 'set-cookie' in response.headers:
            del response.headers['set-cookie']
    response.headers['Cache-Control'] = 'no-store'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['X-Robots-Tag'] = 'noindex, nofollow'
    if request.url.path.endswith('/preview'):
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        response.headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src data:; media-src 'none'; object-src 'none'; frame-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'"
    else:
        response.headers['X-Frame-Options'] = 'DENY'
        # Chromium checks the form destination through the OAuth 303 redirect.
        form_action = "'self' https://accounts.google.com" if request.url.path in ('/settings', '/settings/oauth/start', '/accounts', '/accounts/add') else "'self'"
        live = "script-src 'self'; connect-src 'self'; " if request.url.path == '/' or request.url.path == '/runs' or request.url.path.startswith('/runs/') else ''
        if request.url.path == '/exclusions':
            live = "script-src 'self'; connect-src 'self'; "
        response.headers['Content-Security-Policy'] = f"{live}default-src 'none'; style-src 'self'; img-src 'self'; frame-src 'self'; form-action {form_action}; base-uri 'none'; frame-ancestors 'none'"
    return response


def check_password(password: str, spec: str) -> bool:
    try:
        name, rounds, salt_hex, key_hex = spec.split('$')
        if name != 'pbkdf2_sha256' or not 310000 <= int(rounds) <= 2000000 or len(password)>256:
            return False
        expected = bytes.fromhex(key_hex)
        calculated = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(calculated, expected)
    except (ValueError, TypeError):
        return False


def csrf(request: Request) -> str:
    if 'csrf' not in request.session:
        request.session['csrf'] = secrets.token_urlsafe(32)
    return scoped_csrf(request)


def scoped_csrf(request: Request) -> str:
    token = str(request.session.get('csrf', ''))
    key = request.scope.get('gb_account_id', '')
    return hmac.new(token.encode(), key.encode(), hashlib.sha256).hexdigest() if token and key else token


def authorized(request: Request) -> bool:
    if AUTH is not None:
        return AUTH.authorized(request.session)
    return request.session.get('authenticated') is True


def validate_csrf(request: Request, token: str) -> bool:
    return bool(token) and hmac.compare_digest(scoped_csrf(request), str(token))


def page(request: Request, template: str, **items):
    from . import __version__
    key = request.scope.get('gb_account_id', '')
    authenticated = authorized(request)
    failures = None
    if authenticated:
        from .notifications import recent_failures
        try:
            failures = recent_failures(CFG)
        except sqlite3.Error:
            pass
    return TEMPLATES.TemplateResponse(request, template, {'csrf': csrf(request), 'account': CFG.account,
        'account_prefix': '/a/' + key if key else '', 'root_csrf': request.session['csrf'], 'managed': INITIAL_CFG.storage is not None,
        'version': __version__, 'is_authenticated': authenticated, 'failures': failures,
        'restore_pending': CFG.restore_pending, **items})


def login_redirect():
    return RedirectResponse('/login', status_code=303)


def bad_request():
    return HTMLResponse(tr('Richiesta non autorizzata'), status_code=403)


def _catalog(db: sqlite3.Connection) -> dict:
    row = db.execute("SELECT value FROM state WHERE key='labels_catalog'").fetchone()
    return json.loads(row[0]) if row else {}


def _live_catalog(db: sqlite3.Connection) -> dict:
    row = db.execute("SELECT value FROM state WHERE key='labels_live_catalog'").fetchone()
    return json.loads(row[0]) if row else _catalog(db)


def _gmail_remote_presence(source_msg_id: str, restored_ids: list[str] | tuple[str, ...] = ()) -> dict:
    if CFG.restore_pending:
        return {'state':'unknown','detail':tr('Archivio ripristinato offline; riconfigura OAuth.')}
    try:
        with contextlib.closing(connection(CFG)) as db:
            cursor=get_state(db,'history_id')
        result=gmail_restore_presence(GmailAPI(CFG),CFG.account,
                                      [source_msg_id,*restored_ids],history_cursor=cursor)
    except (ArchiveError,OSError,ValueError,sqlite3.Error):
        result={'state':'unknown'}
    result['detail']=tr({'present':'Messaggio presente su Gmail',
                         'missing':'Messaggio assente da Gmail',
                         'unknown':'Stato Gmail non verificabile in questo momento. Il ripristino resta disabilitato per sicurezza.'}[result['state']])
    return result


MIME_GUI_MAX = 48 * 1024 * 1024
MIME_PART_MAX = 512
MIME_DEPTH_MAX = 24
MIME_GUI_BUDGET = threading.BoundedSemaphore(2)


def _bounded_parts(message):
    stack = [(message, 0)]
    count = 0
    while stack:
        part, depth = stack.pop()
        count += 1
        if count > MIME_PART_MAX or depth > MIME_DEPTH_MAX:
            raise ArchiveError('MIME structure exceeds GUI limits')
        yield part
        if part.is_multipart():
            children = part.get_payload()
            if len(children) + len(stack) + count > MIME_PART_MAX:
                raise ArchiveError('MIME part count exceeds GUI limits')
            stack.extend((child, depth + 1) for child in reversed(children))


def _parse_gui_mime(raw):
    if len(raw) > MIME_GUI_MAX:
        raise ArchiveError('EML exceeds GUI MIME limit')
    try:
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw)
        list(_bounded_parts(message))
    except RecursionError:
        raise ArchiveError('MIME nesting exceeds GUI limits') from None
    return message


def _read_message(row: sqlite3.Row):
    if int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
        raise FileNotFoundError('Copia locale non disponibile')
    store = Storage(CFG)
    if row['byte_size'] > MIME_GUI_MAX:
        raise ArchiveError('EML exceeds GUI MIME limit')
    raw = store.read_verified(row, read_only=True)
    return _parse_gui_mime(raw)


def _downloadable_parts(message) -> list[tuple[object, str, str]]:
    rows: list[tuple[object, str, str]] = []
    for part in message.walk() if message.is_multipart() else [message]:
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if not filename and disposition != 'attachment':
            continue
        name = str(filename or f'allegato-{len(rows)+1}.bin').replace('\r', ' ').replace('\n', ' ').strip()
        if not name:
            name = f'allegato-{len(rows)+1}.bin'
        rows.append((part, name[:240], str(part.get_content_type() or 'application/octet-stream')))
    return rows


def _message_content(row: sqlite3.Row) -> dict:
    if int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
        return {'headers': {}, 'attachments': [], 'has_html': False}
    message = _read_message(row)
    headers = {
        'from': str(message.get('From', '')),
        'to': str(message.get('To', '')),
        'cc': str(message.get('Cc', '')),
        'date': str(message.get('Date', '')),
        'subject': str(message.get('Subject', '')),
    }
    attachments = []
    for index, (part, name, content_type) in enumerate(_downloadable_parts(message)):
        payload = part.get_payload(decode=True) or b''
        attachments.append({'index': index, 'name': name, 'type': content_type, 'size': len(payload)})
    has_html = any(
        not part.is_multipart() and part.get_content_type() == 'text/html'
        and not part.get_filename() and part.get_content_disposition() != 'attachment'
        for part in (message.walk() if message.is_multipart() else [message])
    )
    return {'headers': headers, 'attachments': attachments, 'has_html': has_html}


def _email_preview_document(row: sqlite3.Row) -> str:
    message = _read_message(row)
    cid_map: dict[str, str] = {}
    image_budget = 5 * 1024 * 1024
    for part in message.walk() if message.is_multipart() else [message]:
        cid = str(part.get('Content-ID', '')).strip().strip('<>')
        content_type = str(part.get_content_type() or '').lower()
        if not cid or content_type not in _EmailHTMLSanitizer.SAFE_IMAGE_TYPES:
            continue
        payload = part.get_payload(decode=True) or b''
        if len(payload) > image_budget or cid in cid_map:
            continue
        image_budget -= len(payload)
        cid_map[cid] = f'data:{content_type};base64,' + base64.b64encode(payload).decode('ascii')

    html_parts: list[str] = []
    plain_parts: list[str] = []
    text_budget = 1000000
    truncated = False
    for part in message.walk() if message.is_multipart() else [message]:
        if part.is_multipart() or part.get_filename() or part.get_content_disposition() == 'attachment':
            continue
        content_type = part.get_content_type()
        if content_type not in ('text/html', 'text/plain'):
            continue
        if text_budget <= 0:
            truncated = True
            break
        try:
            text = str(part.get_content())
        except (LookupError, UnicodeError):
            text = (part.get_payload(decode=True) or b'').decode('utf-8', 'replace')
        truncated = truncated or len(text) > text_budget
        text = text[:text_budget]
        text_budget -= len(text)
        if content_type == 'text/html':
            html_parts.append(text)
        else:
            plain_parts.append(text)

    plain = '\n\n'.join(plain_parts).strip()
    if html_parts:
        source = '\n'.join(html_parts)
        if len(source) > 1000000:
            source = source[:1000000] + '<p>'+html.escape(tr('[Anteprima HTML troncata]'))+'</p>'
        parser = _EmailHTMLSanitizer(cid_map)
        parser.feed(source)
        content = parser.document()
        visible = html.unescape(re.sub(r'(?is)<[^>]+>', ' ', content)).strip()
        if not visible and '<img' not in content.lower():
            fallback = plain or tr('(Il corpo HTML non contiene elementi visualizzabili dopo la sanitizzazione)')
            content = '<pre class="plain-fallback">' + html.escape(fallback) + '</pre>'
    else:
        fallback = plain or tr('(Nessun corpo visualizzabile)')
        if len(fallback) > 500000:
            fallback = fallback[:500000] + '\n\n'+tr('[Anteprima troncata]')
        content = '<pre class="plain-fallback">' + html.escape(fallback) + '</pre>'

    if truncated:
        content += '<p>' + html.escape(tr('[Anteprima troncata]')) + '</p>'
    return """<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"color-scheme\" content=\"light\"><style>
html,body{color-scheme:light!important;background:#fff!important;color:#111!important}body{margin:0;padding:20px;font:14px/1.5 Arial,sans-serif;overflow-wrap:anywhere;min-height:100vh}body *{color:#111!important;text-shadow:none!important}table,tbody,thead,tfoot,tr,td,th,div,p,span{background-color:transparent!important;background-image:none!important}img{max-width:100%;height:auto}.plain-fallback{white-space:pre-wrap;font:14px/1.55 ui-monospace,monospace}a{pointer-events:none;color:#0645ad!important;text-decoration:underline}
</style></head><body>""" + content + '</body></html>'


@app.get('/login', response_class=HTMLResponse)
def login_page(request: Request):
    if authorized(request):
        return RedirectResponse('/', status_code=303)
    if AUTH is not None and request.session.get('mfa_challenge'):
        return RedirectResponse('/login/mfa',303)
    return page(request, 'login.html', error='')


@app.post('/login')
def login(request: Request, username: str = Form(...), password: str = Form(...), token: str = Form(...)):
    if not validate_csrf(request, token):
        return bad_request()
    client_ip = request.client.host if request.client else 'unknown'
    with LOGIN_BUDGET.reserve(client_ip) as ticket:
        if ticket is None:
            return page(request, 'login.html', error='Troppi tentativi. Riprovare tra 15 minuti.')
        user_ok = len(username)<=256 and hmac.compare_digest(username.encode(), INITIAL_CFG.web_username.encode())
        password_ok = check_password(password, INITIAL_CFG.web_password_hash)
        if not (user_ok and password_ok):
            return page(request, 'login.html', error='Credenziali non valide.')
        LOGIN_BUDGET.success(client_ip,ticket)
    if AUTH is not None:
        AUTH.revoke_session(request.session.get('auth_session'))
        epoch, challenge = AUTH.begin_login()
        request.session.clear()
        request.session['csrf'] = secrets.token_urlsafe(32)
        if challenge == '':
            return page(request, 'login.html', error='Troppi tentativi. Riprovare tra 15 minuti.')
        if challenge is not None:
            request.session.update(mfa_challenge=challenge, auth_epoch=epoch, mfa_until=int(time.time())+300)
            return RedirectResponse('/login/mfa',303)
        if not establish_session(request,epoch,False):return login_redirect()
    else:
        establish_session(request,0,False)
    return RedirectResponse('/', status_code=303)


def establish_session(request, epoch, verified):
    request.session.clear()
    token=AUTH.new_session(epoch,verified) if AUTH is not None else None
    if AUTH is not None and not token:return False
    request.session.update(authenticated=True, auth_epoch=epoch, csrf=secrets.token_urlsafe(32))
    if token:request.session['auth_session']=token
    return True


def pending_login(request):
    return AUTH is not None and not request.session.get('authenticated') and bool(request.session.get('mfa_challenge')) and int(request.session.get('mfa_until',0))>int(time.time())


@app.get('/login/mfa', response_class=HTMLResponse)
def mfa_login_page(request: Request):
    if authorized(request):return RedirectResponse('/',303)
    if not pending_login(request):
        request.session.clear()
        return login_redirect()
    return page(request,'mfa_login.html',error='')


@app.post('/login/mfa')
def mfa_login(request:Request, token:str=Form(...), code:str=Form(...)):
    if not validate_csrf(request,token):return bad_request()
    if not pending_login(request):
        request.session.clear()
        return login_redirect()
    epoch=request.session['auth_epoch']
    if not AUTH.finish_login(request.session['mfa_challenge'],epoch,code):
        return page(request,'mfa_login.html',error='Codice non valido, già usato o troppi tentativi. Riprova o accedi nuovamente.')
    if not establish_session(request,epoch,True):return login_redirect()
    return RedirectResponse('/',303)


@app.post('/login/cancel')
def cancel_login(request:Request, token:str=Form(...)):
    if not validate_csrf(request,token):return bad_request()
    if AUTH is not None and request.session.get('mfa_challenge'):
        AUTH.cancel_login(request.session['mfa_challenge'])
    request.session.clear()
    return login_redirect()


def security_origin(request):
    from .setup import public_origin
    origin=urlsplit(public_origin())
    return request.headers.get('host','').lower()==origin.netloc.lower() and ((origin.scheme=='https' and COOKIE_SECURE) or (origin.scheme=='http' and origin.hostname in ('localhost','127.0.0.1','::1')))


def security_page_response(request,error='',codes=None):
    enabled,epoch=AUTH.status()
    pending=AUTH.pending(csrf(request),request.session.get('auth_epoch',0)) if not enabled else None
    return page(request,'security.html',mfa_enabled=enabled,pending_secret=pending,recovery_codes=codes or [],safe_origin=security_origin(request),error=error)


@app.get('/security', response_class=HTMLResponse)
def security_page(request:Request):
    if not authorized(request):return login_redirect()
    if AUTH is None:return bad_request()
    return security_page_response(request)


@app.get('/updates',response_class=HTMLResponse)
def updates_page(request:Request):
    if not authorized(request):return login_redirect()
    from . import __version__
    from .update_check import CHECK
    return page(request,'updates.html',result=CHECK.snapshot(__version__))


@app.post('/updates',response_class=HTMLResponse)
def updates_check(request:Request,token:str=Form(...)):
    if not authorized(request) or not validate_csrf(request,token):return bad_request()
    from . import __version__
    from .update_check import CHECK
    return page(request,'updates.html',result=CHECK.check(__version__))


@app.get('/exclusions',response_class=HTMLResponse)
def exclusions_page(request:Request):
    if not authorized(request):return login_redirect()
    if INITIAL_CFG.storage is None:return bad_request()
    from .exclusions import MAX_RULES, read_rules
    with contextlib.closing(connection(CFG)) as db:
        rules=read_rules(db)
    # GET only selects an editor/confirmation; it never changes policy.
    selected={}
    for action in ('edit','remove'):
        value=request.query_params.get(action,'')
        if re.fullmatch(r'0|[1-9][0-9]{0,2}',value) and int(value)<len(rules):
            selected[action+'_index']=int(value)
            selected[action+'_rule']=rules[int(value)]
            break
    return page(request,'exclusions.html',rules=rules,max_rules=MAX_RULES,
                notice=request.query_params.get('saved')=='1',error='',preview=None,**selected)


@app.post('/exclusions',response_class=HTMLResponse)
async def exclusions_save(request:Request):
    if not authorized(request) or INITIAL_CFG.storage is None:return bad_request()
    form=await request.form()
    if not validate_csrf(request,str(form.get('token',''))):return bad_request()
    from . import exclusions
    from starlette.concurrency import run_in_threadpool
    from .accounts import account_config
    key=request.scope.get('gb_account_id','')
    target=account_config(INITIAL_CFG.config_source,key)
    with contextlib.closing(connection(target)) as db:
        rules=exclusions.read_rules(db)
    action=str(form.get('action',''))
    if action=='preview':
        # No writes to policy, history or jobs, including on invalid input.
        draft={'field':str(form.get('field','')), 'operator':str(form.get('operator','')),
               'pattern':str(form.get('pattern','')), 'case_sensitive':form.get('case_sensitive')=='1',
               'enabled':True}
        sample=str(form.get('sample',''))
        preview=None
        preview_error=False
        try:
            if len(sample)>16384:
                raise ValueError('Sample exceeds preview limit')
            candidate=exclusions.validate_rules([draft])
            hits=await run_in_threadpool(exclusions.matching_rules,candidate,{candidate[0]['field']:sample})
            preview=bool(hits)
        except (ArchiveError,OSError,ValueError,sqlite3.Error):
            preview_error=True
        if request.headers.get('accept')=='application/json':
            return JSONResponse({'outcome':'error' if preview_error else ('match' if preview else 'no-match')})
        # Native POST fallback preserves legitimate submitted values.
        draft['pattern']=draft['pattern'][:512]
        return page(request,'exclusions.html',rules=rules,max_rules=exclusions.MAX_RULES,
                    notice=False,error='',preview=preview,preview_error=preview_error,
                    draft=draft,sample=sample[:16384])
    try:
        # Serialize reading/modifying the entire policy with the writer lock.
        # Reject a stale form rather than overwrite a concurrently edited list.
        expected=str(form.get('revision',''))
        import hashlib
        def revision(rows):
            return hashlib.sha256(json.dumps(rows,sort_keys=True,ensure_ascii=False).encode()).hexdigest()
        if revision(rules)!=expected:
            raise ValueError('Exclusion rules changed; reload the page')
        if action=='add':
            rules=rules+[{'field':str(form.get('field','')),'operator':str(form.get('operator','')),
                'pattern':str(form.get('pattern','')),'case_sensitive':form.get('case_sensitive')=='1','enabled':True}]
        elif action in ('toggle','delete','edit'):
            index=str(form.get('index',''))
            if not re.fullmatch(r'0|[1-9][0-9]{0,2}',index) or int(index)>=len(rules):
                raise ValueError('Invalid exclusion rules')
            i=int(index)
            if action=='delete':rules.pop(i)
            elif action=='toggle':rules[i]['enabled']=not rules[i]['enabled']
            else:
                rules[i]={**rules[i],'field':str(form.get('field','')),
                          'operator':str(form.get('operator','')),'pattern':str(form.get('pattern','')),
                          'case_sensitive':form.get('case_sensitive')=='1'}
        else:
            raise ValueError('Invalid exclusion rules')
        await run_in_threadpool(exclusions.save_rules,target,rules,expected_revision=expected)
    except (ArchiveError,OSError,ValueError,sqlite3.Error):
        with contextlib.closing(connection(target)) as db:
            saved=exclusions.read_rules(db)
        return page(request,'exclusions.html',rules=saved,max_rules=exclusions.MAX_RULES,notice=False,error='Exclusion rules not applied. Check the pattern and active jobs; reload and retry.',preview=None)
    return RedirectResponse('/exclusions?saved=1',303)


@app.get('/security/qr')
def security_qr(request:Request):
    if not authorized(request) or AUTH is None or not security_origin(request):return bad_request()
    secret=AUTH.pending(csrf(request),request.session.get('auth_epoch',0))
    if not secret:return bad_request()
    import io,qrcode
    from qrcode.image.svg import SvgPathImage
    image=qrcode.make(mfa_uri(secret,INITIAL_CFG.web_username),image_factory=SvgPathImage)
    output=io.BytesIO();image.save(output)
    return Response(output.getvalue(),media_type='image/svg+xml')


@app.post('/security')
def security_save(request:Request, token:str=Form(...), action:str=Form(...), password:str=Form(''), code:str=Form('')):
    if not authorized(request) or AUTH is None or not security_origin(request) or not validate_csrf(request,token):return bad_request()
    epoch=request.session.get('auth_epoch',0)
    owner=csrf(request)
    if action=='confirm':
        result=AUTH.confirm(owner,epoch,code)
    elif action in ('enroll','disable','regenerate'):
        # Reauthentication uses the same primary administrator, not a selected Gmail account.
        ip=request.client.host if request.client else 'unknown'
        with LOGIN_BUDGET.reserve(ip) as ticket:
            if ticket is None:return security_page_response(request,'Troppi tentativi. Riprovare tra 15 minuti.')
            if not check_password(password,INITIAL_CFG.web_password_hash):
                return security_page_response(request,'Credenziali non valide.')
            LOGIN_BUDGET.success(ip,ticket)
        if action=='enroll':
            if AUTH.enroll(owner,epoch):return RedirectResponse('/security',303)
            return security_page_response(request,'Operazione non disponibile. Riprova più tardi.')
        result=AUTH.change(epoch,code,disable=action=='disable')
    else:return bad_request()
    if result is None:
        return security_page_response(request,'Codice non valido, già usato o troppi tentativi. Riprova o accedi nuovamente.')
    new_epoch,codes=result
    if not establish_session(request,new_epoch,action!='disable'):return login_redirect()
    if codes:return security_page_response(request,codes=codes)
    return RedirectResponse('/security',303)


@app.post('/logout')
def logout(request: Request, token: str = Form(...)):
    if not authorized(request) or not validate_csrf(request, token):
        return bad_request()
    if AUTH is not None:AUTH.revoke_session(request.session.get('auth_session'))
    request.session.clear()
    return RedirectResponse('/login', status_code=303)


@app.get('/', response_class=HTMLResponse)
def dashboard(request: Request):
    if not authorized(request):
        return login_redirect()
    with contextlib.closing(connection(CFG)) as db:
        recent = db.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 12').fetchall()
        m = db.execute('''SELECT
          coalesce(sum(CASE WHEN local_deleted=0 AND sync_excluded=0 THEN 1 ELSE 0 END),0) n,
          coalesce(sum(CASE WHEN local_deleted=0 AND sync_excluded=0 THEN byte_size ELSE 0 END),0) bytes,
          coalesce(sum(CASE WHEN remote_present=1 THEN 1 ELSE 0 END),0) remote,
          coalesce(sum(CASE WHEN local_deleted=1 THEN 1 ELSE 0 END),0) deleted_local,
          coalesce(sum(CASE WHEN remote_present=0 AND local_deleted=0 AND sync_excluded=0 THEN 1 ELSE 0 END),0) offline
          FROM messages''').fetchone()
        queued = db.execute("SELECT count(*) FROM requests WHERE state IN ('QUEUED','RUNNING')").fetchone()[0]
        errors = db.execute("SELECT * FROM events WHERE level IN ('ERROR','WARNING') ORDER BY id DESC LIMIT 6").fetchall()
        health=health_data(db,CFG)
    return page(request, 'dashboard.html', recent=recent, metrics=m, errors=errors,health=health,
                queued=queued, retention=bool(health['retention_enabled']), storage=(CFG.storage['kind'].upper() if CFG.storage else CFG.archive_root))


@app.post('/sync')
def manual_sync(request: Request, token: str = Form(...), full: str = Form("")):
    if not authorized(request) or not validate_csrf(request, token):
        return bad_request()
    accepted, request_id = request_sync(CFG, reason='manual-audit' if full == 'audit' else ('manual-web-full' if full == '1' else 'manual-web'))
    return RedirectResponse('/?queued=' + ('yes' if accepted else 'existing') + '&id=' + str(request_id), status_code=303)


@app.get('/labels', response_class=HTMLResponse)
def labels(request: Request):
    if not authorized(request):
        return login_redirect()
    with contextlib.closing(connection(CFG)) as db:
        # Preferences are updated by sync/setup, not by a GET request.
        counts = {str(row['label_id']): int(row['n']) for row in db.execute('''
            SELECT je.value label_id,count(*) n
            FROM messages m,json_each(m.labels_json) je
            WHERE m.local_deleted=0 AND m.sync_excluded=0
            GROUP BY je.value
        ''')}
        rows = db.execute('SELECT * FROM label_prefs ORDER BY type DESC, lower(name), label_id').fetchall()
        dirty = db.execute("SELECT value FROM state WHERE key='labels_policy_dirty'").fetchone()
    items = [{'id': str(r['label_id']), 'name': str(r['name']), 'type': str(r['type']),
              'enabled': bool(r['enabled']), 'count': counts.get(str(r['label_id']), 0)} for r in rows]
    return page(request, 'labels.html', labels=items, dirty=bool(dirty and str(dirty[0]) == '1'), error=request.query_params.get('error', ''), notice=request.query_params.get('notice', ''))


@app.get('/labels/{label_id}/disable', response_class=HTMLResponse)
def review_label_disable(request: Request, label_id: str):
    if not authorized(request):
        return login_redirect()
    if INITIAL_CFG.storage is None:
        return RedirectResponse('/labels', status_code=303)
    from .label_actions import label_review, LabelSelectionChanged
    try:
        review = label_review(CFG, label_id)
    except LabelSelectionChanged:
        return RedirectResponse('/labels?error=stale', status_code=303)
    return page(request, 'label_disable.html', label=review)


@app.post('/labels/{label_id}/toggle')
def toggle_label(request: Request, label_id: str, token: str = Form(...),
                 decision: str = Form(''), snapshot: str = Form(''), confirm: str = Form('')):
    if not authorized(request) or not validate_csrf(request, token):
        return bad_request()
    if INITIAL_CFG.storage is not None:
        from .label_actions import change_managed_label, LabelSelectionChanged
        if not decision:
            from .core import ID_RE
            if not ID_RE.fullmatch(label_id):
                return RedirectResponse('/labels?error=unknown', status_code=303)
            return RedirectResponse('/labels/' + label_id + '/disable', status_code=303)
        try:
            request_id = change_managed_label(CFG, label_id, decision, snapshot, confirm)
        except LabelSelectionChanged:
            return RedirectResponse('/labels?error=stale', status_code=303)
        except ArchiveError:
            return RedirectResponse('/labels?error=busy', status_code=303)
        notice = 'enabled' if decision == 'enable' else ('cleanup-queued' if request_id else 'filtered')
        return RedirectResponse('/labels?notice=' + notice, status_code=303)
    try:
        with contextlib.closing(connection(CFG)) as db:
            row = db.execute('SELECT enabled FROM label_prefs WHERE label_id=?', (label_id,)).fetchone()
        if row is None:
            return RedirectResponse('/labels?error=unknown', status_code=303)
        enabling = not bool(row['enabled'])
        set_label_enabled(CFG, label_id, enabling)
        if not enabling:
            if INITIAL_CFG.storage is not None:
                return RedirectResponse('/labels?notice=filtered',status_code=303)
            accepted, request_id = request_label_cleanup(CFG, label_id)
            notice = 'cleanup-queued' if accepted else 'cleanup-already'
            return RedirectResponse(f'/labels?notice={notice}&id={request_id}', status_code=303)
    except ArchiveError:
        return RedirectResponse('/labels?error=busy', status_code=303)
    return RedirectResponse('/labels?notice=enabled', status_code=303)


@app.post('/notifications/dismiss')
def dismiss_notification(request: Request, token: str = Form(...), kind: str = Form(...),
                         failure_id: int = Form(0), return_to: str = Form('/runs')):
    if not authorized(request) or not validate_csrf(request, token):
        return bad_request()
    from .notifications import dismiss
    try:
        dismiss(CFG, kind, failure_id)
    except (ArchiveError, sqlite3.Error):
        return bad_request()
    # The outer account router adds the current account prefix to this redirect.
    # Never trust a browser-supplied host, query, account prefix or arbitrary URL.
    if not re.fullmatch(r'/(?:runs(?:/[0-9]+)?|messages(?:/[a-zA-Z0-9_-]{4,128})?|labels(?:/[a-zA-Z0-9_-]{4,128}/disable)?|settings|accounts|security|backups)?', return_to):
        return_to = '/runs'
    return RedirectResponse(return_to + '?notifications=open', status_code=303)


@app.get('/runs', response_class=HTMLResponse)
def runs(request: Request):
    if not authorized(request):
        return login_redirect()
    with contextlib.closing(connection(CFG)) as db:
        results = db.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 300').fetchall()
    return page(request, 'runs.html', runs=results)


@app.get('/runs/{run_id}', response_class=HTMLResponse)
def run_detail(request: Request, run_id: int, p: int = 1):
    if not authorized(request):
        return login_redirect()
    page_num = max(1, min(p, 10000))
    with contextlib.closing(connection(CFG)) as db:
        run = db.execute('SELECT * FROM runs WHERE id=?', (run_id,)).fetchone()
        if run is None:
            return HTMLResponse(tr('Esecuzione non presente o oltre la retention configurata'), status_code=404)
        events = db.execute('SELECT * FROM events WHERE run_id=? ORDER BY id DESC LIMIT 200 OFFSET ?',
                            (run_id, (page_num - 1) * 200)).fetchall()
        count = db.execute('SELECT count(*) FROM events WHERE run_id=?', (run_id,)).fetchone()[0]
    return page(request, 'run_detail.html', run=run, events=events, p=page_num, pages=max(1, (count + 199) // 200))


@app.get('/messages', response_class=HTMLResponse)
def messages(request: Request, q: str = '', p: int = 1, view: str = 'archived'):
    if not authorized(request):
        return login_redirect()
    q = q[:100]
    view = view if view in ('archived', 'deleted', 'excluded', 'all') else 'archived'
    page_num = max(1, min(p, 10000))
    with contextlib.closing(connection(CFG)) as db:
        catalog = _catalog(db)
        conditions: list[str] = []
        args: list[object] = []
        if view == 'archived':
            conditions.append('local_deleted=0 AND sync_excluded=0')
        elif view == 'deleted':
            conditions.append('local_deleted<>0')
        elif view == 'excluded':
            conditions.append('local_deleted=0 AND sync_excluded=1')
        if q:
            conditions.append("(subject LIKE ? ESCAPE '\\' OR sender LIKE ? ESCAPE '\\' OR gmail_id LIKE ? ESCAPE '\\')")
            needle = '%' + q.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%'
            args.extend([needle] * 3)
        where = 'WHERE ' + ' AND '.join(conditions) if conditions else ''
        results = db.execute(f'SELECT * FROM messages {where} ORDER BY internal_ms DESC LIMIT 100 OFFSET ?',
                             (*args, (page_num - 1) * 100)).fetchall()
        count = db.execute(f'SELECT count(*) FROM messages {where}', args).fetchone()[0]
    friendly = []
    for msg in results:
        friendly.append({'id': msg['gmail_id'], 'sender': msg['sender'], 'subject': msg['subject'],
                         'date': msg['internal_ms']//1000, 'size': msg['byte_size'],
                         'labels': ', '.join(catalog.get(x, {}).get('name', x) for x in json.loads(msg['labels_json'])),
                         'present': msg['remote_present'], 'trashed': bool(msg['trashed_at']),
                         'deleted': int(msg['local_deleted']), 'excluded': bool(msg['sync_excluded']),
                         'protected': msg['retention_protected_at'] is not None, 'sha': msg['sha256']})
    return page(request, 'messages.html', messages=friendly, q=q, view=view, p=page_num,
                pages=max(1, (count + 99)//100), count=count, notice=request.query_params.get('notice', ''),
                error=request.query_params.get('error', ''), batch_count=request.query_params.get('count', ''))


@app.post('/messages/delete-local-batch')
def delete_messages_local_batch(request: Request, token: str = Form(...), message_ids: list[str] | None = Form(None), confirm: str = Form('')):
    if not authorized(request) or not validate_csrf(request, token):
        return bad_request()
    if confirm != 'delete-local-batch':
        return RedirectResponse('/messages?view=archived&error=batch-confirm', status_code=303)
    try:
        accepted, request_id, count = request_local_delete_batch(CFG, message_ids or [])
    except ArchiveError:
        return RedirectResponse('/messages?view=archived&error=batch-invalid', status_code=303)
    if not accepted:
        return RedirectResponse(f'/messages?view=archived&error=queued&id={request_id}', status_code=303)
    return RedirectResponse(f'/messages?view=archived&notice=batch-queued&count={count}&id={request_id}', status_code=303)


@app.get('/messages/{msg_id}/preview', response_class=HTMLResponse)
def message_preview(request: Request, msg_id: str):
    if not authorized(request):
        return login_redirect()
    try:
        Storage(CFG).object_path(msg_id)
    except ArchiveError:
        return HTMLResponse(tr('ID messaggio non valido'), status_code=404)
    with contextlib.closing(connection(CFG)) as db:
        row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
    if row is None or int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
        return HTMLResponse(tr('Anteprima locale non disponibile'), status_code=404)
    try:
        document = _email_preview_document(row)
    except (ArchiveError, OSError, ValueError, email.errors.MessageError):
        return HTMLResponse(tr('Anteprima EML non disponibile'), status_code=422)
    return HTMLResponse(document)


@app.get('/messages/{msg_id}/attachments/{attachment_index}')
def download_attachment(request: Request, msg_id: str, attachment_index: int):
    if not authorized(request):
        return login_redirect()
    if attachment_index < 0 or attachment_index > 999:
        return HTMLResponse(tr('Allegato non valido'), status_code=404)
    try:
        Storage(CFG).object_path(msg_id)
    except ArchiveError:
        return HTMLResponse(tr('ID messaggio non valido'), status_code=404)
    with contextlib.closing(connection(CFG)) as db:
        row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
    if row is None or int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
        return HTMLResponse(tr('EML locale non disponibile'), status_code=404)
    try:
        message = _read_message(row)
        attachments = _downloadable_parts(message)
    except (ArchiveError, OSError, ValueError, email.errors.MessageError):
        return HTMLResponse(tr('EML locale non disponibile'), status_code=404)
    if attachment_index >= len(attachments):
        return HTMLResponse(tr('Allegato non presente'), status_code=404)
    part, name, _content_type = attachments[attachment_index]
    payload = part.get_payload(decode=True) or b''
    fallback = re.sub(r'[^A-Za-z0-9._-]+', '_', name).strip('._')[:120] or f'allegato-{attachment_index+1}.bin'
    disposition = f"attachment; filename=\"{fallback}\"; filename*=UTF-8''{quote(name, safe='')}"
    return Response(payload, media_type='application/octet-stream', headers={'Content-Disposition': disposition})


@app.get('/messages/{msg_id}', response_class=HTMLResponse)
def message_detail(request: Request, msg_id: str):
    if not authorized(request):
        return login_redirect()
    try:
        Storage(CFG).object_path(msg_id)
    except ArchiveError:
        return HTMLResponse(tr('ID messaggio non valido'), status_code=404)
    with contextlib.closing(connection(CFG)) as db:
        row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
        catalog = _catalog(db)
        pending_restore = db.execute('SELECT value FROM state WHERE key=?',('restore_pending:'+msg_id,)).fetchone()
        restore_rows = db.execute('''SELECT restored_gmail_id,restored_at,method,detail
            FROM gmail_restores WHERE source_gmail_id=? ORDER BY id DESC''', (msg_id,)).fetchall()
    if row is None:
        return HTMLResponse(tr('Messaggio non presente'), status_code=404)
    try:
        content = _message_content(row)
    except (ArchiveError, OSError, ValueError, email.errors.MessageError):
        content = {'headers': {}, 'attachments': [], 'has_html': False}
    local_ok = int(row['local_deleted']) == 0 and int(row['sync_excluded']) == 0 and bool(content.get('headers'))
    if CFG.restore_pending:
        remote={'state':'unknown','detail':tr('Archivio ripristinato offline; riconfigura OAuth.')}
    elif pending_restore:
        remote={'state':'unknown','detail':tr('Esito del precedente ripristino non verificato')}
    elif local_ok:
        remote=_gmail_remote_presence(msg_id,[r['restored_gmail_id'] for r in restore_rows])
    else:
        remote={'state':'not-applicable','detail':''}
    latest_restore = restore_rows[0] if restore_rows else None
    item = {'id': row['gmail_id'], 'sender': row['sender'], 'subject': row['subject'],
            'date': row['internal_ms']//1000, 'size': row['byte_size'], 'sha': row['sha256'],
            'labels': [catalog.get(x, {}).get('name', x) for x in json.loads(row['labels_json'])],
            'present': bool(row['remote_present']), 'trashed': bool(row['trashed_at']),
            'deleted': int(row['local_deleted']), 'deleted_at': row['local_deleted_at'],
            'excluded': bool(row['sync_excluded']), 'protected': row['retention_protected_at'] is not None, 'remote': remote,
            'restored': dict(latest_restore) if latest_restore else None, **content}
    return page(request, 'message_detail.html', message=item,
                notice=request.query_params.get('notice', ''), error=request.query_params.get('error', ''))


@app.get('/messages/{msg_id}/download')
def download_message(request: Request, msg_id: str):
    if not authorized(request):
        return login_redirect()
    try:
        store = Storage(CFG)
        store.object_path(msg_id)
    except ArchiveError:
        return HTMLResponse(tr('ID messaggio non valido'), status_code=404)
    with contextlib.closing(connection(CFG)) as db:
        row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
    if row is None or int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
        return HTMLResponse(tr('EML locale non disponibile'), status_code=404)
    try:
        raw = store.read_verified(row, read_only=True)
    except (ArchiveError,OSError,ValueError,TypeError):
        return HTMLResponse(tr('Integrit\u00e0 EML locale non verificata'),status_code=409)
    return Response(raw,media_type='message/rfc822',headers={'Content-Disposition':f'attachment; filename="{msg_id}.eml"'})


@app.post('/messages/{msg_id}/delete-local')
def delete_message_local(request: Request, msg_id: str, token: str = Form(...), confirm: str = Form('')):
    if not authorized(request) or not validate_csrf(request, token):
        return bad_request()
    if confirm != 'delete-local':
        return RedirectResponse(f'/messages/{msg_id}?error=confirm', status_code=303)
    try:
        Storage(CFG).object_path(msg_id)
    except ArchiveError:
        return RedirectResponse('/messages?view=archived', status_code=303)
    with contextlib.closing(connection(CFG)) as db:
        row = db.execute('SELECT local_deleted,sync_excluded,retention_protected_at FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
    if row is not None and row['retention_protected_at'] is not None:
        return RedirectResponse(f'/messages/{msg_id}?error=protected', status_code=303)
    if row is None or int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
        return RedirectResponse(f'/messages/{msg_id}?error=blocked', status_code=303)
    try:
        accepted, request_id = request_sync(CFG, reason=f'local-delete:{msg_id}')
    except ArchiveError:
        return RedirectResponse(f'/messages/{msg_id}?error=blocked', status_code=303)
    if not accepted:
        return RedirectResponse(f'/messages/{msg_id}?error=queued', status_code=303)
    return RedirectResponse(f'/messages/{msg_id}?notice=delete-queued&id={request_id}', status_code=303)


@app.post('/messages/{msg_id}/restore-gmail')
def restore_message_gmail(request: Request, msg_id: str, token: str = Form(...), confirm: str = Form('')):
    if not authorized(request) or not validate_csrf(request, token):
        return bad_request()
    if confirm != 'restore-gmail':
        return RedirectResponse(f'/messages/{msg_id}?error=restore-confirm', status_code=303)
    with contextlib.closing(connection(CFG)) as db:
        row = db.execute('SELECT local_deleted,sync_excluded FROM messages WHERE gmail_id=?', (msg_id,)).fetchone()
        restored_ids = [str(r['restored_gmail_id']) for r in db.execute(
            'SELECT restored_gmail_id FROM gmail_restores WHERE source_gmail_id=? ORDER BY id DESC', (msg_id,)).fetchall()]
    if row is None or int(row['local_deleted']) != 0 or int(row['sync_excluded']) != 0:
        return RedirectResponse(f'/messages/{msg_id}?error=restore-blocked', status_code=303)
    if INITIAL_CFG.storage is not None:
        with contextlib.closing(connection(CFG)) as db:
            archived = db.execute('SELECT * FROM messages WHERE gmail_id=?',(msg_id,)).fetchone()
            pending_restore=db.execute('SELECT value FROM state WHERE key=?',('restore_pending:'+msg_id,)).fetchone()
        if pending_restore or not archived or not Storage(CFG).verified(archived,read_only=True):
            return RedirectResponse(f'/messages/{msg_id}?error=restore-blocked',status_code=303)
    remote = _gmail_remote_presence(msg_id, restored_ids)
    if remote['state'] == 'present':
        return RedirectResponse(f'/messages/{msg_id}?error=restore-present', status_code=303)
    if remote['state'] != 'missing':
        return RedirectResponse(f'/messages/{msg_id}?error=restore-status', status_code=303)
    try:
        accepted, request_id = request_gmail_restore(CFG, msg_id)
    except ArchiveError:
        return RedirectResponse(f'/messages/{msg_id}?error=restore-blocked', status_code=303)
    if not accepted:
        return RedirectResponse(f'/messages/{msg_id}?notice=restore-gmail-queued&id={request_id}', status_code=303)
    return RedirectResponse(f'/messages/{msg_id}?notice=restore-gmail-queued&id={request_id}', status_code=303)


@app.post('/messages/{msg_id}/restore-local')
def restore_message_local(request: Request, msg_id: str, token: str = Form(...)):
    if not authorized(request) or not validate_csrf(request, token):
        return bad_request()
    try:
        request_local_restore(CFG, msg_id)
    except ArchiveError:
        return RedirectResponse(f'/messages/{msg_id}?error=blocked', status_code=303)
    return RedirectResponse(f'/messages/{msg_id}?notice=restore', status_code=303)


@app.get('/settings',response_class=HTMLResponse)
def settings_page(request:Request):
    if not authorized(request):return login_redirect()
    if INITIAL_CFG.storage is None:return HTMLResponse(tr('Configurazione non gestita dalla GUI'),404)
    from .setup import storage_public, public_origin
    oauth_origin=public_origin()
    return page(request,'settings.html',oauth_origin=oauth_origin,oauth_available=request.headers.get('host','').lower()==urlsplit(oauth_origin).netloc.lower(),storage=storage_public(CFG.storage),auth='key' if CFG.storage.get('private_key') else 'password',
                cleanup_days=CFG.cleanup_days, cleanup_batch=CFG.max_trash_per_run,
                run_at=CFG.run_at,timezone=CFG.timezone,schedule_enabled=CFG.schedule_enabled,schedule_mode=CFG.schedule_mode,schedule_weekday=CFG.schedule_weekday,schedule_monthday=CFG.schedule_monthday,saved=request.query_params.get('saved')=='1',error='')


@app.post('/settings')
async def settings_save(request:Request):
    if not authorized(request) or INITIAL_CFG.storage is None:return bad_request()
    form=await request.form()
    if not validate_csrf(request,str(form.get('token',''))):return bad_request()
    from starlette.concurrency import run_in_threadpool
    from .setup import storage_public,update_settings,public_origin
    try:
        from .accounts import account_config, require_separate_destination
        from .setup import exclusive, storage_fields
        def save():
            with exclusive(INITIAL_CFG.config_source.parent/'accounts.lock'):
                key = request.scope.get('gb_account_id', '')
                current = account_config(INITIAL_CFG.config_source, key)
                require_separate_destination(INITIAL_CFG.config_source, storage_fields(form, current.storage), exclude=key)
                update_settings(form, current.config_source)
        await run_in_threadpool(save)
    except (ArchiveError,OSError,ValueError,KeyError,ImportError) as e:
        oauth_origin=public_origin()
        return page(request,'settings.html',oauth_origin=oauth_origin,oauth_available=request.headers.get('host','').lower()==urlsplit(oauth_origin).netloc.lower(),storage=storage_public(CFG.storage),auth='key' if CFG.storage.get('private_key') else 'password',
                    cleanup_days=CFG.cleanup_days, cleanup_batch=CFG.max_trash_per_run,
                    run_at=CFG.run_at,timezone=CFG.timezone,schedule_enabled=CFG.schedule_enabled,schedule_mode=CFG.schedule_mode,schedule_weekday=CFG.schedule_weekday,schedule_monthday=CFG.schedule_monthday,saved=False,
                    error=str(e) if isinstance(e,ArchiveError) else 'Modifica non applicata. Controlla destinazione, permessi e credenziali.')
    return RedirectResponse('/settings?saved=1',303)


@app.post('/settings/cleanup')
def save_cleanup(request: Request, token: str = Form(...), enabled: str = Form(''),
                 days: str = Form('365'), batch: str = Form('10'), confirm: str = Form('')):
    if not authorized(request) or INITIAL_CFG.storage is None or not validate_csrf(request, token):
        return bad_request()
    from .retention import save_cleanup_policy
    try:
        save_cleanup_policy(CFG, enabled, days, batch, confirm)
    except (ArchiveError, OSError, ValueError, sqlite3.Error):
        return RedirectResponse('/settings?cleanup=blocked', 303)
    return RedirectResponse('/settings?cleanup=saved', 303)


@app.post('/settings/oauth/start')
def oauth_start(request:Request,token:str=Form(...),client_id:str=Form(''),
                client_secret:str=Form(''),mode:str=Form('')):
    if not authorized(request) or INITIAL_CFG.storage is None or not validate_csrf(request,token):
        return bad_request()
    from .oauth_renewal import start_renewal
    key = request.scope.get('gb_account_id', '')
    try:
        draft, url = start_renewal(INITIAL_CFG.config_source, key, mode, client_id, client_secret)
    except (ArchiveError, OSError, ValueError, KeyError, TypeError, sqlite3.Error):
        return RedirectResponse('/settings?oauth=failed',303)
    request.session.pop('account_add_draft', None)
    request.session['oauth_draft'] = draft
    request.session['oauth_account_id'] = key
    return RedirectResponse(url,303)


@app.get('/setup/oauth/callback')
def oauth_renew_callback(request:Request,state:str='',code:str='',error:str=''):
    if not authorized(request) or INITIAL_CFG.storage is None:
        return bad_request()
    from .accounts import complete_add
    from .oauth_renewal import complete_renewal, RenewalStateError, RenewalCommitUncertain
    if request.session.get('account_add_draft'):
        try:
            key=complete_add(INITIAL_CFG.config_source, request.session['account_add_draft'], state, code, error)
        except (ArchiveError,OSError,ValueError,KeyError,TypeError,sqlite3.Error,ImportError):
            return RedirectResponse('/accounts?error=add',303)
        request.session.pop('account_add_draft',None)
        return RedirectResponse('/a/'+key+'/settings?added=1',303)
    key = request.session.get('oauth_account_id', '')
    prefix = '/a/' + key if key else ''
    try:
        outcome = complete_renewal(INITIAL_CFG.config_source, key, request.session.get('oauth_draft'),
                                   state, code, error)
    except RenewalStateError:
        # A foreign or replayed callback must not consume another tab's session.
        return bad_request()
    except RenewalCommitUncertain:
        outcome = 'uncertain'
    except (ArchiveError, OSError, ValueError, KeyError, TypeError, sqlite3.Error, ImportError):
        outcome = 'failed'
    request.session.pop('oauth_draft', None)
    request.session.pop('oauth_account_id', None)
    return RedirectResponse(prefix + '/settings?oauth=' + outcome,303)


@app.get('/accounts', response_class=HTMLResponse)
def accounts_page(request: Request):
    if not authorized(request):
        return login_redirect()
    if INITIAL_CFG.storage is None:
        return HTMLResponse(tr('Configurazione non gestita dalla GUI'),404)
    from .accounts import account_list, suggested_storage, pending_account_list
    from .setup import public_origin, storage_public
    origin=public_origin()
    return page(request, 'accounts.html', accounts=account_list(INITIAL_CFG.config_source),
                pending_accounts=pending_account_list(INITIAL_CFG.config_source),
                storage=storage_public(suggested_storage(CFG)), auth='key' if CFG.storage.get('private_key') else 'password',
                oauth_origin=origin, oauth_available=request.headers.get('host','').lower()==urlsplit(origin).netloc.lower(),
                run_at=CFG.run_at, timezone=CFG.timezone, schedule_enabled=False)


@app.post('/accounts/add')
async def account_add(request: Request):
    if not authorized(request) or INITIAL_CFG.storage is None:
        return bad_request()
    form=await request.form()
    if not validate_csrf(request,str(form.get('token',''))):
        return bad_request()
    from starlette.concurrency import run_in_threadpool
    from .accounts import start_add
    try:
        draft,url=await run_in_threadpool(start_add, INITIAL_CFG.config_source, form)
    except (ArchiveError,OSError,ValueError,KeyError,ImportError):
        return RedirectResponse('/accounts?error=config',303)
    request.session.pop('oauth_draft',None)
    request.session.pop('oauth_account_id',None)
    request.session['account_add_draft']=draft
    return RedirectResponse(url,303)


@app.get('/backups', response_class=HTMLResponse)
def backups_page(request:Request):
    if not authorized(request):return login_redirect()
    if INITIAL_CFG.storage is None:return bad_request()
    from .backup_policy import public_policy,status
    try:
        return page(request,'backups.html',backup_policy=public_policy(INITIAL_CFG.config_source),
                    backup_status=status(INITIAL_CFG.config_source))
    except (ArchiveError,OSError,ValueError,TypeError,KeyError):
        return HTMLResponse(tr('Configurazione backup non valida.'),503)


@app.post('/backups/settings')
async def backups_settings(request:Request):
    if not authorized(request) or INITIAL_CFG.storage is None:return bad_request()
    form=await request.form()
    if not validate_csrf(request,str(form.get('token',''))):return bad_request()
    from .backup_policy import save_policy
    from starlette.concurrency import run_in_threadpool
    try:await run_in_threadpool(save_policy,INITIAL_CFG.config_source,form)
    except (ArchiveError,OSError,ValueError,TypeError,KeyError,ImportError):
        return RedirectResponse('/backups?error=1',303)
    return RedirectResponse('/backups?saved=1',303)


@app.post('/backups/run')
def backups_run(request:Request,token:str=Form(...)):
    if not authorized(request) or INITIAL_CFG.storage is None or not validate_csrf(request,token):return bad_request()
    from .backup_policy import queue_backup
    try:queue_backup(INITIAL_CFG.config_source)
    except (ArchiveError,OSError,ValueError,TypeError,KeyError):
        return RedirectResponse('/backups?error=1',303)
    return RedirectResponse('/backups',303)
