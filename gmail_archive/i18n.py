"""Request-local translations; never rewrite rendered mail or untrusted HTML."""
from __future__ import annotations

import contextlib
import contextvars
import json
import os
import re
from pathlib import Path
from urllib.parse import urlencode

LANGUAGES = ('en', 'es', 'fr', 'it')
CURRENT = contextvars.ContextVar('gb_language', default='en')
CATALOG = json.loads(Path(__file__).with_name('translations.json').read_text(encoding='utf-8'))


def language():
    return CURRENT.get()


def tr(text):
    if not isinstance(text,str):return text
    return CATALOG.get(text,{}).get(language(),text)


# Historical catalog rows store diagnostic text, not the current request
# language. Localize recognized messages at presentation time, retaining IDs,
# counts, digests and technical exception class names unchanged.
_DETAIL_PATTERNS = [
    (r'(FULL|INCREMENTAL) - account autorizzato', '{mode} - account autorizzato', ('mode',)),
    (r'EML (\d+) byte SHA-256 ([0-9a-f]{16})', 'EML {size} byte SHA-256 {digest}', ('size','digest')),
    (r'(\d+) -> (\d+) etichette', '{before} -> {after} etichette', ('before','after')),
    (r'Gmail HTTP 404 \((metadata|raw)\); recupero da riprovare, rimozione non accertata', 'Gmail HTTP 404 ({format}); recupero da riprovare, rimozione non accertata', ('format',)),
    (r'Gmail HTTP 404 \((metadata|raw)\); limite di errori raggiunto, rimozione non accertata', 'Gmail HTTP 404 ({format}); limite di errori raggiunto, rimozione non accertata', ('format',)),
    (r'Gmail HTTP 404 persistente \((metadata|raw)\); (rimozione confermata dalla cronologia|rimozione non accertata); (EML locale verificato e conservato|copia locale attesa non verificata)', 'Gmail HTTP 404 persistente ({format}); {status}; {archive}', ('format','status','archive')),
    (r'Sync parziale: (\d+) errori; retention disabilitata per questo run', 'Sync parziale: {count} errori; retention disabilitata per questo run', ('count',)),
    (r'Inizio verifica SHA-256 su (\d+) EML', 'Inizio verifica SHA-256 su {count} EML', ('count',)),
    (r'Audit completato: (\d+) EML verificati', 'Audit completato: {count} EML verificati', ('count',)),
    (r'(\d+) SHA-256 OK', '{count} SHA-256 OK', ('count',)),
    (r'EML reinserito su Gmail come ([A-Za-z0-9_-]{4,128}); SHA-256 remoto differente dopo INSERT', 'EML reinserito su Gmail come {id}; SHA-256 remoto differente dopo INSERT', ('id',)),
    (r'EML reinserito su Gmail come ([A-Za-z0-9_-]{4,128})', 'EML reinserito su Gmail come {id}', ('id',)),
]


# Single-value legacy diagnostics are matched only against reviewed catalog
# templates. Never format message bodies or arbitrary untrusted strings.
_VALUE_KEYS = tuple(k for k in CATALOG if k.count('{value}')==1 and '{' not in k.replace('{value}',''))
_VALUE_PATTERNS = [(re.compile(re.escape(k).replace(r'\{value\}',r'(.{1,240})')),k) for k in _VALUE_KEYS]


def tr_detail(text):
    if not isinstance(text,str) or not text:
        return text
    if text in CATALOG:
        return tr(text)
    for pattern,key,names in _DETAIL_PATTERNS:
        match=re.fullmatch(pattern,text)
        if match:
            values=dict(zip(names,match.groups()))
            for name in ('status','archive'):
                if name in values:values[name]=tr(values[name])
            if 'mode' in values:values['mode']=tr({'FULL':'Completo','INCREMENTAL':'Incrementale'}[values['mode']])
            return tr(key).format(**values)
    for pattern,key in _VALUE_PATTERNS:
        match=pattern.fullmatch(text)
        if match:
            return tr(key).format(value=match[1])
    error=re.fullmatch(r'([A-Za-z][A-Za-z0-9_]*(?:Error|Exception|Missing)): (.+)',text,re.S)
    if error:
        return error[1]+': '+tr_detail(error[2])
    return text


def preferred(request):
    query=request.query_params.get('lang')
    if query in LANGUAGES:return query
    live=request.headers.get('x-gb-language') if request.headers.get('x-gb-live')=='1' else None
    if live in LANGUAGES:return live
    cookie=request.cookies.get('gb_language')
    if cookie in LANGUAGES:return cookie
    candidates=[]
    for i, item in enumerate(request.headers.get('accept-language','').split(',')[:32]):
        parts=item.strip().lower().split(';')
        code=parts[0].split('-')[0]
        if code not in LANGUAGES:continue
        try:q=float(parts[1].strip().removeprefix('q=')) if len(parts)>1 else 1
        except ValueError:continue
        if 0<q<=1:candidates.append((q,-i,code))
    if candidates:return max(candidates)[2]
    default=os.environ.get('GB_DEFAULT_LANGUAGE','en')
    return default if default in LANGUAGES else 'en'


@contextlib.contextmanager
def locale_context(request):
    token=CURRENT.set(preferred(request))
    try:yield
    finally:CURRENT.reset(token)


def locale_cookie(request,response,secure):
    # Query-based preference persists across onboarding and login; never rewrite
    # the preference cookie during background polling or an OAuth callback.
    if request.method=='GET' and request.headers.get('x-gb-live')!='1' and not request.url.path.endswith('/oauth/callback') and request.query_params.get('lang') in LANGUAGES:
        response.set_cookie('gb_language',language(),max_age=31536000,httponly=True,secure=secure,samesite='lax')


def language_url(request,code):
    # Never carry OAuth codes/state or arbitrary redirect URLs into language links.
    path=request.scope['path']
    if path.startswith('/setup/oauth') or path.endswith('/preview') or path=='/security/qr':path='/';
    prefix='/a/'+request.scope['gb_account_id'] if request.scope.get('gb_account_id') else ''
    query={k:v for k,v in request.query_params.items() if k in ('view','q','p')}
    query['lang']=code
    return prefix+path+'?'+urlencode(query)


def configure_templates(templates):
    from . import __version__
    templates.env.globals.update(tr=tr,language=language,language_url=language_url,app_version=__version__)
    templates.env.filters['tr']=tr
    templates.env.filters['tr_detail']=tr_detail
