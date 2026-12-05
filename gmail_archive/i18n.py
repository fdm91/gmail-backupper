"""Request-local translations; never rewrite rendered mail or untrusted HTML."""
from __future__ import annotations

import contextlib
import contextvars
import json
import os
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
