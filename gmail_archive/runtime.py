"""Container entry point: setup before dashboard/worker, no privileged mounts."""
import asyncio
import contextlib
import importlib
import ipaddress
import os
import re
import signal
import sys
import time
from urllib.parse import urlsplit

from .core import ArchiveError,load_config
from .setup import config_path,public_origin,create_setup_app,exclusive


# Explicit address ranges, rather than is_private (which includes unrelated
# special-use addresses). CGNAT is included for private VPNs such as Tailscale.
LAN_NETWORKS = tuple(ipaddress.ip_network(value) for value in (
    '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16',
    '100.64.0.0/10', '::1/128', 'fc00::/7',
))


def lan_address(value):
    try:
        address = ipaddress.ip_address(value)
        if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
            address = address.ipv4_mapped
        return any(address.version == network.version and address in network for network in LAN_NETWORKS)
    except (ValueError, TypeError):
        return False


def lan_host(authority, port):
    # Never resolve an arbitrary Host header: accepting arbitrary DNS names
    # would permit DNS rebinding. Permit localhost and literal LAN addresses.
    if not re.fullmatch(r'(?:[A-Za-z0-9.]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?', authority):
        return False
    try:
        parsed = urlsplit('//' + authority)
        actual_port = 80 if parsed.port is None else parsed.port
        return actual_port == port and (parsed.hostname == 'localhost' or lan_address(parsed.hostname))
    except ValueError:
        return False


def create_app():
    from .backup_lock import primary_config_path
    path=primary_config_path(config_path());origin=public_origin()
    canonical_host=urlsplit(origin).netloc.lower()
    auto_lan=not bool(os.environ.get('GB_PUBLIC_URL'))
    published_port=urlsplit(origin).port or 80
    # Explicit config path also used by the legacy dashboard import.
    os.environ['GMAIL_ARCHIVE_CONFIG']=str(path)
    setup=create_setup_app(path,origin)
    dashboard=None
    from starlette.responses import PlainTextResponse
    from starlette.requests import Request
    from .i18n import locale_context,tr
    def localized(scope,message,status_code=200,**kwargs):
        with locale_context(Request(scope)):
            return PlainTextResponse(tr(message),status_code,**kwargs)
    async def app(scope,receive,send):
        nonlocal dashboard
        if scope['type']=='lifespan':
            while True:
                msg=await receive()
                if msg['type']=='lifespan.startup':await send({'type':'lifespan.startup.complete'})
                elif msg['type']=='lifespan.shutdown':
                    await send({'type':'lifespan.shutdown.complete'});return
        if scope['type']!='http':return
        from starlette.responses import RedirectResponse
        headers=dict(scope.get('headers',[]))
        hosts=[value.decode('latin1').lower() for key,value in scope.get('headers',[]) if key==b'host']
        if len(hosts)!=1:
            return await localized(scope,'Invalid Host header',400)(scope,receive,send)
        host=hosts[0]
        canonical=host==canonical_host
        if auto_lan:
            peer=scope.get('client')
            if not peer or not lan_address(peer[0]):
                return await localized(scope,'Access restricted to a trusted local network',403)(scope,receive,send)
            if not lan_host(host,published_port):
                return await localized(scope,'Use localhost or a private LAN IP address',400)(scope,receive,send)
        elif not canonical:
            return await localized(scope,'Use the configured instance URL',400)(scope,receive,send)
        # Do not let a LAN-IP request initiate OAuth with a localhost callback.
        # Both the bootstrap and OAuth cookies are host-bound.
        # Account paths carry the account identity, never a mutable session selection.
        prefix = ''
        if scope['path'].startswith('/a/'):
            match = re.fullmatch(r'/a/([0-9a-f]{32})(/.*)', scope['path'])
            if not match or not path.exists():
                return await localized(scope,'Account non disponibile',404)(scope,receive,send)
            account_id, logical = match.groups()
            if not (logical == '/' or logical == '/sync' or logical == '/settings' or logical == '/settings/oauth/start' or logical == '/settings/cleanup' or logical == '/exclusions' or logical == '/notifications/dismiss' or logical == '/messages' or logical.startswith('/messages/') or logical == '/labels' or logical.startswith('/labels/') or logical == '/runs' or logical.startswith('/runs/')):
                return await localized(scope,'Pagina non disponibile',404)(scope,receive,send)
            prefix = '/a/' + account_id
            scope = {**scope, 'path': logical, 'raw_path': logical.encode('utf-8'), 'gb_account_id': account_id}
        if not canonical and (scope['path'] in ('/setup/oauth/callback','/settings/oauth/start','/accounts/add') or
                              (not path.exists() and scope['method'] not in ('GET','HEAD'))):
            with locale_context(Request(scope)):
                message=tr('Complete Google authorization using the configured OAuth URL: {url}').format(url=origin)
            return await PlainTextResponse(message,403)(scope,receive,send)
        if len(scope.get('query_string',b''))>8192 or len(scope['path'])>4096:
            return await localized(scope,'Request target too large',414)(scope,receive,send)
        if scope['method']=='POST':
            lengths=[value for key,value in scope.get('headers',[]) if key==b'content-length']
            if len(lengths)!=1 or not re.fullmatch(rb'[0-9]{1,6}',lengths[0]) or b'transfer-encoding' in headers:
                return await localized(scope,'Invalid or missing request length',413)(scope,receive,send)
            length=int(lengths[0])
            if length>262144:
                return await localized(scope,'Request too large',413)(scope,receive,send)
            # Do not trust a declared length alone. Read a bounded body once;
            # reject before form parsing or any state mutation on mismatch.
            body=bytearray()
            original_receive=receive
            try:
                async with asyncio.timeout(15):
                    while True:
                        part=await original_receive()
                        if part['type']!='http.request':
                            return await localized(scope,'Incomplete request',400)(scope,receive,send)
                        chunk=part.get('body',b'')
                        if len(body)+len(chunk)>length:
                            return await localized(scope,'Request length exceeded',413)(scope,receive,send)
                        body.extend(chunk)
                        if not part.get('more_body',False):
                            break
            except TimeoutError:
                return await localized(scope,'Request body timed out',408)(scope,receive,send)
            if len(body)!=length:
                return await localized(scope,'Incomplete request',400)(scope,receive,send)
            delivered=False
            async def receive():
                nonlocal delivered
                if delivered:return await original_receive()
                delivered=True
                return {'type':'http.request','body':bytes(body),'more_body':False}
        if scope['path']=='/healthz':
            try:
                if path.exists():load_config(path)
                result=PlainTextResponse('configured' if path.exists() else 'setup required')
            except Exception:result=PlainTextResponse('invalid configuration',503)
            return await result(scope,receive,send)
        if not path.exists():
            return await setup(scope,receive,send)
        if scope['path'].startswith('/setup') and scope['path']!='/setup/oauth/callback':
            return await RedirectResponse('/login',303)(scope,receive,send)
        if dashboard is None:
            try:
                cfg=load_config(path)
                if cfg.storage is None:raise ArchiveError('Managed configuration required')
                dashboard=importlib.import_module('gmail_archive.web').app
            except Exception:
                return await localized(scope,'Invalid configuration; restore the state volume',503)(scope,receive,send)
        async def account_send(message):
            if prefix and message['type'] == 'http.response.start':
                updated = []
                for name, value in message['headers']:
                    if name.lower() == b'location' and value.startswith(b'/') and not value.startswith(b'//') and value.split(b'?', 1)[0] not in (b'/login', b'/logout', b'/accounts'):
                        value = prefix.encode() + value
                    updated.append((name, value))
                message = {**message, 'headers': updated}
            await send(message)
        return await dashboard(scope,receive,account_send)
    async def guarded(scope,receive,send):
        # Setup restore takes the exclusive barrier itself. All other web
        # mutations and the lazy dashboard initialization use a shared barrier.
        if scope['type']=='http':
            route=scope['path']
            restore=route=='/setup/restore' and scope['method']=='POST'
            if not restore and (scope['method'] not in ('GET','HEAD') or route=='/setup/oauth/callback' or (dashboard is None and path.exists())):
                from .backup_lock import snapshot
                from starlette.responses import PlainTextResponse
                with contextlib.ExitStack() as stack:
                    try:stack.enter_context(snapshot(path.parent.absolute()))
                    except ArchiveError:
                        return await localized(scope,'Backup/restore in progress; retry later',409,headers={'Retry-After':'30','Cache-Control':'no-store'})(scope,receive,send)
                    return await app(scope,receive,send)
        return await app(scope,receive,send)
    return guarded


def managed_worker(path):
    from .backup_lock import lifetime,primary_config_path
    path=primary_config_path(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    with lifetime(path.parent):
        worker(path)


def worker(path=None):
    path=path or config_path();os.environ['GMAIL_ARCHIVE_CONFIG']=str(path)
    stop=False
    def shutdown(*_):
        nonlocal stop;stop=True
    signal.signal(signal.SIGTERM,shutdown);signal.signal(signal.SIGINT,shutdown)
    while not stop and not path.exists():time.sleep(1)
    if stop:return
    cfg=load_config(path)
    if cfg.storage is None or cfg.db_path.parent!=path.parent:
        raise ArchiveError('Primary managed configuration required')
    from .worker import worker_forever
    with exclusive(path.parent/'worker-instance.lock'):
        worker_forever(cfg)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='worker':managed_worker(config_path())
    else:
        import uvicorn
        from .backup_lock import lifetime
        path=config_path().absolute();path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with lifetime(path.parent):
            uvicorn.run(create_app(),host='0.0.0.0',port=8766,access_log=False,server_header=False,proxy_headers=False)
