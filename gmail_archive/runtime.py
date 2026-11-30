"""Container entry point: setup before dashboard/worker, no privileged mounts."""
import importlib
import os
import signal
import sys
import time
from urllib.parse import urlsplit

from .core import ArchiveError,load_config
from .setup import config_path,public_origin,create_setup_app,exclusive


def create_app():
    path=config_path();origin=public_origin()
    # Explicit config path also used by the legacy dashboard import.
    os.environ['GMAIL_ARCHIVE_CONFIG']=str(path)
    setup=create_setup_app(path,origin)
    dashboard=None
    async def app(scope,receive,send):
        nonlocal dashboard
        if scope['type']=='lifespan':
            while True:
                msg=await receive()
                if msg['type']=='lifespan.startup':await send({'type':'lifespan.startup.complete'})
                elif msg['type']=='lifespan.shutdown':
                    await send({'type':'lifespan.shutdown.complete'});return
        if scope['type']!='http':return
        from starlette.responses import PlainTextResponse,RedirectResponse
        headers=dict(scope.get('headers',[]))
        if headers.get(b'host',b'').decode('latin1').lower()!=urlsplit(origin).netloc.lower():
            return await PlainTextResponse('Use the configured instance URL',400)(scope,receive,send)
        if scope['method']=='POST':
            try: length=int(headers.get(b'content-length',b'-1'))
            except ValueError:length=-1
            if not 0<=length<=262144:
                return await PlainTextResponse('Request too large or missing length',413)(scope,receive,send)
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
                return await PlainTextResponse('Invalid configuration; restore the state volume',503)(scope,receive,send)
        return await dashboard(scope,receive,send)
    return app


def worker():
    path=config_path();os.environ['GMAIL_ARCHIVE_CONFIG']=str(path)
    stop=False
    def shutdown(*_):
        nonlocal stop;stop=True
    signal.signal(signal.SIGTERM,shutdown);signal.signal(signal.SIGINT,shutdown)
    while not stop and not path.exists():time.sleep(1)
    if stop:return
    cfg=load_config(path)
    if cfg.storage is None:raise ArchiveError('Managed configuration required')
    from .worker import worker_forever
    with exclusive(path.parent/'worker-instance.lock'):
        worker_forever(cfg)


if __name__=='__main__':
    if len(sys.argv)>1 and sys.argv[1]=='worker':worker()
    else:
        import uvicorn
        uvicorn.run(create_app(),host='0.0.0.0',port=8766,access_log=False,server_header=False,proxy_headers=False)
