"""Manual public Docker Hub lookup; no registry credentials or engine access."""
from __future__ import annotations

import json
import re
import threading
import time

import requests

URL = 'https://hub.docker.com/v2/namespaces/fdm91/repositories/gmail-backupper/tags'
TAGS_URL = 'https://hub.docker.com/r/fdm91/gmail-backupper/tags'
STABLE = re.compile(r'(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})')
TTL = 300
ERROR_TTL = 30
MAX_RESPONSE = 2 * 1024 * 1024
MAX_PAGES = 4
TOTAL_SECONDS = 12


def version_tuple(value):
    match = STABLE.fullmatch(value) if isinstance(value,str) else None
    return tuple(map(int,match.groups())) if match else None


def latest_stable():
    deadline=time.monotonic()+TOTAL_SECONDS
    candidates=[]
    with requests.Session() as session:
        # Never use netrc or environment credentials/proxies for this public check.
        session.trust_env=False
        for page in range(1,MAX_PAGES+1):
            remaining=deadline-time.monotonic()
            if remaining<=0:
                raise ValueError('Update check timed out')
            with session.get(URL,params={'page':page,'page_size':100},
                             headers={'Accept':'application/json','User-Agent':'GmailBackupper-UpdateCheck'},
                             timeout=(min(3,remaining),min(4,remaining)),
                             stream=True,allow_redirects=False) as response:
                if response.status_code!=200:
                    raise ValueError('Update service unavailable')
                data=bytearray()
                for chunk in response.iter_content(chunk_size=16384):
                    if time.monotonic()>deadline or len(data)+len(chunk)>MAX_RESPONSE:
                        raise ValueError('Update response exceeded its budget')
                    data.extend(chunk)
                doc=json.loads(data)
            if not isinstance(doc,dict) or not isinstance(doc.get('results'),list) or 'next' not in doc:
                raise ValueError('Invalid update response')
            if len(doc['results'])>100:
                raise ValueError('Invalid update page')
            for tag in doc['results']:
                if not isinstance(tag,dict) or not isinstance(tag.get('name'),str):
                    raise ValueError('Invalid update tag')
                version=version_tuple(tag['name'])
                if version is None:
                    continue
                images=tag.get('images')
                if not isinstance(images,list) or any(not isinstance(i,dict) for i in images):
                    raise ValueError('Invalid update platform')
                if any(i.get('os')=='linux' and i.get('architecture')=='amd64' and
                       i.get('status') in (None,'active') for i in images):
                    candidates.append((version,tag['name']))
            if doc['next'] is None:
                if not candidates:
                    raise ValueError('No compatible stable release')
                return max(candidates)[1]
            if not isinstance(doc['next'],str) or not doc['next']:
                raise ValueError('Invalid update pagination')
            # Do not follow a provider-supplied URL. Only the fixed URL is used.
        raise ValueError('Update pagination exceeded its budget')


class UpdateCheck:
    def __init__(self):
        self.lock=threading.Lock()
        self.last_attempt=None
        self.last_success=None
        self.latest=None
        self.failed=False

    def snapshot(self,installed,*,checking=False):
        status='not_checked'
        if checking:
            status='checking'
        elif self.failed:
            status='unavailable'
        elif self.latest is not None:
            current=version_tuple(installed)
            status=('unavailable' if current is None else
                    'available' if version_tuple(self.latest)>current else 'current')
        return dict(status=status,installed=installed,latest=self.latest,
                    checked_at=self.last_success,url=TAGS_URL)

    def check(self,installed):
        if not self.lock.acquire(blocking=False):
            return self.snapshot(installed,checking=True)
        try:
            stamp=time.monotonic()
            if self.last_attempt is not None and stamp-self.last_attempt<(ERROR_TTL if self.failed else TTL):
                return self.snapshot(installed)
            try:
                latest=latest_stable()
                if version_tuple(latest) is None:
                    raise ValueError('Invalid stable version')
                self.latest=latest
                self.last_success=int(time.time())
                self.failed=False
            except (requests.RequestException,OSError,ValueError,TypeError):
                self.failed=True
            self.last_attempt=time.monotonic()
            return self.snapshot(installed)
        finally:
            self.lock.release()


CHECK=UpdateCheck()
