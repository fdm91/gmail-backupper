"""Private backup repository: bounded streaming, immutable snapshot objects.

Uses the existing normalized, pinned SFTP / HTTPS S3 / mounted FS adapters.
Backup keys have their own validator and cannot be used by the mail archive.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import stat
import uuid
from pathlib import Path

from .core import ArchiveError, ensure_safe_dir
from .storage import (FilesystemBackend, SFTPBackend, S3Backend, backend,
                      normalize_options, storage_job_scope)

MARKER = '.gmail-backupper-backups'
MARKER_BYTES = b'{"application":"gmail-backupper","backup_repository":1}\n'
BACKUP_ID = re.compile(r'[0-9]{8}T[0-9]{6}Z-[0-9a-f]{32}')
ASSET_NAME = re.compile(r'(?:instance\.zip|messages-[0-9]{6}\.zip)')
HEX = re.compile(r'[0-9a-f]{64}')
MAX_ASSET = 4 * 1024**3
MAX_MANIFEST = 4 * 1024**2
CHUNK = 1024**2


def backup_key(key):
    if key == MARKER:
        return key
    if re.fullmatch(r'probes/[0-9a-f]{32}\.json',key):
        return key
    parts = key.split('/')
    if (len(parts) != 3 or parts[0] != 'snapshots' or not BACKUP_ID.fullmatch(parts[1])
            or not (ASSET_NAME.fullmatch(parts[2]) or parts[2] in ('manifest.json','COMPLETE.json','SHA256SUMS'))):
        raise ArchiveError('Invalid backup repository key')
    return key


def sha_file(path):
    with Path(path).open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def copy_bounded(src, dst, limit, expected=None):
    """Stream without reading more than a single MiB into memory."""
    h = hashlib.sha256(); size = 0
    while True:
        data = src.read(CHUNK)
        if not data:
            break
        size += len(data)
        if size > limit:
            raise ArchiveError('Backup object exceeds declared size')
        h.update(data)
        if dst is not None:
            dst.write(data)
    if expected is not None and (size != expected['size'] or not hmac.compare_digest(h.hexdigest(), expected['sha256'])):
        raise ArchiveError('Backup object size or SHA-256 mismatch')
    return {'size':size,'sha256':h.hexdigest()}


def validate_record(record):
    if (not isinstance(record,dict) or set(record) != {'name','size','sha256'}
            or not isinstance(record['name'],str) or not ASSET_NAME.fullmatch(record['name'])
            or type(record['size']) is not int or not 0 < record['size'] <= MAX_ASSET
            or not isinstance(record['sha256'],str) or not HEX.fullmatch(record['sha256'])):
        raise ArchiveError('Invalid backup file record')
    return record


class Repository:
    def __init__(self, options):
        self.options = normalize_options(options.get('kind'),options)
        self.b = backend(self.options, key_validator=backup_key)

    def job_scope(self):
        return storage_job_scope(self.b)

    def prepare(self):
        if self.b.prepare():
            self.b.put(MARKER,MARKER_BYTES,exclusive=True)
            self.sync_parent(MARKER)
        self.check()

    def probe(self):
        """Unique tiny write/readback; never require delete or overwrite rights."""
        self.check()
        key='probes/'+uuid.uuid4().hex+'.json'
        data=b'{"backup_repository_write_probe":1}\n'
        self.b.put(key,data,exclusive=True)
        self.sync_parent(key)
        if self.b.get(key,len(data))!=data:
            raise ArchiveError('Backup destination write/readback probe failed')

    def check(self):
        if self.b.get(MARKER,1024) != MARKER_BYTES:
            raise ArchiveError('Not a Gmail Backupper backup repository')

    def small(self, backup_id, name, limit):
        self.check()
        return self.b.get(backup_key(f'snapshots/{backup_id}/{name}'),limit)

    def sync_parent(self,key):
        if isinstance(self.b,FilesystemBackend):
            p=self.b._path(key)
            # Persist newly-created directory entries all the way to the mount.
            for parent in (p.parent,*p.parent.parents):
                fd=os.open(parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:os.fsync(fd)
                finally:os.close(fd)
                if parent==self.b.base:break

    def put_small(self, backup_id, name, data):
        self.check()
        key = backup_key(f'snapshots/{backup_id}/{name}')
        self.b.put(key,data,exclusive=True)
        self.sync_parent(key)
        if self.b.get(key,len(data)) != data:
            raise ArchiveError('Backup metadata readback failed')

    @contextlib.contextmanager
    def reader(self,key):
        b = self.b
        if isinstance(b,FilesystemBackend):
            p = b._path(key)
            fd = os.open(p,os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise ArchiveError('Backup object is not a regular file')
                yield f
        elif isinstance(b,SFTPBackend):
            with b._session() as sftp:
                with sftp.open(b._file(sftp,key),'rb') as f:
                    yield f
        elif isinstance(b,S3Backend):
            result = b._call('get_object',Key=b._key(key))
            with contextlib.closing(result['Body']) as f:
                yield f
        else:
            raise ArchiveError('Unsupported backup transport')

    def verify(self,backup_id,record,destination=None):
        validate_record(record); self.check()
        key = backup_key(f"snapshots/{backup_id}/{record['name']}")
        with self.reader(key) as src:
            if destination is None:
                copy_bounded(src,None,record['size'],record)
            else:
                fd = os.open(destination,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'wb') as out:
                    copy_bounded(src,out,record['size'],record)
                    out.flush(); os.fsync(out.fileno())

    def publish(self,backup_id,name,path):
        path = Path(path)
        record = validate_record({'name':name,'size':path.stat().st_size,'sha256':sha_file(path)})
        self.check(); key = backup_key(f'snapshots/{backup_id}/{name}'); b = self.b
        with path.open('rb') as src:
            if isinstance(b,FilesystemBackend):
                p=b._path(key); ensure_safe_dir(b.base,p.parent)
                fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
                with os.fdopen(fd,'wb') as dst:
                    copy_bounded(src,dst,record['size'],record)
                    dst.flush(); os.fsync(dst.fileno())
                dirfd=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try: os.fsync(dirfd)
                finally: os.close(dirfd)
            elif isinstance(b,SFTPBackend):
                with b._session() as sftp:
                    p=b._file(sftp,key,True)
                    with sftp.open(p,'wx') as dst:
                        copy_bounded(src,dst,record['size'],record)
                    sftp.chmod(p,0o600)
            elif isinstance(b,S3Backend):
                b._call('put_object',Key=b._key(key),Body=src,ContentLength=record['size'],IfNoneMatch='*')
            else:
                raise ArchiveError('Unsupported backup transport')
        self.verify(backup_id,record)
        return record
