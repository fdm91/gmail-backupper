"""Portable archive storage. Keys are application generated; no filesystem emulation."""
from __future__ import annotations

import base64
import contextlib
import errno
import hashlib
import hmac
import io
import json
import os
import posixpath
import re
import stat
import uuid
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

from .core import ArchiveError, ID_RE, ensure_safe_dir, write_atomic, require_local_mutation

MAX_EML = 150 * 1024 * 1024
MAX_META = 1024 * 1024
MARKER = '.gmail-backupper-volume'
KEY_RE = re.compile(r'^(?:objects|metadata)/[a-zA-Z0-9_-]{2}/[a-zA-Z0-9_-]{4,128}\.(?:eml|json)$')
PROBE_RE = re.compile(r'^\.probe-[0-9a-f]{32}$')


def key_ok(key):
    if key != MARKER and not KEY_RE.fullmatch(key) and not PROBE_RE.fullmatch(key):
        raise ArchiveError('Invalid archive key')
    return key


READ_CHUNK = 1024 * 1024


def digest_stream(stream, limit, destination=None):
    """Hash and optionally copy a complete object using bounded reads."""
    h = hashlib.sha256()
    size = 0
    while True:
        data = stream.read(min(READ_CHUNK, limit - size + 1))
        if not data:
            break
        size += len(data)
        if size > limit:
            raise ArchiveError('Archive object exceeds maximum size')
        h.update(data)
        if destination is not None:
            destination.write(data)
    return h.hexdigest(), size


def read_bounded(stream, limit):
    with io.BytesIO() as data:
        digest_stream(stream,limit,data)
        return data.getvalue()


class ReadableBackend:
    def get(self, key, limit):
        with self.reader(key, limit) as source:
            return read_bounded(source,limit)

    def hash(self, key, limit, destination=None):
        with self.reader(key,limit) as source:
            return digest_stream(source,limit,destination)


def clean_rel(value, *, allow_empty=False):
    value = str(value).strip().strip('/')
    if not value and allow_empty:
        return ''
    if not value or len(value) > 512 or any(not re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', p) or p in ('.','..') for p in value.split('/')):
        raise ArchiveError('Use a dedicated path with letters, numbers, dots, underscores and hyphens')
    return value


def nfs_mount_type(path):
    """Use the longest enclosing Linux mount, not Path.is_mount on bind mounts."""
    def unescape(s):
        return re.sub(r'\\([0-7]{3})', lambda m: chr(int(m.group(1), 8)), s)
    matches = []
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        before, after = line.split(' - ', 1)
        mount = Path(unescape(before.split()[4]))
        if path.is_relative_to(mount):
            matches.append((len(mount.parts), after.split()[0]))
    return max(matches, default=(0, ''))[1]


def digest(data):
    return hashlib.sha256(data).hexdigest(), len(data)


class FilesystemBackend(ReadableBackend):
    def __init__(self, base: Path, subdir: str, *, nfs=False, key_validator=key_ok):
        self.key_validator = key_validator
        self.base, self.subdir, self.nfs = base, clean_rel(subdir), nfs
        self.root = base / self.subdir

    def _check_base(self):
        if self.base.is_symlink() or not self.base.is_dir() or self.base.resolve() != self.base or self.root.resolve() != self.root:
            raise ArchiveError('Storage mount unavailable or unsafe')
        if self.nfs and nfs_mount_type(self.base) not in ('nfs', 'nfs4'):
            raise ArchiveError('The selected NFS volume is not mounted')
        if self.nfs and self.root.exists() and nfs_mount_type(self.root) not in ('nfs','nfs4'):
            raise ArchiveError('Archive directory is not on NFS')

    def _path(self, key):
        self._check_base()
        p = self.root / self.key_validator(key)
        for parent in [self.root, *[self.root / Path(*p.relative_to(self.root).parts[:i]) for i in range(1,len(p.relative_to(self.root).parts)+1)]]:
            if parent.is_symlink():
                raise ArchiveError('Symlink in archive path')
        return p

    def prepare(self):
        self._check_base()
        ensure_safe_dir(self.base, self.root)
        return not any(self.root.iterdir())

    @contextlib.contextmanager
    def reader(self, key, limit):
        p = self._path(key)
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            info=os.fstat(f.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ArchiveError('Archive object is not a regular file')
            if info.st_size>limit:
                raise ArchiveError('Archive object exceeds maximum size')
            yield f

    def exists(self, key):
        try:
            return stat.S_ISREG(self._path(key).lstat().st_mode) or self._invalid_file()
        except FileNotFoundError:
            return False

    @staticmethod
    def _invalid_file():
        raise ArchiveError('Archive object is not a regular file')

    def put(self, key, data, *, exclusive=False):
        p = self._path(key)
        ensure_safe_dir(self.base, p.parent)
        if exclusive:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(data); f.flush(); os.fsync(f.fileno())
        else:
            write_atomic(p, data, base=self.base)

    def delete(self, key):
        p = self._path(key)
        if not self.exists(key):
            return
        p.unlink()


class SFTPBackend(ReadableBackend):
    def __init__(self, options, *, key_validator=key_ok):
        self.key_validator = key_validator
        self.options = options
        self.root = '/' + clean_rel(options['path'])
        self._scope = None
        self._channel = None

    @contextlib.contextmanager
    def job_scope(self):
        # One backend instance per job/account. Never a global credential pool.
        if self._scope is not None:
            raise ArchiveError('Nested SFTP job scope')
        self._scope = contextlib.ExitStack()
        try:
            yield
        finally:
            scope=self._scope
            self._scope=None
            self._channel=None
            scope.close()

    @contextlib.contextmanager
    def _session(self):
        if self._scope is None:
            with self._connect() as sftp:
                yield sftp
            return
        if self._channel is None:
            self._channel=self._scope.enter_context(self._connect())
        try:
            yield self._channel
        except (FileNotFoundError,FileExistsError):
            raise
        except BaseException as e:
            # Drop a failed channel. Do not retry the operation (especially
            # writes); a later explicit operation must pin a new connection.
            self._channel=None
            self._scope.close()
            if isinstance(e,ArchiveError) or not isinstance(e,Exception):raise
            raise ArchiveError(f'SFTP operation failed ({type(e).__name__})') from None

    @contextlib.contextmanager
    def _connect(self):
        import paramiko
        opts = self.options
        expected = opts['fingerprint'].rstrip('=')
        class Pinned(paramiko.MissingHostKeyPolicy):
            def missing_host_key(self, client, hostname, key):
                actual = 'SHA256:' + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip('=')
                if not hmac.compare_digest(actual, expected):
                    raise ArchiveError('SFTP host key fingerprint mismatch')
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(Pinned())
        try:
            key = None
            if opts.get('private_key'):
                for kind in (paramiko.Ed25519Key, paramiko.RSAKey, paramiko.ECDSAKey):
                    try:
                        key = kind.from_private_key(io.StringIO(opts['private_key']), password=opts.get('key_passphrase') or None)
                        break
                    except (paramiko.SSHException, ValueError):
                        pass
                if key is None:
                    raise ArchiveError('Unsupported or invalid SFTP private key')
            client.connect(opts['host'], port=opts['port'], username=opts['username'],
                           password=opts.get('password') or None, pkey=key,
                           allow_agent=False, look_for_keys=False,
                           timeout=12, banner_timeout=12, auth_timeout=12)
            with client.open_sftp() as sftp:
                sftp.get_channel().settimeout(30)
                yield sftp
        except ArchiveError:
            raise
        except (FileNotFoundError, FileExistsError):
            raise
        except Exception as e:
            raise ArchiveError(f'SFTP operation failed ({type(e).__name__})') from None
        finally:
            client.close()

    def _dir(self, sftp, path, create=False):
        current = '/'
        for part in PurePosixPath(path).parts[1:]:
            current = posixpath.join(current, part)
            try:
                info = sftp.lstat(current)
            except FileNotFoundError:
                if not create:
                    raise
                sftp.mkdir(current, mode=0o700)
                info = sftp.lstat(current)
            if not stat.S_ISDIR(info.st_mode):
                raise ArchiveError('SFTP directory or symlink is unsafe')

    def _file(self, sftp, key, create_parent=False):
        p = posixpath.join(self.root, self.key_validator(key))
        self._dir(sftp, posixpath.dirname(p), create_parent)
        try:
            if not stat.S_ISREG(sftp.lstat(p).st_mode):
                raise ArchiveError('SFTP object is not a regular file')
        except FileNotFoundError:
            pass
        return p

    def prepare(self):
        with self._session() as sftp:
            self._dir(sftp, self.root, True)
            return not sftp.listdir(self.root)

    @contextlib.contextmanager
    def reader(self, key, limit):
        with self._session() as sftp:
            path=self._file(sftp,key)
            if sftp.lstat(path).st_size>limit:
                raise ArchiveError('Archive object exceeds maximum size')
            with sftp.open(path,'rb') as f:
                yield f

    def exists(self, key):
        with self._session() as sftp:
            try:
                return stat.S_ISREG(sftp.lstat(self._file(sftp, key)).st_mode)
            except FileNotFoundError:
                return False

    def put(self, key, data, *, exclusive=False):
        with self._session() as sftp:
            p = self._file(sftp, key, True)
            if exclusive:
                with sftp.open(p, 'wx') as f:
                    f.write(data)
                sftp.chmod(p,0o600)
                return
            temp = posixpath.join(posixpath.dirname(p), '.tmp-' + uuid.uuid4().hex)
            try:
                with sftp.open(temp, 'wx') as f:
                    f.write(data)
                sftp.chmod(temp, 0o600)
                # OpenSSH atomic replacement extension. Never remove destination first.
                sftp.posix_rename(temp, p)
            finally:
                try:
                    sftp.remove(temp)
                except FileNotFoundError:
                    pass

    def delete(self, key):
        with self._session() as sftp:
            try:
                sftp.remove(self._file(sftp, key))
            except FileNotFoundError:
                pass


class S3Backend(ReadableBackend):
    def __init__(self, options, *, key_validator=key_ok):
        self.key_validator = key_validator
        import boto3
        from botocore.config import Config
        self.bucket = options['bucket']
        self.prefix = clean_rel(options['prefix']) + '/'
        self.client = boto3.client('s3', endpoint_url=options.get('endpoint') or None,
            region_name=options['region'], aws_access_key_id=options['access_key'],
            aws_secret_access_key=options['secret_key'],
            config=Config(signature_version='s3v4', connect_timeout=10, read_timeout=30,
                          retries={'max_attempts': 2, 'mode': 'standard'},
                          s3={'addressing_style': 'path'}))

    def _key(self, key):
        return self.prefix + self.key_validator(key)

    def _call(self, method, **kwargs):
        from botocore.exceptions import ClientError
        try:
            return getattr(self.client, method)(Bucket=self.bucket, **kwargs)
        except ClientError as e:
            code = str(e.response.get('Error', {}).get('Code', ''))
            if code in ('NoSuchKey', 'NotFound', '404'):
                raise FileNotFoundError('S3 object not found') from None
            if code in ('PreconditionFailed','412'):
                raise FileExistsError('Archive marker already exists') from None
            raise ArchiveError('S3 operation refused or failed') from None
        except Exception as e:
            raise ArchiveError(f'S3 operation failed ({type(e).__name__})') from None

    def prepare(self):
        return not self._call('list_objects_v2', Prefix=self.prefix, MaxKeys=1).get('Contents')

    @contextlib.contextmanager
    def reader(self, key, limit):
        result = self._call('get_object', Key=self._key(key))
        with contextlib.closing(result['Body']) as f:
            if int(result.get('ContentLength', 0)) > limit:
                raise ArchiveError('Archive object exceeds maximum size')
            yield f

    def exists(self, key):
        try:
            self._call('head_object', Key=self._key(key))
            return True
        except FileNotFoundError:
            return False

    def put(self, key, data, *, exclusive=False):
        kwargs = {'IfNoneMatch': '*'} if exclusive else {}
        self._call('put_object', Key=self._key(key), Body=data, **kwargs)

    def delete(self, key):
        self._call('delete_object', Key=self._key(key))


def normalize_options(kind, values):
    """Whitelist fields; never accept arbitrary host filesystem paths or insecure TLS."""
    if kind in ('local','nfs'):
        return {'kind': kind, 'path': clean_rel(values.get('path',''))}
    if kind == 'sftp':
        host = str(values.get('host','')).strip()
        username = str(values.get('username','')).strip()
        fingerprint = str(values.get('fingerprint','')).strip().rstrip('=')
        port = int(values.get('port') or 22)
        if not host or len(host)>253 or not username or len(username)>128 or not 1<=port<=65535 or not re.fullmatch(r'SHA256:[A-Za-z0-9+/]{43}',fingerprint):
            raise ArchiveError('SFTP host, user, port and verified SHA256 fingerprint are required')
        password = str(values.get('password',''))
        private_key = str(values.get('private_key',''))
        if not password and not private_key:
            raise ArchiveError('SFTP password or private key required')
        return {'kind':kind,'path':clean_rel(values.get('path','')), 'host':host,'username':username,'port':port,
                'fingerprint':fingerprint,'password':password,'private_key':private_key,'key_passphrase':str(values.get('key_passphrase',''))}
    if kind == 's3':
        endpoint = str(values.get('endpoint','')).strip()
        if endpoint:
            parsed = urlsplit(endpoint)
            if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password or parsed.path not in ('','/') or parsed.query or parsed.fragment:
                raise ArchiveError('S3 endpoint must be an HTTPS origin')
        bucket = str(values.get('bucket','')).strip()
        region = str(values.get('region','')).strip()
        access = str(values.get('access_key','')); secret = str(values.get('secret_key',''))
        if not re.fullmatch(r'[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]',bucket) or not re.fullmatch(r'[a-z0-9-]{1,64}',region) or not access or not secret:
            raise ArchiveError('S3 bucket, region and credentials required')
        return {'kind':kind,'endpoint':endpoint,'bucket':bucket,'region':region,'prefix':clean_rel(values.get('prefix','')), 'access_key':access,'secret_key':secret}
    raise ArchiveError('Unknown storage backend')


def backend(options, *, key_validator=key_ok):
    kind = options['kind']
    if kind in ('local','nfs'):
        base = Path(os.environ.get('GB_LOCAL_ROOT','/storage/local') if kind=='local' else os.environ.get('GB_NFS_ROOT','/storage/nfs'))
        return FilesystemBackend(base,options['path'],nfs=(kind=='nfs'),key_validator=key_validator)
    if kind == 'sftp':
        return SFTPBackend(options,key_validator=key_validator)
    if kind == 's3':
        return S3Backend(options,key_validator=key_validator)
    raise ArchiveError('Unknown storage backend')


def marker_bytes(account, archive_id):
    return json.dumps({'schema':2,'account':account,'archive_id':archive_id},sort_keys=True).encode()


def initialize_archive(options, account, archive_id):
    """Never claim an existing unrelated directory/prefix; retries only for same UUID."""
    b = backend(options)
    expected = marker_bytes(account,archive_id)
    empty = b.prepare()
    if empty:
        b.put(MARKER,expected,exclusive=True)
    if not hmac.compare_digest(b.get(MARKER,MAX_META),expected):
        raise ArchiveError('Archive belongs to a different instance or account')
    probe(b)


def probe(b):
    key = '.probe-' + uuid.uuid4().hex
    first, second = os.urandom(64), os.urandom(64)
    b.put(key,first,exclusive=True)
    try:
        if b.get(key,1024)!=first:
            raise ArchiveError('Storage readback failed')
        b.put(key,second)
        if b.get(key,1024)!=second:
            raise ArchiveError('Storage overwrite readback failed')
    finally:
        b.delete(key)
    if b.exists(key):
        raise ArchiveError('Storage probe cleanup failed')


def storage_job_scope(backend):
    return backend.job_scope() if isinstance(backend,SFTPBackend) else contextlib.nullcontext()


class ManagedStorage:
    """Same high-level API as legacy Storage, with backend-native operations."""
    def __init__(self,cfg):
        self.cfg=cfg
        self.root=cfg.archive_root  # logical paths only, never opened locally
        self.backend=backend(cfg.storage)

    def job_scope(self):
        return storage_job_scope(self.backend)

    def check_readonly(self):
        try:
            if not hmac.compare_digest(self.backend.get(MARKER,MAX_META),marker_bytes(self.cfg.account,self.cfg.archive_id)):
                raise ArchiveError('Archive identity mismatch')
        except FileNotFoundError:
            raise ArchiveError('Archive identity marker missing') from None

    def check(self):
        self.check_readonly()

    def _keys(self, msg_id):
        if not ID_RE.fullmatch(msg_id):
            raise ArchiveError('Invalid Gmail ID')
        return f'objects/{msg_id[:2]}/{msg_id}.eml',f'metadata/{msg_id[:2]}/{msg_id}.json'

    def object_path(self,msg_id):
        return self.root / self._keys(msg_id)[0]

    def meta_path(self,msg_id):
        return self.root / self._keys(msg_id)[1]

    def presence(self,msg_id):
        self.check_readonly()
        return tuple(self.backend.exists(k) for k in self._keys(msg_id))

    def read_verified(self,row,*,read_only=False):
        return self.read_verified_pair(row)[0]

    def read_verified_pair(self,row):
        self.check_readonly()
        obj, side = self._keys(row['gmail_id'])
        raw = self.backend.get(obj,MAX_EML)
        sha, size = digest(raw)
        original_side = self.backend.get(side,MAX_META)
        self._verify_pair(row,sha,size,original_side)
        return raw,original_side

    @staticmethod
    def _verify_pair(row,sha,size,side):
        metadata = json.loads(side)
        if not isinstance(metadata,dict) or not isinstance(metadata.get('label_ids'),list):
            raise ArchiveError('Invalid archive metadata')
        if (not hmac.compare_digest(sha,row['sha256']) or size!=row['byte_size'] or metadata.get('id')!=row['gmail_id'] or
            metadata.get('sha256')!=sha or metadata.get('size')!=size or sorted(metadata.get('label_ids',[]))!=sorted(json.loads(row['labels_json']))):
            raise ArchiveError('Integrit\u00e0 EML locale non verificata')

    def read_verified_sidecar(self,row):
        self.check_readonly()
        _,side=self._keys(row['gmail_id'])
        original=self.backend.get(side,MAX_META)
        self._verify_pair(row,row['sha256'],row['byte_size'],original)
        return original

    def copy_verified_eml(self,row,destination=None,*,sidecar=None):
        self.check_readonly()
        obj,_=self._keys(row['gmail_id'])
        side=sidecar if sidecar is not None else self.read_verified_sidecar(row)
        sha,size=self.backend.hash(obj,MAX_EML,destination)
        self._verify_pair(row,sha,size,side)
        return sha,size

    def verified(self,row,labels=None,*,read_only=False):
        try:
            self.copy_verified_eml(row)
            return True
        except (ArchiveError,OSError,ValueError,TypeError,KeyError):
            return False

    def _meta(self,msg,raw,labels):
        sha,size=digest(raw)
        ids=sorted(set(msg.get('labelIds',[])))
        if any(x not in labels for x in ids):
            raise ArchiveError('Unknown Gmail label')
        return {'schema':2,'id':msg['id'],'thread_id':msg.get('threadId',''),'internal_ms':int(msg['internalDate']),
                'size':size,'sha256':sha,'label_ids':ids,'label_names':[labels[x]['name'] for x in ids]}

    def intended_metadata(self,msg,raw,labels):
        return json.dumps(self._meta(msg,raw,labels),ensure_ascii=False).encode()

    def intended_relabel(self,row,labels_new,catalog):
        _,side=self._keys(row['gmail_id'])
        meta=json.loads(self.backend.get(side,MAX_META))
        meta['label_ids']=sorted(set(labels_new))
        meta['label_names']=[catalog[x]['name'] for x in meta['label_ids']]
        return json.dumps(meta,ensure_ascii=False).encode()

    def save(self,msg,raw,labels,old,previous_catalog=None):
        self.check()
        if not raw or len(raw)>MAX_EML:
            raise ArchiveError('Invalid EML size')
        meta=self._meta(msg,raw,labels)
        require_local_mutation(self.cfg, msg['id'], content=(meta['sha256'],meta['size']))
        obj,side=self._keys(msg['id'])
        from .archive_journal import require_intent
        require_intent(self.cfg,msg['id'],'save')
        if self.backend.exists(obj):
            if self.backend.hash(obj,MAX_EML)!=digest(raw):
                raise ArchiveError('Existing EML differs; preserved for manual recovery')
        else:
            self.backend.put(obj,raw,exclusive=True)
        if self.backend.hash(obj,MAX_EML)!=digest(raw):
            raise ArchiveError('Archive EML readback failed')
        self.backend.put(side,json.dumps(meta,ensure_ascii=False).encode())
        if not self.verified({'gmail_id':msg['id'],'sha256':meta['sha256'],'byte_size':meta['size'],'labels_json':json.dumps(meta['label_ids'])}):
            raise ArchiveError('Archive final verification failed')
        return meta['sha256'],meta['size']

    def relabel(self,row,labels_new,catalog,previous_catalog=None):
        self.check()
        self.copy_verified_eml(row)
        _,side=self._keys(row['gmail_id'])
        from .archive_journal import require_intent
        require_intent(self.cfg,row['gmail_id'],'relabel')
        data=self.intended_relabel(row,labels_new,catalog)
        self.backend.put(side,data)
        expected=dict(row);expected['labels_json']=json.dumps(sorted(set(labels_new)))
        self.copy_verified_eml(expected)

    def delete_local(self,row):
        require_local_mutation(self.cfg, str(row['gmail_id']))
        self.check()
        if int(row['local_deleted']):
            return 0
        self.copy_verified_eml(row)
        obj,side=self._keys(row['gmail_id'])
        from .archive_journal import require_intent
        require_intent(self.cfg,row['gmail_id'],'delete')
        # Explicit deletion is non-atomic across two keys; an interrupted deletion fails closed.
        self.backend.delete(obj)
        self.backend.delete(side)
        if any(self.presence(row['gmail_id'])):
            raise ArchiveError('Archive deletion incomplete')
        return 2

    def prune_empty_label_dirs(self):
        return 0
