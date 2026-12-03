"""Account-local export jobs. Source EMLs are read-only and independently checked."""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import signal
import sqlite3
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from .core import ArchiveError, Storage, connection, get_state, init_db, load_config, now
from .pst_verify import PART_RE

WRITER = Path('/opt/gb-pst/GbPstWriter')
VALIDATED = Path('/opt/gb-pst/validated')
READER = Path('/opt/venv/bin/python')
VERIFIER = Path(__file__).with_name('pst_verify.py').resolve()
TTL = 86400
RESERVE = 512 * 1024 * 1024
MAX_EML = 150 * 1024 * 1024


def available():
    return (WRITER.is_file() and os.access(WRITER, os.X_OK)
            and VALIDATED.is_file() and READER.is_file())


def export_root(cfg, create=False):
    root = cfg.db_path.parent / 'pst-exports'
    if create:
        root.mkdir(mode=0o700,exist_ok=True)
    if root.is_symlink() or (root.exists() and
       (not root.is_dir() or root.stat().st_mode & 0o077)):
        raise ArchiveError('Unsafe export directory')
    return root


def folder_for(row):
    # A Gmail message can have many labels. Keep exactly one Outlook item;
    # every label and the original pre-cleanup label list stay in metadata.
    original = row['retention_labels_json'] or row['pretrash_labels_json']
    labels = set(json.loads(original or row['labels_json']))
    for label, folder in [('DRAFT','Drafts'),('SPAM','Spam'),('TRASH','Trash'),
                          ('SENT','Sent'),('INBOX','Inbox')]:
        if label in labels:
            return folder
    return 'Archive'


def record(row,catalog,nonce):
    labels = json.loads(row['labels_json'])
    original = json.loads(row['retention_labels_json'] or row['pretrash_labels_json'] or '[]')
    return json.dumps({
        'gmail_id':row['gmail_id'], 'internal_ms':row['internal_ms'],
        'byte_size':row['byte_size'], 'sha256':row['sha256'],
        'labels':labels, 'label_names':{label:catalog.get(label,{}).get('name',label)
                                       for label in sorted(set(labels+original))},
        'original_labels':original, 'remote_present':bool(row['remote_present']),
        'protected':row['retention_protected_at'] is not None,
        'folder':folder_for(row), 'nonce':nonce,
    },ensure_ascii=False,separators=(',',':'),sort_keys=True).encode('utf-8')


def send_bytes(fd,data,timeout=300):
    view=memoryview(data)
    until=time.monotonic()+timeout
    while view:
        left=until-time.monotonic()
        if left<=0 or not select.select([], [fd], [], max(0,left))[1]:
            raise ArchiveError('PST writer timeout')
        try:
            n=os.write(fd,view[:65536])
        except BlockingIOError:
            continue
        if n<=0:
            raise ArchiveError('PST writer closed unexpectedly')
        view=view[n:]


def file_sha(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f,'sha256').hexdigest()


def export_to_directory(cfg, directory, *, synthetic_diagnostics=False):
    """Internal engine entry point; caller holds the account job lock."""
    directory=Path(directory).resolve(strict=True)
    if any(directory.iterdir()):
        raise ArchiveError('Export staging directory must be empty')
    store=Storage(cfg)
    store.check()
    nonce=secrets.token_hex(16)
    plan=directory/'expected.sqlite3'
    child_env={'PATH':'/usr/bin:/bin','HOME':str(directory),'TMPDIR':str(directory),
               'DOTNET_CLI_TELEMETRY_OPTOUT':'1','DOTNET_NOLOGO':'1','DOTNET_EnableDiagnostics':'0'}
    with contextlib.closing(connection(cfg)) as db, contextlib.closing(sqlite3.connect(plan)) as expected:
        # Read-only stable catalog: all archived EMLs, even if no longer on Gmail.
        db.execute('BEGIN')
        count,total=db.execute('''SELECT count(*),coalesce(sum(byte_size),0)
            FROM messages WHERE local_deleted=0 AND sync_excluded=0''').fetchone()
        if count<1 or total<1:
            raise ArchiveError('No archived messages to export')
        if shutil.disk_usage(directory).free < RESERVE + total*3 + count*32768:
            raise ArchiveError('Insufficient free space on the state volume')
        catalog=json.loads(get_state(db,'labels_catalog','{}'))
        expected.execute('''CREATE TABLE expected (
            gmail_id TEXT PRIMARY KEY,raw_sha TEXT NOT NULL,raw_size INTEGER NOT NULL,
            meta_sha TEXT NOT NULL,meta_size INTEGER NOT NULL,folder TEXT NOT NULL,
            seen INTEGER NOT NULL DEFAULT 0)''')
        expected.commit()
        p=subprocess.Popen([str(WRITER),str(directory)],stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env=child_env,start_new_session=True)
        try:
            fd=p.stdin.fileno()
            os.set_blocking(fd,False)
            for row in db.execute('''SELECT * FROM messages WHERE local_deleted=0 AND sync_excluded=0
                                      ORDER BY gmail_id'''):
                if not 0 < row['byte_size'] <= MAX_EML:
                    raise ArchiveError('Invalid archived message size')
                if shutil.disk_usage(directory).free < RESERVE + 3*row['byte_size']:
                    raise ArchiveError('Insufficient space during PST export')
                raw=store.read_verified(row,read_only=True)
                header=record(row,catalog,nonce)
                if len(header)>1024*1024:
                    raise ArchiveError('Invalid export metadata size')
                expected.execute('INSERT INTO expected VALUES(?,?,?,?,?,?,0)',
                    (row['gmail_id'],row['sha256'],row['byte_size'],hashlib.sha256(header).hexdigest(),
                     len(header),folder_for(row)))
                send_bytes(fd,struct.pack('<I',len(header)))
                send_bytes(fd,header)
                send_bytes(fd,raw)
            expected.commit()
            send_bytes(fd,b'\0\0\0\0')
            p.stdin.close()
            if p.wait(timeout=900)!=0:
                raise ArchiveError('PST conversion failed')
        finally:
            if p.poll() is None:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(p.pid,signal.SIGKILL)
                p.wait()
            if not p.stdin.closed:
                p.stdin.close()
        db.rollback()
    # Do not publish a file merely because the writer returned zero.
    try:
        args = [str(READER),'-I',str(VERIFIER),str(directory),str(plan),nonce]
        # Only the standalone synthetic probe opts in; never expose customer
        # email or libpff exception details in ordinary worker logs.
        if synthetic_diagnostics:
            args.append('--synthetic-diagnostics')
        output = None if synthetic_diagnostics else subprocess.DEVNULL
        subprocess.run(args, check=True, stdin=subprocess.DEVNULL,
            stdout=output, stderr=output, env=child_env, timeout=86400)
    except (subprocess.SubprocessError,OSError) as exc:
        raise ArchiveError('PST independent readback failed') from exc
    with contextlib.closing(sqlite3.connect(plan)) as expected:
        if expected.execute('SELECT count(*) FROM expected WHERE seen=1').fetchone()[0]!=count:
            raise ArchiveError('Incomplete PST verification')
    plan.unlink()
    files=[]
    for path in sorted(directory.iterdir()):
        if not PART_RE.fullmatch(path.name) or path.is_symlink() or not path.is_file():
            raise ArchiveError('Unexpected PST output')
        with path.open('rb') as f:
            os.fsync(f.fileno())
        files.append({'name':path.name,'size':path.stat().st_size,'sha256':file_sha(path)})
    if not files:
        raise ArchiveError('Empty PST export')
    return count,files


def execute_export(cfg, job_id):
    if cfg.storage is None or not available():
        raise ArchiveError('PST engine not available')
    init_db(cfg)
    with (cfg.db_path.parent/'gmail-sync.lock').open('a+') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise ArchiveError('Another account operation is running') from exc
        if cfg.config_source:
            current=load_config(cfg.config_source)
            if current.account!=cfg.account or current.archive_id!=cfg.archive_id:
                raise ArchiveError('Account changed')
            cfg=current
        with contextlib.closing(connection(cfg)) as db:
            if not db.execute("SELECT 1 FROM requests WHERE id=? AND reason='pst-export' AND state='RUNNING'",(job_id,)).fetchone():
                raise ArchiveError('Invalid export job')
        root=export_root(cfg,create=True)
        target=root/f'pst-{job_id}'
        if target.exists() or target.is_symlink():
            raise ArchiveError('Export destination already exists')
        stage=Path(tempfile.mkdtemp(prefix=f'.pending-{job_id}-',dir=root))
        try:
            count,files=export_to_directory(cfg,stage)
            stage.rename(target)
            with contextlib.closing(connection(cfg)) as db:
                stamp=now()
                db.execute('INSERT INTO pst_exports(job_id,created_at,expires_at,message_count,files_json) VALUES(?,?,?,?,?)',
                           (job_id,stamp,stamp+TTL,count,json.dumps(files)))
                db.commit()
        finally:
            # Failed conversion never publishes a partially verified PST.
            if stage.exists() and not stage.is_symlink():
                shutil.rmtree(stage)


def export_jobs(cfg):
    with contextlib.closing(connection(cfg)) as db:
        rows=db.execute("""SELECT r.id,r.state,r.requested_at,e.expires_at,e.message_count,e.files_json
            FROM requests r LEFT JOIN pst_exports e ON e.job_id=r.id
            WHERE r.reason='pst-export' ORDER BY r.id DESC LIMIT 20""").fetchall()
    result=[]
    for row in rows:
        item=dict(row)
        ready=(item['state']=='DONE' and item['expires_at'] is not None and item['expires_at']>now())
        item['files']=json.loads(item['files_json']) if ready else []
        result.append(item)
    return result


def download_path(cfg, job_id, name):
    if not PART_RE.fullmatch(name) or job_id<1:
        raise ArchiveError('Invalid export')
    with contextlib.closing(connection(cfg)) as db:
        row=db.execute("""SELECT e.* FROM pst_exports e JOIN requests r ON r.id=e.job_id
            WHERE e.job_id=? AND e.expires_at>? AND r.state='DONE' AND r.reason='pst-export'""",
            (job_id,now())).fetchone()
    if not row:
        raise ArchiveError('Export not available')
    entry=next((x for x in json.loads(row['files_json']) if x['name']==name),None)
    directory=export_root(cfg)/f'pst-{job_id}'
    path=directory/name
    if not entry or directory.is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_size!=entry['size']:
        raise ArchiveError('Export not available')
    if file_sha(path)!=entry['sha256']:
        raise ArchiveError('Export checksum changed')
    return path,entry


def reap_exports(cfg):
    """Delete only expired or abandoned generated exports, never archive EMLs."""
    root=export_root(cfg)
    if not root.is_dir():
        return
    with contextlib.closing(connection(cfg)) as db:
        for directory in root.iterdir():
            match=re.fullmatch(r'(?:pst-|\.pending-)([1-9][0-9]*)(?:-[A-Za-z0-9_]+)?',directory.name)
            if not match or directory.is_symlink() or not directory.is_dir():
                continue
            job=int(match[1])
            r=db.execute('SELECT state FROM requests WHERE id=?',(job,)).fetchone()
            if r and r['state'] in ('RUNNING','QUEUED'):
                continue
            e=db.execute('SELECT expires_at FROM pst_exports WHERE job_id=?',(job,)).fetchone()
            if e and r and r['state']=='DONE' and e['expires_at']>now():
                continue
            shutil.rmtree(directory)
            db.execute('DELETE FROM pst_exports WHERE job_id=?',(job,))
        db.commit()
