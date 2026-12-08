"""Portable, versioned full-instance backup and fresh-instance recovery.

No Gmail API calls. Only catalogued, verified EMLs and their original sidecars
are exported; SQLite online-backup snapshots include the entire catalog/history.
The caller must hold the exclusive snapshot barrier or the offline lifetime lock.
The repository must be dedicated and trusted. Keep the printed manifest digest
independently: checksums in an attacker-controlled repository are not signatures.
"""
from __future__ import annotations

import argparse
import contextlib
import dataclasses
import datetime as dt
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path

from . import __version__
from .accounts import account_config, account_ids, destination_location
from .backup_lock import lifetime, snapshot
from .backup_transport import (BACKUP_ID, HEX, MAX_ASSET, MAX_MANIFEST,
                               Repository, copy_bounded, validate_record)
from .core import (ArchiveError, ID_RE, Storage, init_db, load_config,
                   set_state, write_atomic)
from .setup import config_path, password_hash, public_origin, save_json, storage_public
from .storage import (FilesystemBackend, MAX_EML, MAX_META, MARKER, backend, marker_bytes,
                      normalize_options, storage_job_scope)

SCHEMA = 1
# Schema 1 uses the same catalog and portable configuration in these releases.
# Future schema changes require an explicit compatibility/migration path.
SNAPSHOT_VERSIONS = frozenset(('1.3.0', '1.3.1', '1.3.2', '1.3.3'))
MAX_ACCOUNTS = 64
MAX_PARTS = 10000
PART_BYTES = 128 * 1024**2
MAX_PART_RAW = max(MAX_EML + MAX_META, PART_BYTES)
MAX_MESSAGES_PER_PART = 4096
MAX_CONFIG = 1024**2
RESERVE = 64 * 1024**2
KEY = re.compile(r'(?:primary|[0-9a-f]{32})')
MSG_MEMBER = re.compile(r'accounts/(primary|[0-9a-f]{32})/(eml|metadata)/([A-Za-z0-9_-]{4,128})\.(eml|json)')
# Deliberately omit credentials, paths, login hash, session keys, MFA secrets,
# tokens, bootstrap/draft state, health cache and legacy retention gate files.
PORTABLE_FIELDS = ('account','archive_id','web_username','retention_years',
                   'max_trash_per_run','protected_labels','full_rescan_days','run_at',
                   'archive_history_days','timezone','schedule_enabled','schedule_mode',
                   'schedule_weekday','schedule_monthday','cleanup_days')
ACTIVE = 'local_deleted=0 AND sync_excluded=0'
LOCAL_WARNING = ('A local backup on the same host/disk does not protect against its loss. '
                 'Use independent external storage and protect access to the readable EML files.')


def require(condition, message):
    if not condition:
        raise ArchiveError(message)


def json_bytes(value):
    return (json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'))+'\n').encode('utf-8')


def free(path, needed):
    require(shutil.disk_usage(path).free >= needed + RESERVE,'Insufficient backup/restore staging space')


def account_key(key):
    require(isinstance(key,str) and KEY.fullmatch(key),'Invalid backup account identity')
    return key


def account_directory(state,key):
    return state if account_key(key)=='primary' else state/'accounts'/key


def archive_keys(msg_id):
    require(isinstance(msg_id,str) and ID_RE.fullmatch(msg_id),'Invalid catalog message ID')
    return f'objects/{msg_id[:2]}/{msg_id}.eml',f'metadata/{msg_id[:2]}/{msg_id}.json'


def source_db(path):
    require(path.is_file() and not path.is_symlink(),'Catalog database is missing or unsafe')
    db=sqlite3.connect(path.resolve().as_uri()+'?mode=ro',uri=True,timeout=10)
    db.row_factory=sqlite3.Row
    db.execute('PRAGMA trusted_schema=OFF')
    db.execute('PRAGMA query_only=ON')
    return db


def integrity(db):
    require([r[0] for r in db.execute('PRAGMA integrity_check')]==['ok'],'SQLite integrity check failed')


def check_quiescent(db):
    require(not db.execute("SELECT 1 FROM requests WHERE state='RUNNING' LIMIT 1").fetchone()
            and not db.execute("SELECT 1 FROM runs WHERE state='RUNNING' LIMIT 1").fetchone()
            and not db.execute("SELECT 1 FROM state WHERE key GLOB 'archive_intent:*' LIMIT 1").fetchone(),
            'Catalog contains interrupted/running work; recover the worker before backup')


def snapshot_db(source,target):
    free(target.parent,source.stat().st_size*2)
    with contextlib.closing(source_db(source)) as src, contextlib.closing(sqlite3.connect(target)) as dst:
        check_quiescent(src)
        src.backup(dst,pages=256,sleep=0.1)
        integrity(dst); check_quiescent(dst)
        dst.execute('PRAGMA journal_mode=DELETE')
    os.chmod(target,0o600)


def separate(left,right):
    a,p=destination_location(left); b,q=destination_location(right)
    if a==b:
        require(p!=q and not p.startswith(q+'/') and not q.startswith(p+'/'),
                'Backup and archive destinations must be separate, non-overlapping prefixes')
    if left['kind'] in ('local','nfs') and right['kind'] in ('local','nfs'):
        p=backend(left).root.resolve(); q=backend(right).root.resolve()
        require(not p.is_relative_to(q) and not q.is_relative_to(p),'Local backup and archive paths overlap')
        # Also catch existing paths exposed under two bind-mount aliases.
        for first,other in ((p,q),(q,p)):
            if first.exists():
                for ancestor in (other,*other.parents):
                    if ancestor.exists():
                        require(not os.path.samefile(first,ancestor),'Backup and archive mount aliases overlap')


def configured_accounts(primary):
    result=[]
    for key in ('',*account_ids(primary)):
        cfg=account_config(primary,key)
        require(cfg.storage is not None,'Only managed accounts support portable instance backup')
        state=account_directory(primary.parent,key or 'primary')
        require(cfg.config_source.parent==state and cfg.db_path.parent==state,
                'Managed database must be in its own instance directory')
        result.append((key or 'primary',cfg))
    require(1<=len(result)<=MAX_ACCOUNTS,'Unsupported account count')
    require(len({c.account for _,c in result})==len(result) and len({c.archive_id for _,c in result})==len(result),
            'Duplicate account/archive identity')
    return result


def portable(cfg):
    values={k:getattr(cfg,k) for k in PORTABLE_FIELDS}
    # If already restored, retain original policy information, not secrets.
    raw=json.loads(cfg.config_source.read_text(encoding='utf-8'))
    if raw.get('restore_pending') is True:
        values['schedule_enabled']=raw.get('restored_schedule_enabled',False) is True
        values['cleanup_days']=int(raw.get('restored_cleanup_days',0))
    values['storage_hint']=storage_public(cfg.storage)
    return values


def checked_pair(row,raw,side):
    checked_pair_digest(row,hashlib.sha256(raw).hexdigest(),len(raw),side)


def checked_pair_digest(row,sha,size,side):
    require(0<size<=MAX_EML and len(side)<=MAX_META,'Invalid EML or metadata size')
    info=json.loads(side)
    labels=json.loads(row['labels_json'])
    require(isinstance(info,dict) and info.get('schema')==2
            and isinstance(info.get('label_ids'),list) and isinstance(labels,list)
            and all(isinstance(x,str) for x in labels+info['label_ids'])
            and row['byte_size']==size and row['sha256']==sha
            and info.get('id')==row['gmail_id'] and info.get('sha256')==sha
            and info.get('size')==size and sorted(info['label_ids'])==sorted(labels),
            'EML, metadata and catalog do not agree')
    require(row['retention_protected_at'] is None or (row['local_deleted']==0 and row['sync_excluded']==0
            and row['retention_labels_json'] is not None),'Invalid protected message state')


def protected_ok(db):
    require(not db.execute('''SELECT 1 FROM messages WHERE retention_protected_at IS NOT NULL
                  AND (local_deleted<>0 OR sync_excluded<>0 OR retention_labels_json IS NULL) LIMIT 1''').fetchone(),
            'Invalid retained-copy protection in database')


def write_zip(path,compression=zipfile.ZIP_DEFLATED):
    z=zipfile.ZipFile(path,'x',compression=compression,compresslevel=3 if compression==zipfile.ZIP_DEFLATED else None,allowZip64=True)
    os.chmod(path,0o600)
    return z


def new_backup_id():
    return dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid.uuid4().hex


def receipt_path(primary,backup_id):
    require(isinstance(backup_id,str) and BACKUP_ID.fullmatch(backup_id),'Invalid backup ID')
    directory=Path(primary).parent/'backup-receipts'
    if directory.exists() or directory.is_symlink():
        require(directory.is_dir() and not directory.is_symlink()
                and directory.stat().st_uid==os.geteuid()
                and not directory.stat().st_mode&0o077,'Unsafe backup receipt directory')
    return directory/(backup_id+'.json')


def start_receipt(primary,backup_id,options):
    path=receipt_path(primary,backup_id)
    path.parent.mkdir(mode=0o700,exist_ok=True)
    fd=os.open(path.parent.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:os.fsync(fd)
    finally:os.close(fd)
    require(not path.exists() and not path.is_symlink(),'Backup ID already has a local receipt')
    value={'schema':1,'id':backup_id,'storage':storage_public(options),
           'started_at':dt.datetime.now(dt.timezone.utc).isoformat(),'result':None}
    save_json(path,value)
    return path,value


def backup(primary,options,*,allow_local=False,part_bytes=PART_BYTES,backup_id=None):
    """Capture a quiescent managed instance. No source/catalog mutation."""
    primary=Path(primary).absolute()
    options=normalize_options(options.get('kind'),options)
    require(options['kind']!='local' or allow_local,'Local backup warning must be acknowledged')
    require(type(part_bytes) is int and 1<=part_bytes<=PART_BYTES,'Invalid ZIP part limit')
    accounts=configured_accounts(primary)
    for _,cfg in accounts:
        separate(options,cfg.storage)
        Storage(cfg).check_readonly()
    backup_id=backup_id if backup_id is not None else new_backup_id()
    receipt,receipt_value=start_receipt(primary,backup_id,options)
    repo=Repository(options)
    manifest={'schema':SCHEMA,'application':'gmail-backupper','version':__version__,
              'id':backup_id,'created_at':dt.datetime.now(dt.timezone.utc).isoformat(),
              'accounts':[],'files':[]}
    with repo.job_scope(), tempfile.TemporaryDirectory(prefix='.dr-backup-',dir=primary.parent) as tmp:
        repo.prepare()
        work=Path(tmp); catalogs={}
        instance=work/'instance.zip'
        instance_raw=0
        with write_zip(instance) as z:
            # Preserve the selected backup schedule and coordinates, but never
            # portable credentials or activate a restored schedule automatically.
            from .backup_policy import public_policy
            policy_hint=public_policy(primary)
            if policy_hint is not None:
                policy_hint.pop('auth',None)
            z.writestr('backup-policy.json',json_bytes(policy_hint))
            for key,cfg in accounts:
                db_path=work/(key+'.sqlite3')
                snapshot_db(cfg.db_path,db_path); catalogs[key]=db_path
                with contextlib.closing(source_db(db_path)) as db:
                    protected_ok(db)
                    count=db.execute('SELECT count(*) FROM messages WHERE '+ACTIVE).fetchone()[0]
                manifest['accounts'].append({'key':key,'messages':count})
                config=json_bytes(portable(cfg))
                require(len(config)<=MAX_CONFIG,'Account configuration is too large')
                instance_raw+=db_path.stat().st_size+len(config)
                require(instance_raw<=MAX_ASSET,'Combined catalog exceeds the current 4 GiB instance ZIP limit')
                free(work,db_path.stat().st_size+len(config))
                z.writestr(f'accounts/{key}/config.json',config)
                z.write(db_path,f'accounts/{key}/archive.sqlite3')
        manifest['files'].append(repo.publish(backup_id,'instance.zip',instance)); instance.unlink()
        number=0; size=0; entries=0; part=None; z=None
        def flush():
            nonlocal z,part,size,entries
            if z is None:return
            z.close();z=None
            manifest['files'].append(repo.publish(backup_id,part.name,part));part.unlink();size=0;entries=0
        try:
            for key,cfg in accounts:
                store=Storage(cfg)
                with store.job_scope(), contextlib.closing(source_db(catalogs[key])) as db:
                    for row in db.execute('SELECT * FROM messages WHERE '+ACTIVE+' ORDER BY gmail_id'):
                        msg=row['gmail_id']
                        require(0<=row['byte_size']<=MAX_EML,'Catalogued EML exceeds backup limit')
                        free(work,row['byte_size']+MAX_META+1024**2)
                        # Preserve the exact sidecar. Stream the original EML
                        # into the private ZIP; a failed check aborts before upload.
                        side=store.read_verified_sidecar(row)
                        checked_pair_digest(row,row['sha256'],row['byte_size'],side)
                        cost=row['byte_size']+len(side)
                        if z is not None and (size+cost>part_bytes or entries>=MAX_MESSAGES_PER_PART):flush()
                        if z is None:
                            number+=1;require(number<=MAX_PARTS,'Backup has too many ZIP parts')
                            part=work/f'messages-{number:06d}.zip';z=write_zip(part)
                        free(work,cost+1024**2)
                        with z.open(f'accounts/{key}/eml/{msg}.eml','w') as destination:
                            sha,actual_size=store.copy_verified_eml(row,destination,sidecar=side)
                        checked_pair_digest(row,sha,actual_size,side)
                        z.writestr(f'accounts/{key}/metadata/{msg}.json',side)
                        size+=cost;entries+=1
                    store.check_readonly()
            flush()
        finally:
            if z is not None:z.close()
        # Each immutable part was read back from the target. Commit last; no
        # completed snapshot is advertised on partial upload or failed readback.
        raw=json_bytes(manifest);require(len(raw)<=MAX_MANIFEST,'Backup manifest exceeds limit')
        sha=hashlib.sha256(raw).hexdigest()
        checksums=''.join(f"{v['sha256']}  {v['name']}\n" for v in manifest['files'])+f'{sha}  manifest.json\n'
        repo.put_small(backup_id,'manifest.json',raw)
        repo.put_small(backup_id,'SHA256SUMS',checksums.encode('ascii'))
        result={'id':backup_id,'manifest_sha256':sha,'accounts':len(accounts),
                'messages':sum(v['messages'] for v in manifest['accounts']),'files':len(manifest['files'])}
        # Persist an independent trusted digest BEFORE remote completion. A
        # crash after COMPLETE can now be reconciled without trusting remote metadata.
        save_json(receipt,{**receipt_value,'result':result})
        repo.put_small(backup_id,'COMPLETE.json',json_bytes({'schema':SCHEMA,'id':backup_id,'manifest_sha256':sha,'manifest_size':len(raw)}))
    return result


def load_manifest(repo,backup_id,expected_sha):
    require(isinstance(backup_id,str) and BACKUP_ID.fullmatch(backup_id),'Invalid backup ID')
    require(isinstance(expected_sha,str) and HEX.fullmatch(expected_sha),'An independently retained manifest SHA-256 is required')
    complete=json.loads(repo.small(backup_id,'COMPLETE.json',1024))
    raw=repo.small(backup_id,'manifest.json',MAX_MANIFEST)
    require(complete=={'schema':SCHEMA,'id':backup_id,'manifest_sha256':expected_sha,'manifest_size':len(raw)}
            and hmac.compare_digest(hashlib.sha256(raw).hexdigest(),expected_sha),'Incomplete backup or manifest authentication mismatch')
    m=json.loads(raw)
    require(isinstance(m,dict) and type(m.get('schema')) is int and m.get('schema')==SCHEMA and m.get('application')=='gmail-backupper'
            and isinstance(m.get('version'),str) and m['version'] in SNAPSHOT_VERSIONS and m.get('id')==backup_id,'Unsupported backup version or identity')
    accounts=m.get('accounts');files=m.get('files')
    require(isinstance(accounts,list) and 1<=len(accounts)<=MAX_ACCOUNTS and isinstance(files,list)
            and 1<=len(files)<=MAX_PARTS+1,'Invalid backup manifest inventory')
    keys=[]
    for a in accounts:
        require(isinstance(a,dict) and set(a)=={'key','messages'} and type(a['messages']) is int
                and 0<=a['messages']<=100000000,'Invalid account inventory')
        keys.append(account_key(a['key']))
    require(keys[0]=='primary' and len(set(keys))==len(keys),'Duplicate or missing primary account')
    for i,f in enumerate(files):
        validate_record(f)
        require(f['name']==('instance.zip' if i==0 else f'messages-{i:06d}.zip'),'Unexpected backup file order or name')
    require(len(files)>1 or not sum(a['messages'] for a in accounts),'Missing message ZIPs')
    return m


def verify_completed_receipt(primary,options,backup_id):
    """Read-only reconciliation using the independently persisted local receipt."""
    options=normalize_options(options.get('kind'),options)
    receipt=private_json(receipt_path(primary,backup_id))
    require(isinstance(receipt,dict) and receipt.get('schema')==1
            and receipt.get('id')==backup_id
            and receipt.get('storage')==storage_public(options),
            'No matching trusted local backup receipt')
    expected=receipt.get('result')
    require(isinstance(expected,dict) and expected.get('id')==backup_id
            and isinstance(expected.get('manifest_sha256'),str),'Backup completion was not prepared')
    repo=Repository(options)
    manifest=load_manifest(repo,backup_id,expected['manifest_sha256'])
    actual={'id':backup_id,'manifest_sha256':expected['manifest_sha256'],
            'accounts':len(manifest['accounts']),
            'messages':sum(a['messages'] for a in manifest['accounts']),'files':len(manifest['files'])}
    require(actual==expected,'Backup receipt inventory mismatch')
    checksums=''.join(f"{v['sha256']}  {v['name']}\n" for v in manifest['files'])+f"{actual['manifest_sha256']}  manifest.json\n"
    require(repo.small(backup_id,'SHA256SUMS',MAX_MANIFEST)==checksums.encode('ascii'),'Backup checksum list mismatch')
    for record in manifest['files']:repo.verify(backup_id,record)
    return actual


def members(z,limit,max_entries):
    infos=z.infolist();require(len(infos)<=max_entries,'Too many ZIP members')
    result={};total=0
    for info in infos:
        mode=info.external_attr>>16
        require(not info.is_dir() and stat.S_IFMT(mode) in (0,stat.S_IFREG)
                and not info.flag_bits&1 and info.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
                and info.filename==info.orig_filename and info.filename not in result,
                'Unsafe, duplicate or unsupported ZIP member')
        total+=info.file_size;require(total<=limit,'Uncompressed ZIP exceeds format limits')
        result[info.filename]=info
    return result


def read_member(z,info,limit):
    require(info.file_size<=limit,'ZIP member exceeds limit')
    with z.open(info) as f:
        data=f.read(limit+1)
        require(len(data)==info.file_size,'Incomplete ZIP member')
        return data


def extract_db(z,info,path):
    require(0<info.file_size<=MAX_ASSET,'Invalid SQLite member size')
    free(path.parent,info.file_size*2)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with z.open(info) as f,os.fdopen(fd,'wb') as out:
        result=copy_bounded(f,out,info.file_size)
        require(result['size']==info.file_size,'Incomplete SQLite member')
        out.flush();os.fsync(out.fileno())


def schema_tables(db):
    tables={r['name'] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    for r in db.execute('PRAGMA table_list'):
        if r['schema']=='main':
            require(r['type']=='table','Unexpected SQLite view/virtual table')
    return tables


def copy_catalog(source,target_cfg):
    """Import only ordinary tables into our own trusted schema, never SQL/DDL
    supplied by a backup. Preserve rows, IDs, protection markers and sequences.
    """
    init_db(target_cfg)
    with contextlib.closing(source_db(source)) as src,contextlib.closing(sqlite3.connect(target_cfg.db_path)) as dst:
        dst.row_factory=sqlite3.Row;dst.execute('PRAGMA trusted_schema=OFF')
        integrity(src);protected_ok(src);check_quiescent(src)
        tables=schema_tables(dst)
        require(schema_tables(src)==tables,'Backup catalog schema does not match this release')
        for table in sorted(tables-{'sqlite_sequence'}):
            # table names originate exclusively from init_db on an empty file.
            require(re.fullmatch(r'[a-z_]+',table),'Unexpected catalog table name')
            names=[r['name'] for r in dst.execute(f'PRAGMA table_info({table})')]
            require(set(names)=={r['name'] for r in src.execute(f'PRAGMA table_info({table})')},'Unexpected catalog columns')
            require(all(re.fullmatch(r'[a-z0-9_]+',name) for name in names),'Invalid catalog column')
            cols=','.join('"'+n+'"' for n in names)
            values=','.join('?' for _ in names)
            dst.executemany(f'INSERT INTO "{table}" ({cols}) VALUES ({values})',src.execute(f'SELECT {cols} FROM "{table}"'))
        if 'sqlite_sequence' in tables:
            dst.execute('DELETE FROM sqlite_sequence')
            for row in src.execute('SELECT name,seq FROM sqlite_sequence'):
                require(row['name'] in tables and type(row['seq']) is int and row['seq']>=0,'Invalid catalog sequence')
                dst.execute('INSERT INTO sqlite_sequence(name,seq) VALUES (?,?)',tuple(row))
        # Never replay an operation queued before the disaster. Retain the row
        # and all historical evidence. Require new full verification for cleanup.
        dst.execute("UPDATE requests SET state='FAILED' WHERE state IN ('QUEUED','RUNNING')")
        set_state(dst,'labels_policy_dirty',1);set_state(dst,'full_verified_cycles',0)
        dst.commit();protected_ok(dst);integrity(dst)
        dst.execute('PRAGMA journal_mode=DELETE')
    os.chmod(target_cfg.db_path,0o600)


def restored_config(portable_config,state,key,options,admin_hash):
    c=portable_config
    require(isinstance(c,dict) and set(c)==set(PORTABLE_FIELDS)|{'storage_hint'},'Invalid portable configuration fields')
    require(isinstance(c['account'],str) and len(c['account'])<=254 and isinstance(c['archive_id'],str)
            and re.fullmatch(r'[0-9a-f]{32}',c['archive_id']) and isinstance(c['web_username'],str)
            and re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',c['web_username']),'Invalid backup account configuration')
    require(type(c['schedule_enabled']) is bool and type(c['cleanup_days']) is int
            and 0<=c['cleanup_days']<=36500,'Invalid backup schedule/cleanup settings')
    directory=account_directory(state,key)
    return {**{k:c[k] for k in PORTABLE_FIELDS},'archive_root':'/storage/logical-archive',
            'db_path':str(directory/'archive.sqlite3'),'health_path':str(directory/'health.json'),
            'oauth_client':str(directory/'client_secret.json'),'oauth_token':str(directory/'token.json'),
            'session_secret':str(directory/'session.key'),'retention_gate':str(directory/'retention.gate'),
            'enable_retention':False,'cleanup_days':0,'schedule_enabled':False,
            'restore_pending':True,'restored_schedule_enabled':c['schedule_enabled'],
            'restored_cleanup_days':c['cleanup_days'],'web_host':'127.0.0.1','web_port':8766,
            'secure_cookie':public_origin().startswith('https://'),'web_password_hash':admin_hash,'storage':options}


def durable_archive_entry(b,key):
    if isinstance(b,FilesystemBackend):
        p=b._path(key)
        for directory in (p.parent,*p.parent.parents):
            fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(fd)
            finally:os.close(fd)
            if directory==b.base:break


def walk_messages(repo,manifest,work,catalogs,*,destinations=None):
    """Validate complete coverage and exact EML hashes with disk-backed seen set.
    Second pass writes only to already initialized fresh archive namespaces.
    """
    seen_file=work/('seen-write.sqlite3' if destinations is not None else 'seen-check.sqlite3')
    with repo.job_scope(), contextlib.ExitStack() as stack:
        seen=stack.enter_context(contextlib.closing(sqlite3.connect(seen_file)))
        seen.execute('CREATE TABLE seen (account TEXT,id TEXT,PRIMARY KEY(account,id)) WITHOUT ROWID')
        dbs={k:stack.enter_context(contextlib.closing(source_db(p))) for k,p in catalogs.items()}
        counts={k:0 for k in catalogs}
        for record in manifest['files'][1:]:
            path=work/record['name'];free(work,record['size']);repo.verify(manifest['id'],record,path)
            try:
                with zipfile.ZipFile(path,'r') as z:
                    entries=members(z,MAX_PART_RAW,MAX_MESSAGES_PER_PART*2);pairs={}
                    for name,info in entries.items():
                        match=MSG_MEMBER.fullmatch(name)
                        require(match is not None,'Unexpected ZIP member path')
                        key,kind,msg,extension=match.groups()
                        require(key in catalogs and ID_RE.fullmatch(msg) and ((kind=='eml')==(extension=='eml')),'Invalid message member')
                        pair=pairs.setdefault((key,msg),{})
                        require(kind not in pair,'Duplicate message member');pair[kind]=info
                    require(bool(pairs),'Empty message ZIP')
                    for (key,msg),pair in pairs.items():
                        require(set(pair)=={'eml','metadata'},'Missing EML or metadata member')
                        row=dbs[key].execute('SELECT * FROM messages WHERE gmail_id=? AND '+ACTIVE,(msg,)).fetchone()
                        require(row is not None,'Unexpected or deleted message in ZIP')
                        try:seen.execute('INSERT INTO seen VALUES (?,?)',(key,msg))
                        except sqlite3.IntegrityError:raise ArchiveError('Duplicate message across ZIP parts') from None
                        raw=read_member(z,pair['eml'],MAX_EML);side=read_member(z,pair['metadata'],MAX_META)
                        checked_pair(row,raw,side)
                        if destinations is not None:
                            b=destinations[key];obj,meta=archive_keys(msg)
                            with storage_job_scope(b):
                                b.put(obj,raw,exclusive=True);b.put(meta,side,exclusive=True)
                                durable_archive_entry(b,obj);durable_archive_entry(b,meta)
                                checked_pair(row,b.get(obj,MAX_EML),b.get(meta,MAX_META))
                        counts[key]+=1
                seen.commit()
            finally:path.unlink(missing_ok=True)
        for account in manifest['accounts']:
            key=account['key'];expected=dbs[key].execute('SELECT count(*) FROM messages WHERE '+ACTIVE).fetchone()[0]
            require(counts[key]==expected==account['messages'],'Backup message inventory is incomplete')
    return counts


def restore(primary,options,backup_id,expected_sha,targets,*,new_admin_password):
    """Only a new, empty instance. Publish primary config last, never overwrite
    state or storage. Caller holds exclusive lifetime/snapshot locks offline,
    or the exclusive snapshot lock and setup lock during authenticated bootstrap.
    """
    primary=Path(primary).absolute();state=primary.parent
    require(primary.name=='config.json' and state.is_dir() and state.resolve()==state,'Use a fresh managed state volume')
    permitted={'.dr-instance.lock','.dr-snapshot.lock','bootstrap-token','bootstrap-session.key','setup.lock'}
    require(all(p.name in permitted and p.is_file() and not p.is_symlink() for p in state.iterdir()),
            'Restore requires a fresh empty instance; never overwrite existing state')
    repo=Repository(options);manifest=load_manifest(repo,backup_id,expected_sha)
    keys=[a['key'] for a in manifest['accounts']]
    require(isinstance(targets,dict) and set(targets)==set(keys),'Choose a fresh destination for every account')
    targets={k:normalize_options(v.get('kind'),v) for k,v in targets.items()}
    for i,k in enumerate(keys):
        separate(repo.options,targets[k])
        for previous in keys[:i]:separate(targets[k],targets[previous])
    admin_hash=password_hash(new_admin_password)
    # Work on the actual state filesystem, not the container root or /tmp.
    with tempfile.TemporaryDirectory(prefix='.dr-restore-',dir=state) as tmp:
        work=Path(tmp);catalogs={};configs={};staged={}
        instance=work/'instance.zip';rec=manifest['files'][0]
        free(work,rec['size']);repo.verify(backup_id,rec,instance)
        with zipfile.ZipFile(instance,'r') as z:
            expected={f'accounts/{k}/{n}' for k in keys for n in ('config.json','archive.sqlite3')}|{'backup-policy.json'}
            entries=members(z,MAX_ASSET,MAX_ACCOUNTS*2+1)
            require(set(entries)==expected,'Unexpected instance ZIP inventory')
            policy_hint=json.loads(read_member(z,entries['backup-policy.json'],MAX_CONFIG))
            for key in keys:
                prefix=f'accounts/{key}/';directory=work/key;directory.mkdir(mode=0o700)
                conf=restored_config(json.loads(read_member(z,entries[prefix+'config.json'],MAX_CONFIG)),state,key,targets[key],admin_hash)
                cfgpath=directory/'config.json';save_json(cfgpath,conf)
                cfg=load_config(cfgpath);configs[key]=cfg;staged[key]=directory
                original=work/(key+'.source.sqlite3');extract_db(z,entries[prefix+'archive.sqlite3'],original)
                new=directory/'archive.sqlite3';copy_catalog(original,dataclasses.replace(cfg,db_path=new));original.unlink()
                catalogs[key]=new
                write_atomic(directory/'session.key',(secrets.token_urlsafe(64)+'\n').encode(),mode=0o600)
        instance.unlink()
        require(len({c.account for c in configs.values()})==len(keys) and len({c.archive_id for c in configs.values()})==len(keys),'Duplicate archive or email identity')
        # Verify the complete snapshot before creating any archive marker.
        counts=walk_messages(repo,manifest,work,catalogs)
        dest={k:backend(targets[k]) for k in keys}
        for k,b in dest.items():
            require(b.prepare(),'Restore storage must be empty; choose a fresh path/prefix')
        # No overwrite, even after an interrupted attempt. A failed transfer
        # leaves an unactivated partial destination for administrator inspection.
        for k,b in dest.items():
            marker=marker_bytes(configs[k].account,configs[k].archive_id)
            b.put(MARKER,marker,exclusive=True);durable_archive_entry(b,MARKER)
            require(b.get(MARKER,MAX_META)==marker,'Archive marker readback failed')
        require(walk_messages(repo,manifest,work,catalogs,destinations=dest)==counts,'Restore coverage mismatch')
        for k,b in dest.items():
            require(b.get(MARKER,MAX_META)==marker_bytes(configs[k].account,configs[k].archive_id),'Restored archive identity changed')
        # Stage secondary accounts and primary DB before the configuration commit.
        # All files are new; any pre-existing target is a hard stop, not replacement.
        if len(keys)>1:
            secondaries=state/'accounts';secondaries.mkdir(mode=0o700,exist_ok=False)
            for key in keys[1:]:os.rename(staged[key],secondaries/key)
            dirfd=os.open(secondaries,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(dirfd)
            finally:os.close(dirfd)
        for name in ('archive.sqlite3','session.key'):
            target=state/name;require(not target.exists() and not target.is_symlink(),'State publication conflict')
            os.rename(staged['primary']/name,target)
        require(not primary.exists() and not primary.is_symlink(),'Primary configuration already exists')
        save_json(state/'restore-info.json',{'backup_id':backup_id,'manifest_sha256':expected_sha,
                  'previous_backup_policy':policy_hint,'accounts':keys})
        write_atomic(primary,(staged['primary']/'config.json').read_bytes(),mode=0o600)
    return {'id':backup_id,'accounts':len(keys),'messages':sum(counts.values()),'oauth_required':True}


def private_json(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and not st.st_mode&0o077 and st.st_size<=MAX_CONFIG,'Use a private 0600 JSON file')
        data=f.read(MAX_CONFIG+1);require(len(data)<=MAX_CONFIG,'Configuration file too large')
    return json.loads(data)


def main(argv=None):
    parser=argparse.ArgumentParser(description='Gmail Backupper: offline portable instance backup/restore')
    parser.add_argument('--config',type=Path,default=config_path())
    parser.add_argument('--repository',type=Path,required=True,help='Private normalized storage JSON file')
    sub=parser.add_subparsers(dest='command',required=True)
    b=sub.add_parser('backup');b.add_argument('--ack-local',action='store_true')
    r=sub.add_parser('restore');r.add_argument('--id',required=True);r.add_argument('--manifest-sha256',required=True)
    r.add_argument('--targets',type=Path,required=True,help='Private JSON map: primary / account IDs to new archive storage')
    r.add_argument('--confirm-fresh-instance',action='store_true',required=True)
    args=parser.parse_args(argv);primary=args.config.absolute();primary.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
    try:
        options=private_json(args.repository)
        with lifetime(primary.parent,exclusive=True),snapshot(primary.parent,exclusive=True):
            if args.command=='backup':
                if options.get('kind')=='local':print(LOCAL_WARNING,file=sys.stderr)
                result=backup(primary,options,allow_local=args.ack_local)
            else:
                password=getpass.getpass('New administrator password: ')
                require(password==getpass.getpass('Repeat administrator password: '),'Password confirmation differs')
                result=restore(primary,options,args.id,args.manifest_sha256,private_json(args.targets),new_admin_password=password)
        print(json.dumps(result,sort_keys=True));return 0
    except (ArchiveError,OSError,ValueError,TypeError,KeyError,sqlite3.Error,zipfile.BadZipFile) as e:
        # Transport exceptions may contain credentials, paths or private mail.
        print('Backup/restore failed ('+type(e).__name__+'). No incomplete backup or restored instance is approved.',file=sys.stderr)
        return 1


if __name__=='__main__':
    sys.exit(main())
