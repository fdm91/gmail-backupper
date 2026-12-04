"""Managed archive operation intents; SQLite schema stays compatible.

An intent is committed before the first backend mutation and cleared in the
same SQLite transaction as its catalog result. Reconciliation never repeats
an ambiguous deletion or overwrites an unrecognized object. The caller holds
the account's gmail-sync.lock and the normal instance barrier.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import uuid

from .core import ArchiveError, ID_RE, connection, set_state
from .storage import MAX_EML, MAX_META, digest

PREFIX='archive_intent:'
CATALOG_FIELDS=('gmail_id','thread_id','internal_ms','byte_size','sha256','labels_json',
                'subject','sender','relpath','archived_at','verified_at','last_seen_at',
                'last_seen_run','remote_present','trashed_at','local_deleted',
                'local_deleted_at','sync_excluded','pretrash_labels_json')
PATCH_FIELDS=frozenset(('labels_json','trashed_at','verified_at','pretrash_labels_json',
                        'local_deleted','local_deleted_at'))


def pending(db):
    return db.execute('SELECT key,value FROM state WHERE key GLOB ? ORDER BY key',(PREFIX+'*',)).fetchall()


def require_clear(db):
    if pending(db):
        raise ArchiveError('Interrupted archive operation requires reconciliation')


def write_catalog(db, values):
    if set(values)!=set(CATALOG_FIELDS):
        raise ArchiveError('Invalid archive catalog intent')
    cols=','.join(CATALOG_FIELDS)
    params=','.join('?' for _ in CATALOG_FIELDS)
    update=','.join(f'{name}=excluded.{name}' for name in CATALOG_FIELDS
                    if name not in ('gmail_id','relpath','archived_at'))
    db.execute(f'INSERT INTO messages({cols}) VALUES({params}) ON CONFLICT(gmail_id) DO UPDATE SET {update}',
               tuple(values[name] for name in CATALOG_FIELDS))


def _row(db,msg_id):
    row=db.execute('SELECT * FROM messages WHERE gmail_id=?',(msg_id,)).fetchone()
    return dict(row) if row is not None else None


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def begin(db,store,msg_id,operation,after,*,mode='upsert',metadata=None):
    if store.cfg.storage is None:return
    require_clear(db)
    if db.in_transaction:
        raise ArchiveError('Archive intent requires a clean SQLite transaction')
    if not ID_RE.fullmatch(msg_id) or operation not in ('save','relabel','delete'):
        raise ArchiveError('Invalid archive operation identity')
    before=_row(db,msg_id)
    if mode=='upsert':
        if set(after)!=set(CATALOG_FIELDS) or after['gmail_id']!=msg_id:
            raise ArchiveError('Invalid archive catalog intent')
    elif mode=='patch':
        if before is None or not after or not set(after)<=PATCH_FIELDS:
            raise ArchiveError('Invalid archive catalog patch')
    else:raise ArchiveError('Invalid archive intent mode')
    obj,side=store._keys(msg_id)
    store.check()
    has_obj,has_side=store.presence(msg_id)
    old_meta=store.backend.get(side,MAX_META) if has_side else None
    if operation=='delete':
        if before is None or before['retention_protected_at'] is not None or not store.verified(before):
            raise ArchiveError('Verified unprotected copy required before deletion')
        if mode!='patch' or set(after)!={'local_deleted','local_deleted_at'} or after['local_deleted']!=1:
            raise ArchiveError('Explicit deletion tombstone required')
    else:
        if not isinstance(metadata,bytes) or not 0<len(metadata)<=MAX_META:
            raise ArchiveError('Invalid intended metadata')
        target=after if mode=='upsert' else {**before,**after}
        intended=json.loads(metadata)
        if (intended.get('id')!=msg_id or intended.get('sha256')!=target['sha256']
                or intended.get('size')!=target['byte_size']
                or sorted(intended.get('label_ids',[]))!=sorted(json.loads(target['labels_json']))):
            raise ArchiveError('Archive intent metadata does not match catalog')
        if operation=='relabel' and (before is None or not store.verified(before)):
            raise ArchiveError('Verified EML required for relabel')
        if operation=='save' and has_obj:
            # Never replace different bytes, including a changed draft or an
            # orphan from an older release. Keep them for explicit recovery.
            if digest(store.backend.get(obj,MAX_EML))!=(target['sha256'],target['byte_size']):
                raise ArchiveError('Existing EML differs; preserved for manual recovery')
        if operation=='save' and has_side and (before is None or not store.verified(before)):
            if old_meta!=metadata:
                raise ArchiveError('Existing metadata differs; preserved for manual recovery')
    value={'schema':1,'generation':uuid.uuid4().hex,'id':msg_id,'operation':operation,
           'mode':mode,'before':before,'after':after,
           'old_metadata_sha256':_sha(old_meta) if old_meta is not None else None,
           'metadata':metadata.decode('utf-8') if metadata is not None else None,
           'initial_presence':[has_obj,has_side]}
    set_state(db,PREFIX+msg_id,json.dumps(value,ensure_ascii=False,separators=(',',':')))
    db.commit()


def require_intent(cfg,msg_id,operation):
    with contextlib.closing(connection(cfg)) as db:
        row=db.execute('SELECT value FROM state WHERE key=?',(PREFIX+msg_id,)).fetchone()
    if row is None or json.loads(row['value']).get('operation')!=operation:
        raise ArchiveError('Managed archive mutation requires a durable intent')


def finish(db,msg_id):
    db.execute('DELETE FROM state WHERE key=?',(PREFIX+msg_id,))


def _apply(db,intent):
    after=intent['after'];msg_id=intent['id']
    if intent['mode']=='upsert':
        if after.get('gmail_id')!=msg_id:raise ArchiveError('Invalid archive intent identity')
        write_catalog(db,after)
    elif intent['mode']=='patch' and after and set(after)<=PATCH_FIELDS:
        if intent['operation']=='delete':
            if set(after)!={'local_deleted','local_deleted_at'} or after['local_deleted']!=1:
                raise ArchiveError('Invalid deletion intent')
            current=_row(db,msg_id)
            if current is None or current['retention_protected_at'] is not None:
                raise ArchiveError('Protected or missing deletion target')
        cols=tuple(sorted(after))
        db.execute('UPDATE messages SET '+','.join(k+'=?' for k in cols)+' WHERE gmail_id=?',
                   (*[after[k] for k in cols],msg_id))
    else:raise ArchiveError('Invalid archive intent patch')


def reconcile(db,cfg):
    """Finalize only an attested result, or abandon an entirely untouched intent.

    If an EML was safely written but metadata was never created, publish the
    exact durable intended sidecar with exclusive creation. No automatic EML
    replacement or backend deletion is allowed. Ambiguous cases stay blocked.
    """
    if cfg.storage is None:return 0
    rows=pending(db)
    if not rows:return 0
    from .core import Storage
    store=Storage(cfg)
    count=0
    for item in rows:
        intent=json.loads(item['value'])
        msg_id=intent['id'];operation=intent['operation']
        if (intent.get('schema')!=1 or not ID_RE.fullmatch(msg_id)
                or item['key']!=PREFIX+msg_id or operation not in ('save','relabel','delete')
                or _row(db,msg_id)!=intent['before']):
            raise ArchiveError('Archive catalog changed since intent; manual recovery required')
        before=intent['before']
        obj,side=store._keys(msg_id)
        has_obj,has_side=store.presence(msg_id)
        current_meta=store.backend.get(side,MAX_META) if has_side else None
        old_untouched=(before is not None and not before['local_deleted'] and not before['sync_excluded']
                       and current_meta is not None
                       and _sha(current_meta)==intent['old_metadata_sha256']
                       and store.verified(before,read_only=True))
        if operation=='delete':
            if not has_obj and not has_side:
                _apply(db,intent)
            elif not old_untouched:
                raise ArchiveError('Partial or ambiguous archive deletion; manual recovery required')
            # Both original objects intact: abandon intent, never replay deletion.
        else:
            target=intent['after'] if intent['mode']=='upsert' else {**before,**intent['after']}
            expected=intent['metadata'].encode('utf-8')
            exact_eml=has_obj and digest(store.backend.get(obj,MAX_EML))==(target['sha256'],target['byte_size'])
            if exact_eml and current_meta==expected and store.verified(target,read_only=True):
                _apply(db,intent)
            elif exact_eml and not has_side and operation=='save':
                store.backend.put(side,expected,exclusive=True)
                if store.backend.get(side,MAX_META)!=expected or not store.verified(target,read_only=True):
                    raise ArchiveError('Archive intent metadata readback failed')
                _apply(db,intent)
            elif old_untouched:
                pass
            elif (not has_obj and not has_side and intent['initial_presence']==[False,False]
                  and (before is None or before['local_deleted'] or before['sync_excluded'])):
                pass
            else:
                raise ArchiveError('Archive operation not safely reconcilable; preserve evidence')
        finish(db,msg_id)
        set_state(db,'labels_policy_dirty',1)
        set_state(db,'full_verified_cycles',0)
        db.commit()
        count+=1
    return count
