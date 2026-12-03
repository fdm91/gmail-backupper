"""Explicit, account-scoped label exclusion and confirmed local deletion."""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
from itertools import zip_longest

from .core import ArchiveError, ID_RE, Storage, connection, load_config, now, publish_health, set_state


class LabelSelectionChanged(ArchiveError):
    """The review no longer describes the current catalogue."""


def _managed(cfg):
    if cfg.storage is None:
        raise ArchiveError('Managed archive required')
    if cfg.config_source is not None:
        cfg = load_config(cfg.config_source)
    if cfg.storage is None:
        raise ArchiveError('Managed archive required')
    return cfg


def _label(db, label_id):
    if not ID_RE.fullmatch(label_id):
        raise LabelSelectionChanged('Invalid label')
    row = db.execute('SELECT label_id,name,enabled FROM label_prefs WHERE label_id=?',
                     (label_id,)).fetchone()
    if row is None:
        raise LabelSelectionChanged('Label not found')
    return row


def _rows(db, label_id):
    # Only archived copies in this account. Never derive paths from label names.
    return db.execute("""SELECT m.* FROM messages m
        WHERE m.local_deleted=0 AND m.sync_excluded=0 AND m.retention_protected_at IS NULL
          AND EXISTS (SELECT 1 FROM json_each(m.labels_json) WHERE value=?)
        ORDER BY m.gmail_id""", (label_id,))


def _digest(row):
    fields = [row['gmail_id'], row['sha256'], row['byte_size'],
              sorted(json.loads(row['labels_json'])), row['remote_present']]
    return hashlib.sha256(json.dumps(fields, ensure_ascii=False,
                                     separators=(',', ':')).encode()).hexdigest()


def _review(db, cfg, label_id):
    pref = _label(db, label_id)
    if not pref['enabled']:
        raise LabelSelectionChanged('Label already excluded')
    digest = hashlib.sha256()
    digest.update(json.dumps([cfg.account, cfg.archive_id, label_id],
                             separators=(',', ':')).encode())
    count = shared = absent = 0
    for row in _rows(db, label_id):
        digest.update(_digest(row).encode('ascii'))
        count += 1
        shared += int(len(set(json.loads(row['labels_json']))) > 1)
        absent += int(not row['remote_present'])
    protected = db.execute('''SELECT count(*) FROM messages m
        WHERE m.retention_protected_at IS NOT NULL AND m.local_deleted=0 AND m.sync_excluded=0
          AND EXISTS (SELECT 1 FROM json_each(m.labels_json) WHERE value=?)''', (label_id,)).fetchone()[0]
    return {'id': label_id, 'name': pref['name'], 'count': count,
            'shared': shared, 'absent': absent, 'protected': protected, 'snapshot': digest.hexdigest()}


def label_review(cfg, label_id):
    cfg = _managed(cfg)
    with contextlib.closing(connection(cfg)) as db:
        db.execute('BEGIN')
        return _review(db, cfg, label_id)


def change_managed_label(cfg, label_id, decision, snapshot='', confirm=''):
    """Atomically change the preference and, only by consent, queue exact copies."""
    from .setup import exclusive
    cfg = _managed(cfg)
    if decision not in ('enable', 'keep', 'delete'):
        raise LabelSelectionChanged('Explicit decision required')
    with exclusive(cfg.db_path.parent / 'gmail-sync.lock'):
        cfg = _managed(cfg)
        with contextlib.closing(connection(cfg)) as db:
            db.execute('BEGIN IMMEDIATE')
            pref = _label(db, label_id)
            if bool(pref['enabled']) == (decision == 'enable'):
                raise LabelSelectionChanged('Label preference changed')
            active = db.execute("""SELECT 1 FROM requests
                WHERE state IN ('QUEUED','RUNNING')
                AND (reason LIKE 'label-delete:%' OR ?='delete') LIMIT 1""",
                (decision,)).fetchone()
            if active:
                raise ArchiveError('Another operation is queued or running')
            request_id = None
            if decision == 'delete':
                review = _review(db, cfg, label_id)
                if confirm != 'delete-local' or not hmac.compare_digest(review['snapshot'], snapshot):
                    raise LabelSelectionChanged('Deletion selection changed or not confirmed')
                if review['count']:
                    cursor = db.execute("INSERT INTO requests(requested_at,reason,state) VALUES(?,?,'QUEUED')",
                                        (now(), 'label-delete:' + label_id))
                    request_id = cursor.lastrowid
                    db.executemany("""INSERT INTO request_items(request_id,gmail_id,action)
                        VALUES(?,?,?)""",
                        ((request_id, row['gmail_id'], 'label-delete:' + _digest(row))
                         for row in _rows(db, label_id)))
            db.execute('UPDATE label_prefs SET enabled=?,updated_at=? WHERE label_id=?',
                       (int(decision == 'enable'), now(), label_id))
            set_state(db, 'labels_policy_dirty', 1)
            db.commit()
            return request_id


def execute_label_delete(cfg, label_id, request_id):
    """Preflight every confirmed copy, then delete serially and persist tombstones.

    No Gmail API is called. No retry after interrupted or partial deletion.
    """
    from .setup import exclusive
    cfg = _managed(cfg)
    with exclusive(cfg.db_path.parent / 'gmail-sync.lock'):
        cfg = _managed(cfg)
        with contextlib.closing(connection(cfg)) as db:
            job = db.execute("SELECT reason,state FROM requests WHERE id=?", (request_id,)).fetchone()
            if (job is None or job['state'] != 'RUNNING' or
                    job['reason'] != 'label-delete:' + label_id or _label(db, label_id)['enabled']):
                raise LabelSelectionChanged('Invalid label deletion job')
            store = Storage(cfg)
            store.check()
            expected = db.execute("""SELECT gmail_id,action FROM request_items
                WHERE request_id=? ORDER BY gmail_id""", (request_id,))
            count = 0
            for row, item in zip_longest(_rows(db, label_id), expected):
                if (row is None or item is None or row['gmail_id'] != item['gmail_id'] or
                        item['action'] != 'label-delete:' + _digest(row)):
                    raise LabelSelectionChanged('Deletion selection changed')
                if not store.verified(row):
                    raise ArchiveError('Archive integrity check failed before label deletion')
                count += 1
            if not count:
                raise LabelSelectionChanged('Empty deletion job')
            deleted = 0
            last = ''
            # Read bounded batches, commit each successful removal; any failure stops.
            while True:
                batch = db.execute("""SELECT gmail_id,action FROM request_items
                    WHERE request_id=? AND gmail_id>? ORDER BY gmail_id LIMIT 200""",
                    (request_id, last)).fetchall()
                if not batch:
                    break
                for item in batch:
                    row = db.execute('SELECT * FROM messages WHERE gmail_id=?',
                                     (item['gmail_id'],)).fetchone()
                    if (row is None or row['local_deleted'] or row['sync_excluded'] or
                            row['retention_protected_at'] is not None or
                            item['action'] != 'label-delete:' + _digest(row)):
                        raise LabelSelectionChanged('Deletion selection changed')
                    store.delete_local(row)
                    db.execute('UPDATE messages SET local_deleted=1,local_deleted_at=? WHERE gmail_id=?',
                               (now(), row['gmail_id']))
                    db.commit()
                    deleted += 1
                last = batch[-1]['gmail_id']
            publish_health(db, cfg)
            return deleted
