"""Offline retention and notification regressions; no live account or credentials."""
import contextlib
import dataclasses
import json
import sqlite3

import pytest

from gmail_archive.core import (ArchiveError, Storage, connection, delete_local_message,
    delete_local_messages, do_sync, init_db, prune_old, set_label_enabled, set_state)
from gmail_archive.label_actions import label_review
from gmail_archive.notifications import dismiss, recent_failures
from gmail_archive.storage import initialize_archive
from gmail_archive.worker import request_sync, request_local_delete_batch
from test_archive import FakeGmail, env


@pytest.fixture
def managed(env, tmp_path, monkeypatch):
    base = tmp_path / 'managed'
    base.mkdir()
    monkeypatch.setenv('GB_LOCAL_ROOT', str(base))
    cfg = dataclasses.replace(env, storage={'kind':'local','path':'mail'},
                              archive_id='a'*32, cleanup_days=365)
    initialize_archive(cfg.storage,cfg.account,cfg.archive_id)
    return cfg


def row(cfg, msg_id):
    with contextlib.closing(connection(cfg)) as db:
        return db.execute('SELECT * FROM messages WHERE gmail_id=?',(msg_id,)).fetchone()


def test_cleanup_off_by_default_and_requires_two_full_cycles(managed):
    api = FakeGmail()
    assert do_sync(dataclasses.replace(managed,cleanup_days=0),api_override=api)==0
    assert api.calls_to_trash==0
    assert row(managed,api.id)['retention_protected_at'] is None
    original = api.trash
    def trash(msg_id):
        # A separate database connection sees the durable marker BEFORE the API.
        assert row(managed,msg_id)['retention_protected_at'] is not None
        return original(msg_id)
    api.trash=trash
    assert do_sync(managed,api_override=api,force_full=True)==0
    assert api.calls_to_trash==0
    # The second complete FULL under the same active policy is required.
    assert do_sync(managed,api_override=api)==0
    assert api.calls_to_trash==1
    retained=row(managed,api.id)
    assert 'Label_1' in json.loads(retained['retention_labels_json'])
    assert Storage(managed).verified(retained)
    assert retained['local_deleted']==0 and retained['sync_excluded']==0


def test_protection_survives_unknown_trash_result_and_opt_out(managed):
    api=FakeGmail()
    assert do_sync(managed,api_override=api)==0
    stale=row(managed,api.id)
    def timeout(msg_id):
        assert row(managed,msg_id)['retention_protected_at'] is not None
        raise ArchiveError('Simulated timeout')
    api.trash=timeout
    assert do_sync(managed,api_override=api,force_full=True)!=0
    retained=row(managed,api.id)
    assert retained['retention_protected_at'] is not None
    disabled=dataclasses.replace(managed,cleanup_days=0)
    assert do_sync(disabled,api_override=api)==0
    for operation in (lambda: delete_local_message(disabled,api.id),
                      lambda: delete_local_messages(disabled,[api.id]),
                      lambda: Storage(disabled).delete_local(stale),
                      lambda: request_sync(disabled,'local-delete:'+api.id),
                      lambda: request_local_delete_batch(disabled,[api.id])):
        with pytest.raises(ArchiveError):
            operation()
    with contextlib.closing(connection(disabled)) as db:
        for sql in ('DELETE FROM messages WHERE gmail_id=?',
                    'UPDATE messages SET retention_protected_at=NULL WHERE gmail_id=?',
                    'UPDATE messages SET local_deleted=1 WHERE gmail_id=?',
                    'UPDATE messages SET sync_excluded=1 WHERE gmail_id=?',
                    "UPDATE messages SET sha256='wrong' WHERE gmail_id=?"):
            with pytest.raises(sqlite3.IntegrityError):
                db.execute(sql,(api.id,))
            db.rollback()
    assert label_review(disabled,'Label_1')['protected']==1
    assert label_review(disabled,'Label_1')['count']==0
    set_label_enabled(disabled,'Label_1',False)
    assert do_sync(disabled,api_override=api)==0
    assert Storage(disabled).verified(row(disabled,api.id))
    assert row(disabled,api.id)['retention_protected_at']==retained['retention_protected_at']
    assert Storage(disabled).read_verified(row(disabled,api.id))==api.raw


@pytest.mark.parametrize('change',['raw','local','recent','label'])
def test_cleanup_rejects_changed_or_ineligible_message(managed,change, tmp_path):
    api=FakeGmail()
    disabled=dataclasses.replace(managed,cleanup_days=0)
    assert do_sync(disabled,api_override=api)==0
    with contextlib.closing(connection(managed)) as db:
        set_state(db,'full_verified_cycles',2)
        set_state(db,'cleanup_verification_days',managed.cleanup_days)
        db.commit()
        if change=='raw':
            api.raw+=b'changed'
        elif change=='local':
            Storage(managed).backend.put('objects/'+api.id[:2]+'/'+api.id+'.eml',b'corrupt')
        elif change=='recent':
            api.internal_ms+=86400000
        else:
            api.label_ids.append('TRASH')
        if change in ('raw','local'):
            with pytest.raises(ArchiveError):
                prune_old(db,managed,Storage(managed),api,api.labels(),1)
        else:
            prune_old(db,managed,Storage(managed),api,api.labels(),1)
    assert api.calls_to_trash==0
    assert row(managed,api.id)['retention_protected_at'] is None


def test_notification_dismissal_preserves_history_and_later_errors(env):
    with contextlib.closing(connection(env)) as db:
        db.executemany("INSERT INTO requests(requested_at,reason,state) VALUES(?,'manual','FAILED')",
                       [(i,) for i in range(1,27)])
        db.commit()
    assert recent_failures(env)['count']==26
    dismiss(env,'request',26)
    dismiss(env,'request',26)
    assert recent_failures(env)['count']==25
    dismiss(env,'request',99999)
    dismiss(env,'all')
    assert recent_failures(env)['count']==0
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT COUNT(*) FROM requests').fetchone()[0]==26
        db.execute("INSERT INTO requests(requested_at,reason,state) VALUES(30,'manual','FAILED')")
        db.commit()
    assert recent_failures(env)['count']==1
    with pytest.raises(ArchiveError):
        dismiss(env,'all',1)


def test_cleanup_policy_change_starts_new_verification_epoch(managed):
    api = FakeGmail()
    assert do_sync(managed,api_override=api)==0
    changed = dataclasses.replace(managed,cleanup_days=366)
    assert do_sync(changed,api_override=api)==0
    assert api.calls_to_trash==0
    with contextlib.closing(connection(changed)) as db:
        from gmail_archive.core import get_state
        assert get_state(db,'cleanup_verification_days')=='366'
        assert get_state(db,'full_verified_cycles')=='1'
    assert do_sync(changed,api_override=api)==0
    assert api.calls_to_trash==1
