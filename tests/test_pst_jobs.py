"""PST orchestration regressions, without pretending a fake writer is a real PST."""
import contextlib
import dataclasses
import json
import os

import pytest

from gmail_archive import pst_export as pst
from gmail_archive.core import ArchiveError, connection, do_sync, now
from gmail_archive.worker import request_sync
from test_archive import FakeGmail, env
from test_retention_safety import managed


def test_pst_uses_pretrash_labels_and_includes_protected_metadata(managed):
    cfg=dataclasses.replace(managed,cleanup_days=0)
    api=FakeGmail()
    assert do_sync(cfg,api_override=api)==0
    with contextlib.closing(connection(cfg)) as db:
        db.execute("UPDATE messages SET retention_protected_at=1,retention_labels_json=?,remote_present=0",
                   (json.dumps(['INBOX','Label_1']),))
        db.commit()
        row=db.execute('SELECT * FROM messages').fetchone()
        meta=json.loads(pst.record(row,api.labels(),'a'*32))
        assert meta['protected'] and not meta['remote_present']
        assert meta['folder']=='Inbox'
        assert meta['original_labels']==['INBOX','Label_1']
        assert meta['sha256']==row['sha256']


def test_unvalidated_engine_blocks_job(managed,monkeypatch):
    monkeypatch.setattr(pst,'available',lambda:False)
    with pytest.raises(ArchiveError):
        pst.execute_export(managed,1)


def test_pst_export_is_visible_only_after_verified_job_and_expires(managed,monkeypatch):
    _,job=request_sync(managed,'pst-export')
    monkeypatch.setattr(pst,'available',lambda:True)
    with contextlib.closing(connection(managed)) as db:
        db.execute("UPDATE requests SET state='RUNNING' WHERE id=?",(job,))
        db.commit()
    def fake_engine(cfg,path):
        # Orchestration only; genuine file validation belongs to the isolated
        # .NET/libpff probe. This fixture is deliberately not a PST.
        file=path/'mailbox.pst'
        file.write_bytes(b'fixture')
        return 2,[{'name':file.name,'size':7,'sha256':pst.file_sha(file)}]
    monkeypatch.setattr(pst,'export_to_directory',fake_engine)
    pst.execute_export(managed,job)
    with pytest.raises(ArchiveError):
        pst.download_path(managed,job,'mailbox.pst')
    with contextlib.closing(connection(managed)) as db:
        db.execute("UPDATE requests SET state='DONE' WHERE id=?",(job,))
        db.commit()
    file,entry=pst.download_path(managed,job,'mailbox.pst')
    assert entry['size']==7 and file.read_bytes()==b'fixture'
    for name in ('../mailbox.pst','evil.pst','mailbox.pst/other'):
        with pytest.raises(ArchiveError):
            pst.download_path(managed,job,name)
    with contextlib.closing(connection(managed)) as db:
        db.execute('UPDATE pst_exports SET expires_at=? WHERE job_id=?',(now()-1,job))
        db.commit()
    pst.reap_exports(managed)
    assert not file.exists()


def test_failed_engine_never_exposes_partial_export(managed,monkeypatch):
    _,job=request_sync(managed,'pst-export')
    monkeypatch.setattr(pst,'available',lambda:True)
    with contextlib.closing(connection(managed)) as db:
        db.execute("UPDATE requests SET state='RUNNING' WHERE id=?",(job,))
        db.commit()
    def fail(cfg,path):
        (path/'mailbox.pst').write_bytes(b'partial')
        raise ArchiveError('synthetic conversion failure')
    monkeypatch.setattr(pst,'export_to_directory',fail)
    with pytest.raises(ArchiveError):
        pst.execute_export(managed,job)
    assert not list(pst.export_root(managed).iterdir())
    assert pst.export_jobs(managed)[0]['files']==[]
