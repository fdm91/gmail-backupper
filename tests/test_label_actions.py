import contextlib

import pytest

from gmail_archive import core
from gmail_archive.label_actions import change_managed_label, execute_label_delete, label_review, LabelSelectionChanged
from gmail_archive.notifications import recent_failures
from test_archive import FakeGmail
from test_portable import managed_config


def test_keep_copies(tmp_path, monkeypatch):
    cfg = managed_config(tmp_path, monkeypatch)
    fake = FakeGmail()
    assert core.do_sync(cfg, api_override=fake, force_full=True) == 0
    review = label_review(cfg, 'Label_1')
    assert review['count'] > 0
    assert change_managed_label(cfg, 'Label_1', 'keep') is None
    with contextlib.closing(core.connection(cfg)) as db:
        assert db.execute("SELECT enabled FROM label_prefs WHERE label_id='Label_1'").fetchone()[0] == 0
        assert db.execute('SELECT count(*) FROM messages WHERE local_deleted=1').fetchone()[0] == 0
        assert db.execute('SELECT count(*) FROM requests').fetchone()[0] == 0


def test_explicit_delete_snapshot(tmp_path, monkeypatch):
    cfg = managed_config(tmp_path, monkeypatch)
    fake = FakeGmail()
    assert core.do_sync(cfg, api_override=fake, force_full=True) == 0
    review = label_review(cfg, 'Label_1')
    assert review['count'] > 0
    with pytest.raises(LabelSelectionChanged):
        change_managed_label(cfg, 'Label_1', 'delete', review['snapshot'], '')
    with pytest.raises(LabelSelectionChanged):
        change_managed_label(cfg, 'Label_1', 'delete', '0'*64, 'delete-local')
    job = change_managed_label(cfg, 'Label_1', 'delete', review['snapshot'], 'delete-local')
    assert job is not None
    with pytest.raises(core.ArchiveError):
        change_managed_label(cfg, 'Label_1', 'enable')
    with contextlib.closing(core.connection(cfg)) as db:
        assert db.execute('SELECT count(*) FROM messages WHERE local_deleted=1').fetchone()[0] == 0
        db.execute("UPDATE requests SET state='RUNNING' WHERE id=?", (job,))
        db.commit()
    assert execute_label_delete(cfg, 'Label_1', job) == review['count']
    with contextlib.closing(core.connection(cfg)) as db:
        assert db.execute('SELECT count(*) FROM messages WHERE local_deleted=1').fetchone()[0] == review['count']


def test_failure_panel_excludes_raw_reason_and_deduplicates(tmp_path, monkeypatch):
    cfg = managed_config(tmp_path, monkeypatch)
    core.init_db(cfg)
    with contextlib.closing(core.connection(cfg)) as db:
        db.execute("INSERT INTO requests(requested_at,reason,state) VALUES(1,'label-delete:PRIVATE_LABEL','FAILED')")
        db.execute("INSERT INTO requests(requested_at,reason,state) VALUES(2,'scheduled','DONE')")
        db.commit()
    result = recent_failures(cfg)
    assert result['count'] == 1
    assert result['items'][0]['operation'] == 'Modifica etichette'
    assert 'PRIVATE_LABEL' not in repr(result)

def test_notification_dismissal_preserves_history_and_later_failures(tmp_path, monkeypatch):
    from gmail_archive.notifications import dismiss
    cfg = managed_config(tmp_path, monkeypatch)
    core.init_db(cfg)
    with contextlib.closing(core.connection(cfg)) as db:
        run = core.start_run(db, 'manual', 'FULL')
        core.event(db, run, 'ERROR', 'TEST', 'diagnostic')
        core.finish_run(db, run, 'FAILED', 'test failure')
        db.executemany("INSERT INTO requests(requested_at,reason,state) VALUES(?,'scheduled','FAILED')",
                       [(core.now(),)]*25)
        db.commit()
    assert recent_failures(cfg)['count'] == 26
    assert len(recent_failures(cfg)['items']) == 20
    dismiss(cfg, 'run', run)
    dismiss(cfg, 'run', run)
    assert recent_failures(cfg)['count'] == 25
    dismiss(cfg, 'request', 999999)  # Cannot pre-dismiss a future identity.
    dismiss(cfg, 'all')
    assert recent_failures(cfg)['count'] == 0
    with contextlib.closing(core.connection(cfg)) as db:
        assert db.execute('SELECT state FROM runs WHERE id=?', (run,)).fetchone()[0] == 'FAILED'
        assert db.execute('SELECT count(*) FROM events WHERE run_id=?', (run,)).fetchone()[0] == 1
        assert db.execute('SELECT count(*) FROM requests').fetchone()[0] == 25
        db.execute("INSERT INTO requests(requested_at,reason,state) VALUES(?,'scheduled','FAILED')", (core.now(),))
        db.commit()
    assert recent_failures(cfg)['count'] == 1
    assert recent_failures(cfg)['items'][0]['kind'] == 'request'
