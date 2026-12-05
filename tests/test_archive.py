"""Test di fail-safe: uso Gmail finto e filesystem temporaneo, mai rete reale."""
import base64
import contextlib
import dataclasses
import datetime as dt
import hashlib
import json
import sqlite3
import time
from pathlib import Path

import pytest

from gmail_archive.core import (
    ArchiveError, Config, GmailMissing, Storage, connection, cutoff_ms, do_sync,
    init_db, prune_logs, prune_old, get_state,
)


class FakeGmail:
    def __init__(self, gmail_id='abcde9876', age_years=4, labels=None, payload=None):
        self.id = gmail_id
        self.labels_map = {'INBOX': {'name': 'INBOX', 'type': 'system'},
                           'TRASH': {'name': 'TRASH', 'type': 'system'},
                           'DRAFT': {'name': 'DRAFT', 'type': 'system'},
                           'SPAM': {'name': 'SPAM', 'type': 'system'},
                           'Label_1': {'name': 'Lavoro/Clienti', 'type': 'user'},
                           'Label_2': {'name': 'Amministrazione/2022', 'type': 'user'}}
        self.label_ids = labels or ['INBOX', 'Label_1', 'Label_2']
        self.raw = payload or b'From: someone@example.net\r\nSubject: Test archiviazione\r\nDate: Mon, 1 Jan 2020 11:10:00 +0000\r\n\r\nBody EML completo\r\n'
        self.internal_ms = int((dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=age_years*365)).timestamp()*1000)
        self.calls_to_trash = 0
        self.calls_to_untrash = 0
        self.calls_to_insert = 0
        self.calls_to_modify = 0
        self.reads_raw = 0
        self.restored_id = None
        self.inserted_raw = None
        self.present = True
        self.raising = False
        self.cursor = '1100'

    def profile(self):
        return {'emailAddress': 'example@gmail.com', 'historyId': '1000'}

    def labels(self):
        return self.labels_map

    def list_ids(self):
        if self.present:
            yield self.id
        if self.restored_id:
            yield self.restored_id

    def changes(self, cursor):
        return ({self.id} if self.present else set()), (set() if self.present else {self.id}), self.cursor

    def get(self, msg_id, fmt='raw'):
        if self.raising:
            raise ArchiveError('Errore remoto simulato')
        if msg_id == self.id:
            if not self.present:
                raise GmailMissing('Messaggio scomparso')
            raw = self.raw
        elif self.restored_id and msg_id == self.restored_id:
            raw = self.inserted_raw or self.raw
        else:
            raise GmailMissing('Messaggio scomparso')
        doc = {'id': msg_id, 'threadId': 'thread-1', 'internalDate': str(self.internal_ms),
               'labelIds': self.label_ids.copy()}
        if fmt == 'raw':
            self.reads_raw += 1
            doc['raw'] = base64.urlsafe_b64encode(raw).decode().rstrip('=')
        return doc

    def trash(self, msg_id):
        self.calls_to_trash += 1
        self.label_ids = ['TRASH']
        return self.get(msg_id, 'metadata')

    def untrash(self, msg_id):
        self.calls_to_untrash += 1
        self.label_ids = [v for v in self.label_ids if v != 'TRASH'] or ['INBOX']
        return self.get(msg_id, 'metadata')

    def modify_labels(self, msg_id, add_labels):
        self.calls_to_modify += 1
        for label_id in add_labels:
            if label_id not in self.label_ids:
                self.label_ids.append(label_id)
        return self.get(msg_id, 'metadata')

    def insert_raw(self, raw):
        self.calls_to_insert += 1
        self.restored_id = 'restored9876'
        self.inserted_raw = bytes(raw)
        self.label_ids = []
        return self.get(self.restored_id, 'metadata')


@pytest.fixture
def env(tmp_path, monkeypatch):
    root = tmp_path / 'archive'
    root.mkdir()
    (root / '.gmail-archive-volume').write_text('gmail-archive-volume-v1|example@gmail.com')
    cfg = Config(account='example@gmail.com', archive_root=root,
                 db_path=tmp_path/'db'/'state.db', health_path=tmp_path/'db'/'health.json',
                 oauth_client=tmp_path/'client.json', oauth_token=tmp_path/'token.json',
                 session_secret=tmp_path/'session.key', web_username='admin',
                 web_password_hash='', enable_retention=False,
                 retention_gate=tmp_path/'allow.gate', retention_years=2,
                 max_trash_per_run=100, protected_labels=('KEEP_FOREVER',),
                 full_rescan_days=7, run_at='03:45', web_host='127.0.0.1', web_port=8766)
    # Simulo un mount NFS reale per esercitare tutte le verifiche su dati test.
    monkeypatch.setattr(Storage, 'check', lambda self: None)
    monkeypatch.setattr('gmail_archive.core.SYNC_404_RETRY_DELAYS', (0, 0))
    init_db(cfg)
    return cfg


def test_two_labels_one_inode_and_rfc822(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    lbl1 = env.archive_root / 'labels' / 'Lavoro' / 'Clienti' / f'{fake.id}.eml'
    lbl2 = env.archive_root / 'labels' / 'Amministrazione' / '2022' / f'{fake.id}.eml'
    assert obj.read_bytes() == fake.raw
    assert lbl1.samefile(obj) and lbl2.samefile(obj)
    with contextlib.closing(connection(env)) as db:
        row = db.execute('SELECT * FROM messages').fetchone()
        assert Storage(env).verified(row, fake.labels_map)
        assert row['sha256'] == hashlib.sha256(fake.raw).hexdigest()
        assert db.execute('SELECT count(*) FROM runs').fetchone()[0] == 1
    assert fake.calls_to_trash == 0


def test_retention_two_full_cycles_and_two_gates(env):
    fake = FakeGmail()
    armed = dataclasses.replace(env, enable_retention=True)
    env.retention_gate.write_text('ALLOW_VERIFIED_TRASH_FOR:example@gmail.com')
    assert do_sync(armed, api_override=fake) == 0  # Primo FULL: obbligatorio, non elimina.
    assert fake.calls_to_trash == 0
    assert do_sync(armed, api_override=fake, force_full=True) == 0  # Secondo FULL valido.
    assert fake.calls_to_trash == 1
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    assert obj.exists() and obj.read_bytes() == fake.raw
    with contextlib.closing(connection(armed)) as db:
        assert get_state(db, 'full_verified_cycles') == '2'
        row = db.execute('SELECT * FROM messages').fetchone()
        assert row['trashed_at'] is not None
        assert Storage(env).verified(row, fake.labels_map)
        assert db.execute("SELECT count(*) FROM events WHERE action='TRASH'").fetchone()[0] == 1


def test_no_gate_never_trashes(env):
    fake = FakeGmail()
    armed = dataclasses.replace(env, enable_retention=True)
    assert do_sync(armed, api_override=fake) == 1
    assert fake.calls_to_trash == 0


def test_corrupt_local_copy_blocks_remote_action(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    assert do_sync(env, api_override=fake, force_full=True) == 0
    armed = dataclasses.replace(env, enable_retention=True)
    env.retention_gate.write_text('ALLOW_VERIFIED_TRASH_FOR:example@gmail.com')
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    obj.write_bytes(b'ROTTURA DISCO SIMULATA')
    with contextlib.closing(connection(armed)) as db:
        with pytest.raises(ArchiveError, match='Integrità locale'):
            prune_old(db, armed, Storage(armed), fake, fake.labels_map, 2)
    assert fake.calls_to_trash == 0


def test_remote_change_blocks_trash(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    assert do_sync(env, api_override=fake, force_full=True) == 0
    armed = dataclasses.replace(env, enable_retention=True)
    env.retention_gate.write_text('ALLOW_VERIFIED_TRASH_FOR:example@gmail.com')
    fake.raw += b'Change since sync'
    with contextlib.closing(connection(armed)) as db:
        with pytest.raises(ArchiveError, match='EML remoto cambiato'):
            prune_old(db, armed, Storage(armed), fake, fake.labels_map, 2)
    assert fake.calls_to_trash == 0


def test_failed_sync_never_trashes(env):
    fake = FakeGmail()
    armed = dataclasses.replace(env, enable_retention=True)
    env.retention_gate.write_text('ALLOW_VERIFIED_TRASH_FOR:example@gmail.com')
    assert do_sync(armed, api_override=fake) == 0
    fake.raising = True
    assert do_sync(armed, api_override=fake, force_full=True) == 1
    assert fake.calls_to_trash == 0


def test_missing_remote_preserves_local_archive(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    fake.present = False
    assert do_sync(env, api_override=fake) == 0
    assert obj.exists()
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT remote_present FROM messages').fetchone()[0] == 0


def test_retention_cutoff_leap_day():
    feb = dt.datetime(2024, 2, 29, 13, 20, tzinfo=dt.timezone.utc)
    expected = dt.datetime(2022, 2, 28, 13, 20, tzinfo=dt.timezone.utc)
    assert cutoff_ms(feb) == int(expected.timestamp()*1000)


def test_15_day_history_pruned_without_mails(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    old = int(time.time()) - 20*86400
    with contextlib.closing(connection(env)) as db:
        db.execute('UPDATE runs SET started_at=?', (old,))
        db.commit()
        prune_logs(db)
        assert db.execute('SELECT count(*) FROM runs').fetchone()[0] == 0
        assert db.execute('SELECT count(*) FROM messages').fetchone()[0] == 1


def test_labels_renamed_without_rewriting_eml(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    old = env.archive_root / 'labels' / 'Lavoro' / 'Clienti' / f'{fake.id}.eml'
    fake.labels_map['Label_1']['name'] = 'Lavoro/Clienti VIP'
    assert do_sync(env, api_override=fake, force_full=True) == 0
    new = env.archive_root / 'labels' / 'Lavoro' / 'Clienti VIP' / f'{fake.id}.eml'
    assert new.is_file() and not old.exists()


def test_audit_corruption_and_independent_from_gmail(env):
    from gmail_archive.core import verify_archive
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    assert verify_archive(env) == 0
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    obj.write_bytes(b'tampered')
    assert verify_archive(env) == 1
    with contextlib.closing(connection(env)) as db:
        row = db.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 1').fetchone()
        assert row['mode'] == 'AUDIT' and row['state'] == 'FAILED'
        assert get_state(db, 'last_success') != ''
    assert fake.calls_to_trash == 0


def test_renamed_label_forces_full_even_with_empty_history(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    original = env.archive_root / 'labels' / 'Lavoro' / 'Clienti' / f'{fake.id}.eml'
    fake.labels_map['Label_1']['name'] = 'Lavoro/Clienti Rinomina'
    fake.changes = lambda _cursor: (set(), set(), '1101')
    assert do_sync(env, api_override=fake) == 0
    updated = env.archive_root / 'labels' / 'Lavoro' / 'Clienti Rinomina' / f'{fake.id}.eml'
    assert updated.exists() and not original.exists()
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT mode FROM runs ORDER BY id DESC LIMIT 1').fetchone()[0] == 'FULL'


def test_deleted_label_name_still_known_for_offline_message_audit(env):
    from gmail_archive.core import verify_archive
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    fake.present = False
    fake.labels_map.pop('Label_1')
    assert do_sync(env, api_override=fake) == 0
    assert verify_archive(env) == 0


def test_draft_content_and_label_rename_cleanup(env):
    fake = FakeGmail(labels=['DRAFT', 'Label_1'])
    assert do_sync(env, api_override=fake) == 0
    old = env.archive_root / 'labels' / 'Lavoro' / 'Clienti' / f'{fake.id}.eml'
    fake.raw += b'Updated draft\r\n'
    fake.labels_map['Label_1']['name'] = 'Lavoro/Bozze'
    assert do_sync(env, api_override=fake, force_full=True) == 0
    new = env.archive_root / 'labels' / 'Lavoro' / 'Bozze' / f'{fake.id}.eml'
    assert not old.exists() and new.read_bytes() == fake.raw


def test_disabled_label_skips_raw_download_for_new_message(env):
    from gmail_archive.core import refresh_label_preferences, set_label_enabled
    fake = FakeGmail()
    with contextlib.closing(connection(env)) as db:
        refresh_label_preferences(db, fake.labels_map)
    set_label_enabled(env, 'Label_1', False)
    assert do_sync(env, api_override=fake) == 0
    assert fake.reads_raw == 0
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT count(*) FROM messages').fetchone()[0] == 0
        assert get_state(db, 'labels_policy_dirty') == '0'


def test_disabled_label_removes_existing_local_copy(env):
    from gmail_archive.core import set_label_enabled
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    meta = env.archive_root / 'metadata' / fake.id[:2] / f'{fake.id}.json'
    assert obj.exists() and meta.exists()
    set_label_enabled(env, 'Label_1', False)
    fake.raw += b'Ignored change'
    assert do_sync(env, api_override=fake) == 0
    assert fake.reads_raw == 1
    assert not obj.exists() and not meta.exists()
    with contextlib.closing(connection(env)) as db:
        row = db.execute('SELECT sync_excluded,local_deleted FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()
        assert row['sync_excluded'] == 1 and row['local_deleted'] == 0


def test_reenable_label_restores_policy_excluded_copy(env):
    from gmail_archive.core import set_label_enabled
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    set_label_enabled(env, 'Label_1', False)
    assert do_sync(env, api_override=fake) == 0
    assert not obj.exists()
    set_label_enabled(env, 'Label_1', True)
    assert do_sync(env, api_override=fake) == 0
    assert obj.exists() and obj.read_bytes() == fake.raw
    with contextlib.closing(connection(env)) as db:
        row = db.execute('SELECT sync_excluded,local_deleted FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()
        assert row['sync_excluded'] == 0 and row['local_deleted'] == 0


def test_label_cleanup_worker_removes_without_tombstone(env):
    from gmail_archive.core import purge_disabled_label, set_label_enabled
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    set_label_enabled(env, 'Label_1', False)
    assert purge_disabled_label(env, 'Label_1') == 1
    assert not obj.exists()
    with contextlib.closing(connection(env)) as db:
        row = db.execute('SELECT local_deleted,sync_excluded FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()
        assert row['local_deleted'] == 0 and row['sync_excluded'] == 1
    assert fake.calls_to_trash == 0


def test_local_delete_tombstone_and_restore(env):
    from gmail_archive.core import delete_local_message, request_local_restore
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    meta = env.archive_root / 'metadata' / fake.id[:2] / f'{fake.id}.json'
    lbl = env.archive_root / 'labels' / 'Lavoro' / 'Clienti' / f'{fake.id}.eml'
    all_mail = env.archive_root / 'all-mail' / f'{fake.id}.eml'
    removed = delete_local_message(env, fake.id)
    assert removed >= 4
    assert not obj.exists() and not meta.exists() and not lbl.exists() and not all_mail.exists()
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT local_deleted FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()[0] == 1
    assert do_sync(env, api_override=fake, force_full=True) == 0
    assert fake.reads_raw == 1
    assert not obj.exists()
    request_local_restore(env, fake.id)
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT local_deleted FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()[0] == 2
        assert get_state(db, 'labels_policy_dirty') == '1'
    assert do_sync(env, api_override=fake) == 0
    assert fake.reads_raw == 2
    assert obj.exists()
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT local_deleted FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()[0] == 0
    assert fake.calls_to_trash == 0


def test_worker_dispatches_local_delete_without_gmail_action(env):
    from gmail_archive.worker import execute_job
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    rc, run_id = execute_job(env, f'local-delete:{fake.id}')
    assert rc == 0 and run_id is None
    with contextlib.closing(connection(env)) as db:
        row = db.execute('SELECT local_deleted FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()
        assert row['local_deleted'] == 1
    assert fake.calls_to_trash == 0


def test_batch_local_delete_creates_tombstones_without_gmail(env):
    from gmail_archive.core import delete_local_messages
    first = FakeGmail(gmail_id='abcde9876')
    second = FakeGmail(gmail_id='fghij12345')
    assert do_sync(env, api_override=first) == 0
    assert do_sync(env, api_override=second, force_full=True) == 0
    deleted, removed = delete_local_messages(env, [first.id, second.id])
    assert deleted == 2 and removed >= 8
    for fake in (first, second):
        assert not (env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml').exists()
    with contextlib.closing(connection(env)) as db:
        rows = db.execute('SELECT gmail_id,local_deleted FROM messages ORDER BY gmail_id').fetchall()
        assert {row['gmail_id']: row['local_deleted'] for row in rows} == {first.id: 1, second.id: 1}
    assert first.calls_to_trash == 0 and second.calls_to_trash == 0


def test_batch_worker_uses_request_items(env):
    from gmail_archive.worker import execute_job, request_local_delete_batch
    first = FakeGmail(gmail_id='abcde9876')
    second = FakeGmail(gmail_id='fghij12345')
    assert do_sync(env, api_override=first) == 0
    assert do_sync(env, api_override=second, force_full=True) == 0
    accepted, request_id, count = request_local_delete_batch(env, [first.id, second.id])
    assert accepted and count == 2
    rc, run_id = execute_job(env, 'local-delete-batch', request_id)
    assert rc == 0 and run_id is None
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT count(*) FROM request_items WHERE request_id=?', (request_id,)).fetchone()[0] == 2
        assert db.execute('SELECT count(*) FROM messages WHERE local_deleted=1').fetchone()[0] == 2


def test_label_cleanup_request_queues_behind_other_job(env):
    from gmail_archive.worker import request_label_cleanup, request_sync
    from gmail_archive.core import refresh_label_preferences
    fake = FakeGmail()
    with contextlib.closing(connection(env)) as db:
        refresh_label_preferences(db, fake.labels_map)
    ok, first_id = request_sync(env, 'manual-web')
    assert ok
    queued, cleanup_id = request_label_cleanup(env, 'Label_1')
    assert queued and cleanup_id > first_id
    with contextlib.closing(connection(env)) as db:
        reasons = [row['reason'] for row in db.execute("SELECT reason FROM requests WHERE state='QUEUED' ORDER BY id")]
        assert reasons == ['manual-web', 'label-cleanup:Label_1']


def test_legacy_excluded_copy_is_physically_removed_and_empty_label_dirs_pruned(env):
    from gmail_archive.core import purge_disabled_label, set_label_enabled
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    legacy_label_dir = env.archive_root / 'labels' / 'Lavoro' / 'Clienti'
    legacy_link = legacy_label_dir / f'{fake.id}.eml'
    assert obj.exists() and legacy_link.exists()
    set_label_enabled(env, 'Label_1', False)
    with contextlib.closing(connection(env)) as db:
        db.execute('UPDATE messages SET sync_excluded=1 WHERE gmail_id=?', (fake.id,))
        db.commit()
    assert purge_disabled_label(env, 'Label_1') == 1
    assert not obj.exists()
    assert not legacy_link.exists()
    assert not legacy_label_dir.exists()
    with contextlib.closing(connection(env)) as db:
        row = db.execute('SELECT local_deleted,sync_excluded FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()
        assert row['local_deleted'] == 0 and row['sync_excluded'] == 1
    assert fake.calls_to_trash == 0


def test_worker_reconciles_all_disabled_labels_idempotently(env):
    from gmail_archive.core import refresh_label_preferences, set_label_enabled
    from gmail_archive.worker import reconcile_disabled_label_requests
    fake = FakeGmail()
    with contextlib.closing(connection(env)) as db:
        refresh_label_preferences(db, fake.labels_map)
    set_label_enabled(env, 'Label_1', False)
    assert reconcile_disabled_label_requests(env) == 1
    assert reconcile_disabled_label_requests(env) == 0
    with contextlib.closing(connection(env)) as db:
        rows = db.execute("SELECT reason,state FROM requests WHERE reason='label-cleanup:Label_1'").fetchall()
        assert len(rows) == 1 and rows[0]['state'] == 'QUEUED'


def test_local_delete_never_traverses_qnap_recently_snapshot(env):
    from gmail_archive.core import delete_local_message
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    qnap_snapshot = env.archive_root / '@Recently-Snapshot' / 'keep-me.txt'
    qnap_snapshot.parent.mkdir(parents=True)
    qnap_snapshot.write_text('qnap-owned')
    removed = delete_local_message(env, fake.id)
    assert removed >= 4
    assert qnap_snapshot.read_text() == 'qnap-owned'


def test_restore_gmail_blocks_message_still_present_in_trash(env):
    from gmail_archive.core import restore_message_to_gmail
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    fake.label_ids = ['TRASH', 'Label_1']
    assert do_sync(env, api_override=fake, force_full=True) == 0
    rc, run_id = restore_message_to_gmail(env, fake.id, api_override=fake)
    assert rc == 1 and run_id > 0
    assert fake.calls_to_untrash == 0 and fake.calls_to_insert == 0 and fake.calls_to_modify == 0
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT count(*) FROM gmail_restores WHERE source_gmail_id=?', (fake.id,)).fetchone()[0] == 0
        run = db.execute('SELECT state,detail FROM runs WHERE id=?', (run_id,)).fetchone()
        assert run['state'] == 'FAILED'
        assert 'ancora presente su Gmail' in run['detail']


def test_restore_gmail_reinserts_permanently_deleted_local_eml_without_duplicate(env):
    from gmail_archive.core import restore_message_to_gmail
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    fake.present = False
    assert do_sync(env, api_override=fake, force_full=True) == 0
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT remote_present FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()[0] == 0
    rc, run_id = restore_message_to_gmail(env, fake.id, api_override=fake)
    assert rc == 0 and run_id > 0
    assert fake.calls_to_insert == 1 and fake.inserted_raw == fake.raw
    with contextlib.closing(connection(env)) as db:
        mapping = db.execute('SELECT method,restored_gmail_id FROM gmail_restores WHERE source_gmail_id=? ORDER BY id DESC LIMIT 1', (fake.id,)).fetchone()
        assert mapping['method'] == 'INSERT' and mapping['restored_gmail_id'] == fake.restored_id
        assert get_state(db, 'labels_policy_dirty') == '1'
    rc2, second_run = restore_message_to_gmail(env, fake.id, api_override=fake)
    assert rc2 == 1 and second_run > 0 and fake.calls_to_insert == 1
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT count(*) FROM gmail_restores WHERE source_gmail_id=?', (fake.id,)).fetchone()[0] == 1


def test_restore_gmail_blocks_corrupt_local_copy(env):
    from gmail_archive.core import restore_message_to_gmail
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    fake.present = False
    obj = env.archive_root / 'objects' / fake.id[:2] / f'{fake.id}.eml'
    obj.write_bytes(b'corruzione simulata')
    rc, run_id = restore_message_to_gmail(env, fake.id, api_override=fake)
    assert rc == 1 and run_id > 0
    assert fake.calls_to_insert == 0
    with contextlib.closing(connection(env)) as db:
        run = db.execute('SELECT state,detail FROM runs WHERE id=?', (run_id,)).fetchone()
        assert run['state'] == 'FAILED'
        assert 'Integrità EML locale non verificata' in run['detail']


def test_worker_queues_and_dispatches_gmail_restore(env, monkeypatch):
    import gmail_archive.worker as worker
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    accepted, request_id = worker.request_gmail_restore(env, fake.id)
    assert accepted and request_id > 0
    captured = {}
    def stub(cfg, msg_id):
        captured['id'] = msg_id
        return 0, 777
    monkeypatch.setattr(worker, 'restore_message_to_gmail', stub)
    rc, run_id = worker.execute_job(env, f'gmail-restore:{fake.id}', request_id)
    assert rc == 0 and run_id == 777 and captured['id'] == fake.id


def test_upgrade_130_to_140_schema_is_additive(env, tmp_path):
    import dataclasses
    legacy_db = tmp_path / 'legacy-1.3.sqlite3'
    db = sqlite3.connect(legacy_db)
    db.executescript('''
        CREATE TABLE messages (
            gmail_id TEXT PRIMARY KEY, thread_id TEXT NOT NULL,
            internal_ms INTEGER NOT NULL, byte_size INTEGER NOT NULL,
            sha256 TEXT NOT NULL, labels_json TEXT NOT NULL,
            subject TEXT NOT NULL DEFAULT '', sender TEXT NOT NULL DEFAULT '',
            relpath TEXT NOT NULL, archived_at INTEGER NOT NULL,
            verified_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
            last_seen_run INTEGER, remote_present INTEGER NOT NULL DEFAULT 1,
            trashed_at INTEGER,
            local_deleted INTEGER NOT NULL DEFAULT 0,
            local_deleted_at INTEGER,
            sync_excluded INTEGER NOT NULL DEFAULT 0
        );
    ''')
    db.execute('''INSERT INTO messages(
        gmail_id,thread_id,internal_ms,byte_size,sha256,labels_json,subject,sender,
        relpath,archived_at,verified_at,last_seen_at,last_seen_run,remote_present,
        trashed_at,local_deleted,local_deleted_at,sync_excluded
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''', (
        'legacy140', 'thread', 1, 2, 'a' * 64, '[]', 'Oggetto', 'sender@example.net',
        'objects/le/legacy140.eml', 1, 1, 1, 1, 1, None, 0, None, 0,
    ))
    db.commit()
    db.close()

    cfg = dataclasses.replace(env, db_path=legacy_db)
    init_db(cfg)

    db = sqlite3.connect(legacy_db)
    columns = {row[1] for row in db.execute('PRAGMA table_info(messages)')}
    assert 'pretrash_labels_json' in columns
    assert db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='gmail_restores'").fetchone()
    assert db.execute("SELECT subject FROM messages WHERE gmail_id='legacy140'").fetchone()[0] == 'Oggetto'
    db.close()


def test_restore_gmail_already_present_is_blocked(env):
    from gmail_archive.core import restore_message_to_gmail
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    before_insert = fake.calls_to_insert
    before_untrash = fake.calls_to_untrash
    before_modify = fake.calls_to_modify
    rc, run_id = restore_message_to_gmail(env, fake.id, api_override=fake)
    assert rc == 1 and run_id > 0
    assert fake.calls_to_insert == before_insert
    assert fake.calls_to_untrash == before_untrash
    assert fake.calls_to_modify == before_modify
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT count(*) FROM gmail_restores WHERE source_gmail_id=?', (fake.id,)).fetchone()[0] == 0
        run = db.execute('SELECT state,detail FROM runs WHERE id=?', (run_id,)).fetchone()
        assert run['state'] == 'FAILED'
        assert 'ancora presente su Gmail' in run['detail']


def test_history_get_404_with_verified_archive_and_confirmed_removal_advances_original_cursor(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    path = Storage(env).object_path(fake.id)
    before = path.read_bytes()
    fake.present = False
    queried = []
    def changes(cursor):
        queried.append(cursor)
        if cursor == '1000':
            return {fake.id}, set(), '1200'
        assert cursor == '1200'
        return {'new9876'}, {fake.id}, '1250'
    fake.changes = changes
    assert do_sync(env, api_override=fake) == 0
    assert queried == ['1000', '1200']
    assert path.read_bytes() == before
    with contextlib.closing(connection(env)) as db:
        assert get_state(db, 'history_id') == '1200'
        row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()
        assert row['remote_present'] == 0 and Storage(env).verified(row)
        assert db.execute('SELECT errors FROM runs ORDER BY id DESC LIMIT 1').fetchone()[0] == 0
    observed = []
    def next_changes(cursor):
        observed.append(cursor)
        return set(), set(), '1300'
    fake.changes = next_changes
    assert do_sync(env, api_override=fake) == 0
    assert observed == ['1200']


@pytest.mark.parametrize('damage', ['corrupt', 'missing', 'unknown'])
def test_history_get_404_without_verified_copy_blocks_checkpoint_and_retention(env, damage):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    assert do_sync(env, api_override=fake, force_full=True) == 0
    path = Storage(env).object_path(fake.id)
    missing_id = fake.id
    if damage == 'corrupt':
        path.write_bytes(b'corrupted test EML')
    elif damage == 'missing':
        path.unlink()
    else:
        missing_id = 'unknown9876'
    fake.present = False
    fake.changes = lambda cursor: ({missing_id}, set(), '1200')
    armed = dataclasses.replace(env, enable_retention=True)
    env.retention_gate.write_text('ALLOW_VERIFIED_TRASH_FOR:example@gmail.com')
    assert do_sync(armed, api_override=fake) == 1
    assert fake.calls_to_trash == 0
    with contextlib.closing(connection(env)) as db:
        assert get_state(db, 'history_id') == '1000'
        assert db.execute('SELECT errors FROM runs ORDER BY id DESC LIMIT 1').fetchone()[0] == 1


def test_history_ambiguous_remote_error_remains_fatal(env):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    fake.raising = True
    fake.changes = lambda cursor: ({fake.id}, set(), '1200')
    assert do_sync(env, api_override=fake) == 1
    with contextlib.closing(connection(env)) as db:
        assert get_state(db, 'history_id') == '1000'
        assert db.execute('SELECT remote_present FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()[0] == 1


@pytest.mark.parametrize('fmt', ['metadata', 'raw'])
@pytest.mark.parametrize('full', [True, False])
def test_sync_404_recovers_without_failure(env, fmt, full):
    fake = FakeGmail()
    if not full:
        existing = FakeGmail(gmail_id='existing9876')
        assert do_sync(env, api_override=existing) == 0
    original_get = fake.get
    calls = []
    failed = False
    def get(msg_id, requested='raw'):
        nonlocal failed
        calls.append(requested)
        if requested == fmt and not failed:
            failed = True
            raise GmailMissing('Gmail HTTP 404')
        return original_get(msg_id, requested)
    fake.get = get
    assert do_sync(env, api_override=fake, force_full=full) == 0
    assert calls == (['metadata', 'metadata', 'raw'] if fmt == 'metadata'
                     else ['metadata', 'raw', 'metadata', 'raw'])
    with contextlib.closing(connection(env)) as db:
        row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()
        assert row['remote_present'] == 1 and Storage(env).verified(row)
        run = db.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 1').fetchone()
        assert run['state'] == 'SUCCESS' and run['downloaded'] == 1 and run['errors'] == 0
        actions = [r[0] for r in db.execute('SELECT action FROM events WHERE run_id=?', (run['id'],))]
        assert actions.count('GMAIL_404_RETRY') == 1
        assert actions.count('GMAIL_404_RECOVERED') == 1
        assert 'REMOTE_REMOVED' not in actions and 'GMAIL_MISSING' not in actions
    assert fake.calls_to_trash == 0


@pytest.mark.parametrize('history_available', [True, False])
def test_sync_404_without_removal_proof_preserves_verified_archive_and_cursor(env, history_available):
    fake = FakeGmail()
    assert do_sync(env, api_override=fake) == 0
    assert do_sync(env, api_override=fake, force_full=True) == 0
    before = Storage(env).object_path(fake.id).read_bytes()
    fake.present = False
    calls = []
    def changes(cursor):
        calls.append(cursor)
        if cursor == '1000':
            return {fake.id}, set(), '1200'
        assert cursor == '1200'
        if not history_available:
            raise GmailMissing('Expired history')
        return {'new9876'}, set(), '1250'
    fake.changes = changes
    armed = dataclasses.replace(env, enable_retention=True)
    env.retention_gate.write_text('ALLOW_VERIFIED_TRASH_FOR:example@gmail.com')
    assert do_sync(armed, api_override=fake) == 1
    assert calls == ['1000', '1200']
    assert fake.calls_to_trash == 0 and Storage(env).object_path(fake.id).read_bytes() == before
    with contextlib.closing(connection(env)) as db:
        assert get_state(db, 'history_id') == '1000'
        row = db.execute('SELECT * FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()
        assert row['remote_present'] == 1 and Storage(env).verified(row)
        run = db.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 1').fetchone()
        assert run['state'] == 'FAILED' and run['errors'] == 1
        events = {r['action']:r['detail'] for r in db.execute('SELECT action,detail FROM events WHERE run_id=?', (run['id'],))}
        assert 'REMOTE_REMOVED' not in events
        assert 'rimozione non accertata' in events['GMAIL_MISSING']
        assert ('GMAIL_HISTORY_UNAVAILABLE' in events) is not history_available


@pytest.mark.parametrize('damage', ['corrupt', 'missing', 'unknown', 'draft'])
def test_sync_404_confirmed_removal_without_expected_verified_archive_still_blocks(env, damage):
    fake = FakeGmail(labels=['DRAFT'] if damage == 'draft' else None)
    assert do_sync(env, api_override=fake) == 0
    msg_id = fake.id if damage != 'unknown' else 'unknown9876'
    if damage == 'corrupt':
        Storage(env).object_path(fake.id).write_bytes(b'corrupt')
    elif damage == 'missing':
        Storage(env).object_path(fake.id).unlink()
    fake.present = False
    fake.changes = lambda cursor: ({msg_id}, set(), '1200') if cursor == '1000' else (set(), {msg_id}, '1250')
    assert do_sync(env, api_override=fake) == 1
    assert fake.calls_to_trash == 0
    with contextlib.closing(connection(env)) as db:
        assert get_state(db, 'history_id') == '1000'
        assert db.execute('SELECT remote_present FROM messages WHERE gmail_id=?', (fake.id,)).fetchone()[0] == 1
        run = db.execute('SELECT * FROM runs ORDER BY id DESC LIMIT 1').fetchone()
        assert run['state'] == 'FAILED' and run['errors'] == 1
        warning = db.execute("SELECT detail FROM events WHERE run_id=? AND action='GMAIL_MISSING'", (run['id'],)).fetchone()[0]
        assert 'rimozione confermata dalla cronologia' in warning
        assert 'copia locale attesa non verificata' in warning


def test_sync_404_defers_retry_until_other_messages_are_downloaded(env):
    fake = FakeGmail()
    other = FakeGmail(gmail_id='other9876')
    original_get = fake.get
    fake.list_ids = lambda: iter([fake.id, other.id])
    order = []
    first = True
    def get(msg_id, fmt='raw'):
        nonlocal first
        order.append((msg_id, fmt))
        if msg_id == fake.id and first:
            first = False
            raise GmailMissing('Gmail HTTP 404')
        return original_get(msg_id, fmt) if msg_id == fake.id else other.get(msg_id, fmt)
    fake.get = get
    assert do_sync(env, api_override=fake) == 0
    assert order == [(fake.id, 'metadata'), (other.id, 'metadata'), (other.id, 'raw'),
                     (fake.id, 'metadata'), (fake.id, 'raw')]
    with contextlib.closing(connection(env)) as db:
        assert db.execute('SELECT count(*) FROM messages').fetchone()[0] == 2
        assert db.execute('SELECT errors FROM runs ORDER BY id DESC LIMIT 1').fetchone()[0] == 0


@pytest.mark.parametrize('bad_history', ['backwards','overlap','missing_boundary'])
def test_sync_404_rejects_ambiguous_history_boundary(env,bad_history):
    fake=FakeGmail()
    assert do_sync(env,api_override=fake)==0
    fake.present=False
    def changes(cursor):
        if cursor=='1000':
            return {fake.id},set(),'1200'
        if bad_history=='backwards':return set(),{fake.id},'1199'
        if bad_history=='overlap':return {fake.id},{fake.id},'1250'
        return set(),{fake.id},None
    fake.changes=changes
    assert do_sync(env,api_override=fake)==1
    assert fake.calls_to_trash==0
    with contextlib.closing(connection(env)) as db:
        assert get_state(db,'history_id')=='1000'
        assert db.execute('SELECT remote_present FROM messages WHERE gmail_id=?',(fake.id,)).fetchone()[0]==1


def test_gmail_api_404_history_validation_repeated_page_and_missing_boundary():
    from gmail_archive.core import GmailAPI
    api=object.__new__(GmailAPI)
    api.req=lambda *a,**kw:{'historyId':'1200','nextPageToken':'repeat'}
    with pytest.raises(ArchiveError,match='repeated'):
        api.changes('1000')
    api.req=lambda *a,**kw:{'history':[]}
    with pytest.raises(ArchiveError,match='boundary'):
        api.changes('1000')
    api.req=lambda *a,**kw:{}
    with pytest.raises(ArchiveError,match='Incomplete'):
        list(api.list_ids())
