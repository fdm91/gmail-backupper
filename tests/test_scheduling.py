import datetime as dt
import sqlite3
from types import SimpleNamespace

import pytest

from gmail_archive.scheduling import due_slot, normalize_schedule
from gmail_archive.worker import maybe_schedule
from gmail_archive.core import get_state, set_state


def cfg(mode='daily', **kwargs):
    return SimpleNamespace(**({'schedule_enabled':True, 'schedule_mode':mode,
        'schedule_weekday':0, 'schedule_monthday':1, 'timezone':'Europe/Rome',
        'run_at':'03:45'} | kwargs))


def utc(value):
    return dt.datetime.fromisoformat(value + '+00:00')


@pytest.mark.parametrize('mode,instant,expected', [
    ('daily','2026-12-01T02:44:00',None),
    ('daily','2026-12-01T02:45:00',('schedule_day','2026-12-01')),
    ('hourly','2026-12-01T08:44:00',None),
    ('hourly','2026-12-01T08:45:00',('schedule_slot_hourly','2026-12-01T09')),
    ('weekly','2026-12-02T09:00:00',('schedule_slot_weekly','2026-11-30')),
    ('monthly','2026-12-02T09:00:00',('schedule_slot_monthly','2026-12')),
])
def test_calendar_slots(mode, instant, expected):
    assert due_slot(cfg(mode), utc(instant)) == expected


def test_short_month_and_dst():
    assert due_slot(cfg('monthly',schedule_monthday=31),utc('2026-02-27T22:59:00')) is None
    assert due_slot(cfg('monthly',schedule_monthday=31),utc('2026-02-28T02:45:00')) == ('schedule_slot_monthly','2026-02')
    one = utc('2026-10-25T00:45:00')
    two = utc('2026-10-25T01:45:00')
    assert due_slot(cfg('hourly'),one) == due_slot(cfg('hourly'),two)
    assert due_slot(cfg('realtime'),one) < due_slot(cfg('realtime'),two)
    assert due_slot(cfg(schedule_enabled=False),one) is None


def test_persistent_slot_and_coalescing():
    with sqlite3.connect(':memory:') as db:
        db.row_factory = sqlite3.Row
        db.executescript('CREATE TABLE state (key TEXT PRIMARY KEY, value TEXT NOT NULL);'
            'CREATE TABLE requests (requested_at INTEGER, reason TEXT, state TEXT);')
        set_state(db,'schedule_day','2026-12-01')
        db.commit()
        maybe_schedule(db,cfg(),utc('2026-12-01T09:00:00'))
        assert db.execute('SELECT count(*) FROM requests').fetchone()[0] == 0
        maybe_schedule(db,cfg(),utc('2026-12-02T09:00:00'))
        maybe_schedule(db,cfg('realtime'),utc('2026-12-02T09:00:00'))
        assert db.execute('SELECT count(*) FROM requests').fetchone()[0] == 1
        db.execute("UPDATE requests SET state='DONE'")
        db.commit()
        maybe_schedule(db,cfg('realtime'),utc('2026-12-02T09:00:45'))
        maybe_schedule(db,cfg('realtime'),utc('2026-12-02T08:59:00'))
        assert db.execute('SELECT count(*) FROM requests').fetchone()[0] == 1
        maybe_schedule(db,cfg('realtime'),utc('2026-12-02T09:01:00'))
        assert db.execute('SELECT count(*) FROM requests').fetchone()[0] == 2
        assert get_state(db,'schedule_day') == '2026-12-02'


@pytest.mark.parametrize('values', [('bad',0,1),('daily',7,1),('monthly',0,32),('weekly',True,1),('hourly',0,1.5)])
def test_invalid_schedule(values):
    with pytest.raises(ValueError):
        normalize_schedule(*values)
