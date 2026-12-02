"""Calendar-aware per-account scheduling. No external notification service is required."""
from __future__ import annotations

import calendar
import datetime as dt
import re
from zoneinfo import ZoneInfo

MODE_LABELS = {
    'realtime': 'Quasi in tempo reale (ogni minuto)',
    'hourly': 'Oraria',
    'daily': 'Giornaliera',
    'weekly': 'Settimanale',
    'monthly': 'Mensile',
}
WEEKDAYS = ('Lunedì', 'Martedì', 'Mercoledì', 'Giovedì', 'Venerdì', 'Sabato', 'Domenica')


def normalize_schedule(mode='daily', weekday=0, monthday=1):
    if not isinstance(mode, str) or mode not in MODE_LABELS:
        raise ValueError('Invalid schedule mode')
    def number(value, low, high):
        if type(value) not in (str, int) or not re.fullmatch(r'[0-9]{1,2}', str(value)):
            raise ValueError('Invalid schedule day')
        value = int(value)
        if not low <= value <= high:
            raise ValueError('Invalid schedule day')
        return value
    return mode, number(weekday, 0, 6), number(monthday, 1, 31)


def due_slot(cfg, instant: dt.datetime):
    """Return a persistent (state key, ordered slot) or None before the due time.

    Calendar schedules coalesce missed intervals in the current period. The
    repeated fall-back hour is one wall-clock hour; a backwards clock does not
    repeat a completed slot. Polling uses UTC minutes instead.
    """
    if not cfg.schedule_enabled:
        return None
    if instant.tzinfo is None or instant.utcoffset() is None:
        raise ValueError('An aware timestamp is required')
    mode, weekday, monthday = normalize_schedule(
        cfg.schedule_mode, cfg.schedule_weekday, cfg.schedule_monthday)
    if mode == 'realtime':
        return 'schedule_slot_realtime', f'{int(instant.timestamp()) // 60:012d}'
    local = instant.astimezone(ZoneInfo(cfg.timezone))
    date = local.date()
    hhmm = local.strftime('%H:%M')
    if mode == 'hourly':
        if local.minute < int(cfg.run_at[-2:]):
            return None
        return 'schedule_slot_hourly', local.strftime('%Y-%m-%dT%H')
    if mode == 'daily':
        return ('schedule_day', date.isoformat()) if hhmm >= cfg.run_at else None
    if mode == 'weekly':
        first = date - dt.timedelta(days=date.weekday())
        target = first + dt.timedelta(days=weekday)
        key, stamp = 'schedule_slot_weekly', first.isoformat()
    else:
        target = date.replace(day=min(monthday, calendar.monthrange(date.year, date.month)[1]))
        key, stamp = 'schedule_slot_monthly', date.strftime('%Y-%m')
    return (key, stamp) if date > target or (date == target and hhmm >= cfg.run_at) else None
