"""Explicit per-account opt-in, independent from ordinary storage settings."""
from __future__ import annotations

import contextlib
import json
import re

from .core import ArchiveError, connection, load_config, set_state


def save_cleanup_policy(cfg, enabled: str, days: str, batch: str, confirm: str):
    from .setup import exclusive, save_json
    if cfg.storage is None or cfg.config_source is None or enabled not in ('', '1'):
        raise ArchiveError('Invalid managed cleanup configuration')
    if enabled == '1':
        if (not re.fullmatch(r'[0-9]{1,5}', days) or not re.fullmatch(r'[0-9]{1,4}', batch)
                or not 1 <= int(days) <= 36500 or not 1 <= int(batch) <= 2000
                or confirm != 'protect-local-and-trash'):
            raise ArchiveError('Explicit cleanup consent and valid limits required')
    path = cfg.config_source
    with exclusive(cfg.db_path.parent / 'gmail-sync.lock'):
        current = load_config(path)
        if current.restore_pending:
            raise ArchiveError('Reauthorize restored Google account first')
        if current.account != cfg.account or current.archive_id != cfg.archive_id or current.storage is None:
            raise ArchiveError('Account changed')
        with contextlib.closing(connection(current)) as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM requests WHERE state IN ('QUEUED','RUNNING') LIMIT 1").fetchone():
                raise ArchiveError('Wait for queued or running operations')
            raw = json.loads(path.read_text())
            raw['cleanup_days'] = int(days) if enabled == '1' else 0
            if raw['cleanup_days'] != current.cleanup_days:
                set_state(db,'cleanup_verification_days',raw['cleanup_days'])
                set_state(db,'full_verified_cycles',0)
            if enabled == '1':
                raw['max_trash_per_run'] = int(batch)
                set_state(db, 'labels_policy_dirty', 1)
            db.commit()
            save_json(path, raw)
