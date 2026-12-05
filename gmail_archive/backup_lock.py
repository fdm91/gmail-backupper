"""Advisory instance-wide recovery and snapshot barriers on private state.

The runtime holds a shared lifetime lock; offline commands take it exclusively.
Normal web mutations and CLI operations hold a shared snapshot lock; the single
managed worker takes the exclusive snapshot lock for backup only. Never remove
or replace these lock files while any process can be running.
"""
from __future__ import annotations

import contextlib
import fcntl
import os
import stat
from pathlib import Path

from .core import ArchiveError


@contextlib.contextmanager
def lock(state, name, exclusive=False):
    state=Path(state)
    if state.is_symlink() or state.resolve()!=state or not state.is_dir():
        raise ArchiveError('Unsafe instance state directory')
    fd=os.open(state/name,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,'a+') as handle:
        info=os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ArchiveError('Unsafe instance lock')
        try:
            fcntl.flock(handle, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        except BlockingIOError:
            raise ArchiveError('Backup/restore or another instance operation is active') from None
        yield


def primary_config_path(path):
    """Managed runtime/CLI entry points belong to the primary instance.
    Never derive an independent lock namespace from a secondary config.
    """
    path=Path(path).absolute()
    if (path.name!='config.json' or path.resolve()!=path
            or path.parent.parent.name=='accounts'):
        raise ArchiveError('Use the primary managed configuration for CLI jobs')
    return path


def lifetime(state, *, exclusive=False):
    return lock(state,'.dr-instance.lock',exclusive)


def snapshot(state, *, exclusive=False):
    return lock(state,'.dr-snapshot.lock',exclusive)
