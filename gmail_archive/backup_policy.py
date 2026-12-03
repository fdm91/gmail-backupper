"""Instance-wide backup destination, persistent manual request and daily schedule.

Only the existing single worker executes backups. The exclusive snapshot barrier
blocks concurrent catalog/config mutations, not normal read-only views. The
private policy file is not included in portable backup archives.
"""
from __future__ import annotations

import datetime as dt
import re
from pathlib import Path
from zoneinfo import ZoneInfo

from .backup_lock import snapshot
from .backup_transport import Repository
from .core import ArchiveError
from .disaster_recovery import (backup, configured_accounts, private_json,
                                require, separate)
from .setup import exclusive, save_json, storage_fields, storage_public
from .storage import normalize_options

POLICY='backup-policy.json'
STATUS='backup-status.json'


def policy(primary):
    p=Path(primary).parent/POLICY
    try:value=private_json(p)
    except FileNotFoundError:return None
    if (not isinstance(value,dict) or set(value)!={'schema','storage','enabled','time','timezone','allow_local'}
            or value['schema']!=1 or type(value['enabled']) is not bool or type(value['allow_local']) is not bool
            or not isinstance(value['time'],str) or not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',value['time'])
            or not isinstance(value['timezone'],str) or len(value['timezone'])>100
            or normalize_options(value['storage'].get('kind'),value['storage'])!=value['storage']):
        raise ArchiveError('Invalid backup policy')
    ZoneInfo(value['timezone'])
    require(value['storage']['kind']!='local' or value['allow_local'],'Local backup warning not acknowledged')
    return value


def status(primary):
    try:value=private_json(Path(primary).parent/STATUS)
    except FileNotFoundError:return {'state':'IDLE','slot':'','completed':[]}
    require(isinstance(value,dict) and value.get('state') in ('IDLE','QUEUED','RUNNING','DONE','FAILED')
            and isinstance(value.get('completed'),list) and len(value['completed'])<=30
            and isinstance(value.get('slot'),str),'Invalid backup status')
    return value


def public_policy(primary):
    value=policy(primary)
    if value is None:return None
    return {**value,'storage':storage_public(value['storage']),
            'auth':'key' if value['storage'].get('private_key') else 'password'}


def save_policy(primary,form):
    with exclusive(Path(primary).parent/'backup-policy.lock'):
        require(status(primary)['state'] not in ('QUEUED','RUNNING'),'A backup is queued or running')
        previous=policy(primary)
        opts=storage_fields(form,previous['storage'] if previous else None)
        ack=form.get('ack_local')=='1'
        require(opts['kind']!='local' or ack,'Local backup warning must be acknowledged')
        at=str(form.get('backup_time',''));timezone=str(form.get('backup_timezone','UTC'))
        require(re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',at) is not None and len(timezone)<=100,'Invalid backup schedule')
        ZoneInfo(timezone)
        for _,cfg in configured_accounts(primary):separate(opts,cfg.storage)
        Repository(opts).prepare()
        save_json(Path(primary).parent/POLICY,{'schema':1,'storage':opts,
                  'enabled':form.get('backup_enabled')=='on','time':at,'timezone':timezone,'allow_local':ack})


def queue_backup(primary):
    with exclusive(Path(primary).parent/'backup-policy.lock'):
        require(policy(primary) is not None,'Configure backup storage first')
        current=status(primary)
        require(current['state'] not in ('QUEUED','RUNNING'),'A backup is already queued or running')
        save_json(Path(primary).parent/STATUS,{**current,'state':'QUEUED','detail':''})


def due_slot(value,instant):
    if not value['enabled']:return ''
    local=instant.astimezone(ZoneInfo(value['timezone']))
    return local.date().isoformat() if local.strftime('%H:%M')>=value['time'] else ''


def tick(primary,instant=None):
    """Return True if a backup was attempted. Safe retry on barrier contention."""
    value=policy(primary)
    if value is None:return False
    current=status(primary)
    instant=instant or dt.datetime.now(dt.timezone.utc)
    slot=due_slot(value,instant)
    if current['state'] not in ('QUEUED','RUNNING') and (not slot or slot<=current['slot']):return False
    # Never catch an operation error as a lock failure. Re-read everything
    # after acquiring the barrier; settings/queue could have changed.
    from contextlib import ExitStack
    with ExitStack() as stack:
        try:stack.enter_context(snapshot(Path(primary).parent,exclusive=True))
        except ArchiveError:return False
        current=status(primary);value=policy(primary)
        if value is None:return False
        if current['state']=='RUNNING':
            save_json(Path(primary).parent/STATUS,{**current,'state':'FAILED','detail':'Interrupted backup; completion not attested'})
            return True
        slot=due_slot(value,instant)
        if current['state']!='QUEUED' and (not slot or slot<=current['slot']):return False
        started={**current,'state':'RUNNING','slot':max(current['slot'],slot),
                 'started_at':instant.isoformat(),'detail':''}
        save_json(Path(primary).parent/STATUS,started)
        try:
            result=backup(primary,value['storage'],allow_local=value['allow_local'])
        except Exception as error:
            # Never include paths, credentials, EML or provider exception text.
            save_json(Path(primary).parent/STATUS,{**started,'state':'FAILED','detail':type(error).__name__})
        else:
            entry={**result,'completed_at':dt.datetime.now(dt.timezone.utc).isoformat(),
                   'storage':storage_public(value['storage'])}
            save_json(Path(primary).parent/STATUS,{**started,'state':'DONE','detail':'',
                      'completed':[entry,*current['completed']][:30]})
        return True
