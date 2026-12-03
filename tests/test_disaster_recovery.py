import json
import os
import zipfile
from pathlib import Path

import pytest

from gmail_archive.backup_lock import lifetime, snapshot
from gmail_archive.backup_probe import run_probe
from gmail_archive.backup_transport import Repository, backup_key
from gmail_archive.core import ArchiveError
from gmail_archive.disaster_recovery import backup, load_manifest, members, restore


def test_multi_account_roundtrip(tmp_path):
    run_probe(tmp_path)


def test_manifest_and_destination_guards(tmp_path,monkeypatch):
    result=run_probe(tmp_path)
    monkeypatch.setenv('GB_LOCAL_ROOT',str(tmp_path/'storage'))
    options={'kind':'local','path':'repository'}
    repo=Repository(options)
    m=load_manifest(repo,result['id'],result['manifest_sha256'])
    assert len(m['accounts'])==2
    with pytest.raises(ArchiveError):load_manifest(repo,result['id'],'0'*64)
    with pytest.raises(ArchiveError):backup(tmp_path/'original'/'config.json',options)
    with pytest.raises(ArchiveError):restore(tmp_path/'recovered'/'config.json',options,result['id'],result['manifest_sha256'],{},new_admin_password='test-password-1234')
    record=m['files'][1];path=tmp_path/'storage'/'repository'/'snapshots'/result['id']/record['name']
    with path.open('ab') as out:out.write(b'tamper')
    with pytest.raises(ArchiveError):repo.verify(result['id'],record)
    with pytest.raises(ArchiveError):backup(tmp_path/'original'/'config.json',{'kind':'local','path':'mail-primary/sub'},allow_local=True)
    (path.parent/'COMPLETE.json').unlink()
    with pytest.raises((ArchiveError,OSError)):load_manifest(repo,result['id'],result['manifest_sha256'])


def test_lock_contention_and_namespace(tmp_path):
    with snapshot(tmp_path):
        with pytest.raises(ArchiveError):
            with snapshot(tmp_path,exclusive=True):pass
    with lifetime(tmp_path):
        with pytest.raises(ArchiveError):
            with lifetime(tmp_path,exclusive=True):pass
    for name in ('../escape','objects/ab/abcd.eml','snapshots/../instance.zip'):
        with pytest.raises(ArchiveError):backup_key(name)
    path=tmp_path/'unsafe.zip'
    with zipfile.ZipFile(path,'w') as z:
        item=zipfile.ZipInfo('link');item.create_system=3;item.external_attr=0o120777<<16
        z.writestr(item,'/etc/passwd')
    with zipfile.ZipFile(path) as z:
        with pytest.raises(ArchiveError):members(z,1024,10)
