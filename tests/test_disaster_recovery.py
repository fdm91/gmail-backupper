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



@pytest.mark.parametrize('previous_version',['1.3.0','1.3.1','1.3.2'])
def test_schema_one_previous_version_roundtrip(tmp_path,previous_version):
    # Synthetic historical manifest/catalog compatibility; exact old-image
    # fixture verification is also required for release acceptance.
    run_probe(tmp_path, snapshot_version=previous_version)


@pytest.mark.parametrize('schema,version',[(2,'1.3.0'),(1,'1.4.0'),(True,'1.3.0'),(1,[])])
def test_unknown_snapshot_rejected_even_with_matching_digest(tmp_path,monkeypatch,schema,version):
    import hashlib
    from gmail_archive.disaster_recovery import json_bytes
    result=run_probe(tmp_path)
    monkeypatch.setenv('GB_LOCAL_ROOT',str(tmp_path/'storage'))
    repo=Repository({'kind':'local','path':'repository'})
    snap=tmp_path/'storage'/'repository'/'snapshots'/result['id']
    manifest=json.loads((snap/'manifest.json').read_bytes())
    manifest.update(schema=schema,version=version)
    raw=json_bytes(manifest); digest=hashlib.sha256(raw).hexdigest()
    (snap/'manifest.json').write_bytes(raw)
    (snap/'COMPLETE.json').write_bytes(json_bytes({'schema':1,'id':result['id'],
        'manifest_sha256':digest,'manifest_size':len(raw)}))
    with pytest.raises(ArchiveError,match='Unsupported backup version or identity'):
        load_manifest(repo,result['id'],digest)


def test_secondary_config_cannot_define_primary_lock_namespace(tmp_path,monkeypatch):
    from gmail_archive.backup_lock import primary_config_path
    from gmail_archive.runtime import managed_worker
    primary=tmp_path/'config.json'
    secondary=tmp_path/'accounts'/('a'*32)/'config.json'
    assert primary_config_path(primary)==primary
    monkeypatch.setenv('GMAIL_ARCHIVE_CONFIG',str(secondary))
    with pytest.raises(ArchiveError):primary_config_path(secondary)
    with pytest.raises(ArchiveError):managed_worker(secondary)
    assert not secondary.parent.exists()


def test_receipt_reconciliation_rejects_corruption(tmp_path,monkeypatch):
    from gmail_archive.disaster_recovery import verify_completed_receipt
    result=run_probe(tmp_path)
    monkeypatch.setenv('GB_LOCAL_ROOT',str(tmp_path/'storage'))
    primary=tmp_path/'original'/'config.json'
    opts={'kind':'local','path':'repository'}
    assert verify_completed_receipt(primary,opts,result['id'])==result
    snap=tmp_path/'storage'/'repository'/'snapshots'/result['id']
    with (snap/'instance.zip').open('ab') as out:out.write(b'tamper')
    with pytest.raises(ArchiveError):verify_completed_receipt(primary,opts,result['id'])


def test_snapshot_barrier_across_processes(tmp_path):
    import subprocess
    import sys
    script = """
import sys
from pathlib import Path
from gmail_archive.backup_lock import lifetime,snapshot
from gmail_archive.core import ArchiveError
kind, path, mode = sys.argv[1:]
lock = snapshot if kind=='snapshot' else lifetime
try:
    with lock(Path(path),exclusive=(mode=='exclusive')):
        print('ACQUIRED',flush=True)
except ArchiveError:
    print('BLOCKED',flush=True)
"""
    def attempt(kind, mode):
        result=subprocess.run([sys.executable,'-c',script,kind,str(tmp_path),mode],
                              capture_output=True,text=True,check=True,timeout=10)
        return result.stdout.strip()
    for name,lock in (('snapshot',snapshot),('lifetime',lifetime)):
        with lock(tmp_path):
            assert attempt(name,'shared')=='ACQUIRED'
            assert attempt(name,'exclusive')=='BLOCKED'
        with lock(tmp_path,exclusive=True):
            assert attempt(name,'shared')=='BLOCKED'
            assert attempt(name,'exclusive')=='BLOCKED'
        assert attempt(name,'exclusive')=='ACQUIRED'


def test_128_exclusion_rules_preserved_in_snapshot(tmp_path):
    run_probe(tmp_path,rule_count=128)
