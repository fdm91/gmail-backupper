"""Offline checks for the exact runtime wheel allowlist."""
from pathlib import Path
from types import SimpleNamespace
import pytest

from security import check_runtime_lock as lock
from security import release_gate as gate

ROOT = Path(__file__).resolve().parents[1]
ROW = 'pkg==1 --hash=sha256:' + 'a' * 64 + '\n'


def sample(root, hashes=ROW, versions='pkg==1\n'):
    (root / lock.HASH_LOCK).write_text(hashes)
    (root / lock.VERSION_LOCK).write_text(versions)
    return root


def dist(name, version):
    return SimpleNamespace(metadata={'Name': name}, version=version)


def test_runtime_lock_matches_reviewed_constraints_and_gate_scope():
    expected = lock.validate_locks(ROOT)
    assert 'cryptography' in expected and 'paramiko' in expected
    assert lock.HASH_LOCK in gate.source_scope(ROOT)


@pytest.mark.parametrize('bad', [
    'pkg==1\n',
    'pkg==1 --hash=sha256:123\n',
    ROW + ROW,
    ROW + 'Pkg==1 --hash=sha256:' + 'b' * 64 + '\n',
    ROW + '--extra-index-url https://example.test/simple\n',
    ROW.rstrip() + ' --hash=sha256:' + 'b' * 64 + '\n',
    ROW.replace('==1', '==2'),
    ROW + ROW.replace('pkg', 'extra'),
    '',
])
def test_bad_hash_lock_rejected(tmp_path, bad):
    with pytest.raises(ValueError):
        lock.validate_locks(sample(tmp_path, bad))


def test_normalized_names_match(tmp_path):
    root = sample(tmp_path, ROW.replace('pkg', 'some-package'), 'Some_Package==1\n')
    assert lock.validate_locks(root) == {'some-package': '1'}


@pytest.mark.parametrize('actual', [
    [],
    [dist('pkg', '2')],
    [dist('pkg', '1'), dist('extra', '1')],
    [dist('pkg', '1'), dist('PKG', '1')],
    [dist('', '1')],
])
def test_unexpected_installed_inventory_rejected(actual):
    with pytest.raises(ValueError):
        lock.validate_inventory({'pkg': '1'}, actual)


def test_exact_inventory_accepted():
    lock.validate_inventory({'some-package': '1'}, [dist('Some_Package', '1')])


def test_platform_rejection(monkeypatch):
    monkeypatch.setattr(lock.platform, 'machine', lambda: 'aarch64')
    with pytest.raises(ValueError, match='Linux/amd64'):
        lock.supported_platform()
