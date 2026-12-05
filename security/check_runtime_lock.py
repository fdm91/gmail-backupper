"""Verify the supported runtime lock before installing or accepting its environment.

The hash file is an exact wheel allowlist, not a publisher attestation.
Test-only dependencies are deliberately outside the runtime inventory.
"""
import argparse
import importlib.metadata as md
from pathlib import Path
import platform
import re
import sys

VERSION_ROW = r'([A-Za-z0-9][A-Za-z0-9._-]*)==([A-Za-z0-9.!+_-]+)'
HASH_ROW = VERSION_ROW + r' --hash=sha256:([a-f0-9]{64})'
HASH_LOCK = 'requirements-runtime-linux-amd64.lock'
VERSION_LOCK = 'requirements-runtime.lock'


def normalized(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def parse_lock(path, *, hashed=False):
    versions = {}
    pattern = HASH_ROW if hashed else VERSION_ROW
    for number, line in enumerate(Path(path).read_text(encoding='ascii').splitlines(), 1):
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        match = re.fullmatch(pattern, line)
        if not match:
            raise ValueError(f'Invalid lock row {number}: {Path(path).name}')
        name = normalized(match[1])
        if name in versions:
            raise ValueError(f'Duplicate locked package: {name}')
        versions[name] = match[2]
    if not versions:
        raise ValueError('Empty dependency lock')
    return versions


def validate_locks(root):
    root = Path(root)
    expected = parse_lock(root / VERSION_LOCK)
    if parse_lock(root / HASH_LOCK, hashed=True) != expected:
        raise ValueError('Runtime wheel lock and version constraints differ')
    return expected


def supported_platform():
    if not (sys.implementation.name == 'cpython' and sys.version_info[:2] == (3, 13)
            and sys.platform == 'linux' and platform.machine() == 'x86_64'):
        raise ValueError('Runtime wheel lock requires CPython 3.13 Linux/amd64')


def installed_inventory(distributions):
    actual = {}
    for dist in distributions:
        name = dist.metadata.get('Name')
        if not name or not dist.version:
            raise ValueError('Invalid installed distribution metadata')
        key = normalized(name)
        if key in actual:
            raise ValueError(f'Duplicate installed package: {key}')
        actual[key] = dist.version
    return actual


def validate_inventory(expected, distributions):
    if installed_inventory(distributions) != expected:
        raise ValueError('Installed runtime inventory differs from the wheel lock')


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument('--installed', action='store_true')
    args = parser.parse_args(argv)
    try:
        supported_platform()
        expected = validate_locks(args.root)
        if args.installed:
            validate_inventory(expected, md.distributions())
    except (OSError, ValueError) as error:
        parser.exit(1, f'Runtime lock verification failed: {error}\n')
    print(f'Runtime wheel lock: {len(expected)} packages, ' +
          ('exact installed inventory verified' if args.installed else 'constraints verified'))


if __name__ == '__main__':
    main()
