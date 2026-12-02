"""Collect non-invasive evidence inside the exact disposable release containers."""
import importlib.metadata as md
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sqlite3
import ssl
import subprocess

from gmail_archive import __version__
import gmail_archive.runtime  # Exercise the actual runtime imports.
import urllib3


def evidence():
    status = dict(line.split(':', 1) for line in Path('/proc/self/status').read_text().splitlines() if ':' in line)
    status = {k: v.strip() for k, v in status.items() if k in ('Uid', 'Gid', 'CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb', 'NoNewPrivs', 'Seccomp')}
    roots = [x.split() for x in Path('/proc/self/mountinfo').read_text().splitlines() if x.split()[4] == '/']
    perl = shutil.which('perl')
    inc = subprocess.check_output([perl, '-e', 'print join("\\n", grep {!ref($_)} @INC), "\\n"'], text=True).splitlines() if perl else []
    def absent(*paths):
        return all(not os.path.lexists(p) for p in paths)
    modules = {m: all(not (Path(p)/m).exists() for p in inc) for m in ('Archive/Tar.pm','Net/FTP.pm')}
    fstab = Path('/etc/fstab')
    active = [x for x in fstab.read_text().splitlines() if x.strip() and not x.lstrip().startswith('#')] if fstab.exists() else []
    with sqlite3.connect(':memory:') as db:
        opts = sorted(x[0] for x in db.execute('PRAGMA compile_options'))
        sql_modules = sorted(x[0] for x in db.execute('PRAGMA module_list'))
        changeset = hasattr(db, 'changeset_apply')
        query = db.execute('SELECT ? LIKE ?', ('test','t%')).fetchone()[0]
    distributions = sorted((d.metadata['Name'],d.version) for d in md.distributions())
    from cryptography.hazmat.backends.openssl.backend import backend as crypto_backend
    native_wheels = []
    for dist in md.distributions():
        wheel = dist.read_text('WHEEL') or ''
        shared = sorted(str(p) for p in (dist.files or ()) if p.name.endswith('.so') or '.so.' in p.name)
        if shared or 'Root-Is-Purelib: false' in wheel:
            native_wheels.append({'name':dist.metadata['Name'],'version':dist.version,
                'wheel_tags':[line[5:].strip() for line in wheel.splitlines() if line.startswith('Tag: ')],
                'shared_objects':shared})
    native_wheels.sort(key=lambda item:item['name'].lower())
    return {
        'version': __version__, 'status': status,
        'uid': [os.getuid(),os.geteuid(),os.getgid(),os.getegid()],
        'root_read_only': len(roots)==1 and 'ro' in roots[0][5].split(','),
        'engine_sockets_absent': absent('/var/run/docker.sock','/run/docker.sock','/run/containerd/containerd.sock'),
        'fstab_active': len(active),
        'absence': {
            'systemd-homed': shutil.which('systemd-homed') is None and absent('/usr/lib/systemd/systemd-homed','/lib/systemd/systemd-homed'),
            'dpkg-source': shutil.which('dpkg-source') is None and absent('/usr/bin/dpkg-source','/usr/share/perl5/Dpkg/Source','/usr/share/perl5/Dpkg/Source.pm'),
            'Archive::Tar': modules['Archive/Tar.pm'],
            'Net::FTP': modules['Net/FTP.pm'],
        },
        'installer_absent': all(importlib.util.find_spec(x) is None for x in ('pip','ensurepip','setuptools','msgpack')),
        'python_packages': distributions,
        'quic_packages': [n for n,_ in distributions if any(x in n.lower() for x in ('quic','http3','hypercorn'))],
        'sqlite_version': sqlite3.sqlite_version, 'sqlite_options': opts, 'sqlite_modules': sql_modules,
        'changeset_exposed': changeset, 'ordinary_query': query,
        'openssl_version': ssl.OPENSSL_VERSION, 'urllib3_version': urllib3.__version__,
        'cryptography_openssl_version': crypto_backend.openssl_version_text(),
        'native_wheels': native_wheels,
    }

if __name__ == '__main__':
    print(json.dumps(evidence(), sort_keys=True))
