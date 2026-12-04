"""Instance-wide administrator TOTP and recovery codes. No Gmail credentials here.

All security-state changes and factor checks are serialized by SQLite. Only
opaque challenges and the session epoch are placed in signed session cookies.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import stat
import struct
import time
from pathlib import Path
from urllib.parse import quote, urlencode

WINDOW = 30
MAX_FAILURES = 8
FAIL_SECONDS = 900
CHALLENGE_SECONDS = 300
ENROLL_SECONDS = 600


def totp(secret: str, step: int) -> str:
    key = base64.b32decode(secret, casefold=False)
    digest = hmac.new(key, struct.pack('>Q', step), hashlib.sha1).digest()
    offset = digest[-1] & 15
    return f'{(struct.unpack(">I", digest[offset:offset+4])[0] & 0x7fffffff) % 1000000:06d}'


def matching_step(secret: str, code: str, now: int, last: int) -> int | None:
    if not re.fullmatch(r'[0-9]{6}', code):
        return None
    step = now // WINDOW
    for n in (step, step-1, step+1):
        if n >= 0 and n > last and hmac.compare_digest(totp(secret, n), code):
            return n
    return None


def digest(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def uri(secret: str, username: str) -> str:
    issuer = 'Gmail Backupper'
    return 'otpauth://totp/' + quote(issuer + ':' + username, safe='') + '?' + urlencode({'secret':secret,'issuer':issuer,'algorithm':'SHA1','digits':6,'period':30})


class AuthStore:
    def __init__(self, path: Path):
        self.path = Path(path)
        # The state volume is already private. Refuse links and permissive files.
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise RuntimeError('Invalid administrator security database permissions')
        finally:
            os.close(fd)
        with self.write() as db:
            db.execute('CREATE TABLE IF NOT EXISTS security (id INTEGER PRIMARY KEY CHECK(id=1), secret TEXT, last_step INTEGER NOT NULL DEFAULT -1, epoch INTEGER NOT NULL DEFAULT 0)')
            db.execute('INSERT OR IGNORE INTO security(id) VALUES(1)')
            db.execute('CREATE TABLE IF NOT EXISTS recovery (hash TEXT PRIMARY KEY)')
            db.execute('CREATE TABLE IF NOT EXISTS challenges (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, epoch INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS enrollment (id INTEGER PRIMARY KEY CHECK(id=1), owner TEXT NOT NULL, secret TEXT NOT NULL, expires INTEGER NOT NULL, epoch INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS failures (at INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS sessions (hash TEXT PRIMARY KEY, expires INTEGER NOT NULL, epoch INTEGER NOT NULL, verified INTEGER NOT NULL)')

    @contextlib.contextmanager
    def connect(self):
        with contextlib.closing(sqlite3.connect(self.path, timeout=5, isolation_level=None)) as db:
            db.row_factory = sqlite3.Row
            yield db

    @contextlib.contextmanager
    def write(self):
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                yield db
                db.commit()
            except BaseException:
                db.rollback()
                raise

    @staticmethod
    def row(db):
        return db.execute('SELECT * FROM security WHERE id=1').fetchone()

    def status(self):
        with self.connect() as db:
            s = self.row(db)
            return bool(s['secret']), s['epoch']

    def bind_origin(self,origin):
        """Revoke sessions on first migration or origin changes, retaining MFA."""
        with self.write() as db:
            db.execute('CREATE TABLE IF NOT EXISTS auth_origin (id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL)')
            row=db.execute('SELECT value FROM auth_origin WHERE id=1').fetchone()
            if row is not None and row['value']==origin:return
            db.execute('INSERT INTO auth_origin VALUES(1,?) ON CONFLICT(id) DO UPDATE SET value=excluded.value',(origin,))
            db.execute('UPDATE security SET epoch=epoch+1 WHERE id=1')
            for table in ('sessions','challenges','enrollment'):
                db.execute('DELETE FROM '+table)

    def authorized(self, session):
        token=session.get('auth_session')
        if session.get('authenticated') is not True or not isinstance(token,str):return False
        with self.connect() as db:
            row=db.execute('SELECT s.expires,s.epoch,s.verified,a.secret,a.epoch AS current_epoch FROM sessions s CROSS JOIN security a WHERE s.hash=? AND a.id=1',(digest(token),)).fetchone()
            return bool(row and row['expires']>int(time.time()) and row['epoch']==row['current_epoch']==session.get('auth_epoch') and (not row['secret'] or row['verified']==1))

    def new_session(self,epoch,verified):
        now=int(time.time())
        with self.write() as db:
            s=self.row(db)
            if s['epoch']!=epoch or (s['secret'] and not verified):return None
            db.execute('DELETE FROM sessions WHERE expires<=? OR epoch<>?',(now,epoch))
            db.execute('DELETE FROM sessions WHERE hash IN (SELECT hash FROM sessions ORDER BY expires DESC LIMIT -1 OFFSET 127)')
            token=secrets.token_urlsafe(32)
            db.execute('INSERT INTO sessions VALUES(?,?,?,?)',(digest(token),now+8*3600,epoch,int(verified)))
            return token

    def revoke_session(self,token):
        if isinstance(token,str):
            with self.write() as db:db.execute('DELETE FROM sessions WHERE hash=?',(digest(token),))

    @staticmethod
    def _limited(db, now):
        db.execute('DELETE FROM failures WHERE at<=?', (now-FAIL_SECONDS,))
        return db.execute('SELECT count(*) FROM failures').fetchone()[0] >= MAX_FAILURES

    @staticmethod
    def _failure(db, now):
        db.execute('INSERT INTO failures VALUES(?)', (now,))

    def begin_login(self, now=None):
        now = int(time.time()) if now is None else now
        with self.write() as db:
            s = self.row(db)
            if not s['secret']:
                return s['epoch'], None
            db.execute('DELETE FROM challenges WHERE expires<=? OR epoch<>?', (now,s['epoch']))
            if self._limited(db, now):
                return s['epoch'], ''
            challenge = secrets.token_urlsafe(32)
            # Bound resource usage: an administrator can have at most 32 pending logins.
            db.execute('DELETE FROM challenges WHERE hash IN (SELECT hash FROM challenges ORDER BY expires DESC LIMIT -1 OFFSET 31)')
            db.execute('INSERT INTO challenges VALUES(?,?,?)', (digest(challenge), now+CHALLENGE_SECONDS,s['epoch']))
            return s['epoch'], challenge

    @staticmethod
    def _factor(db, s, code, now, recovery=True):
        code = code.strip()
        step = matching_step(s['secret'],code,now,s['last_step']) if s['secret'] else None
        if step is not None:
            db.execute('UPDATE security SET last_step=? WHERE id=1',(step,))
            return True
        normalized = code.upper().replace('-', '').replace(' ', '')
        if recovery and re.fullmatch(r'[0-9A-F]{32}', normalized):
            return db.execute('DELETE FROM recovery WHERE hash=?',(digest(normalized),)).rowcount == 1
        return False

    def finish_login(self, challenge, epoch, code, now=None):
        now = int(time.time()) if now is None else now
        with self.write() as db:
            s = self.row(db)
            pending = db.execute('SELECT * FROM challenges WHERE hash=?',(digest(challenge),)).fetchone()
            if not s['secret'] or not pending or pending['expires'] <= now or pending['epoch'] != s['epoch'] or epoch != s['epoch']:
                return False
            if self._limited(db,now):
                return False
            if not self._factor(db,s,code,now):
                self._failure(db,now)
                return False
            db.execute('DELETE FROM challenges WHERE hash=?',(digest(challenge),))
            db.execute('DELETE FROM failures')
            return True

    def cancel_login(self,challenge):
        with self.write() as db:
            db.execute('DELETE FROM challenges WHERE hash=?',(digest(challenge),))

    def enroll(self, owner, epoch, now=None):
        now = int(time.time()) if now is None else now
        with self.write() as db:
            s = self.row(db)
            if s['secret'] or epoch != s['epoch'] or self._limited(db,now):
                return False
            secret = base64.b32encode(secrets.token_bytes(20)).decode('ascii')
            db.execute('INSERT OR REPLACE INTO enrollment VALUES(1,?,?,?,?)',(digest(owner),secret,now+ENROLL_SECONDS,epoch))
            return True

    def pending(self, owner, epoch, now=None):
        now = int(time.time()) if now is None else now
        with self.connect() as db:
            s = self.row(db)
            p = db.execute('SELECT * FROM enrollment WHERE id=1').fetchone()
            if not s['secret'] and p and p['owner']==digest(owner) and p['epoch']==epoch==s['epoch'] and p['expires']>now:
                return p['secret']
        return None

    @staticmethod
    def _new_codes(db):
        codes = [secrets.token_hex(16).upper() for _ in range(10)]
        db.execute('DELETE FROM recovery')
        db.executemany('INSERT INTO recovery VALUES(?)', ((digest(c),) for c in codes))
        return ['-'.join(c[i:i+8] for i in range(0,32,8)) for c in codes]

    @staticmethod
    def _invalidate(db):
        db.execute('UPDATE security SET epoch=epoch+1 WHERE id=1')
        db.execute('DELETE FROM challenges')
        db.execute('DELETE FROM sessions')
        db.execute('DELETE FROM enrollment')
        db.execute('DELETE FROM failures')

    def confirm(self, owner, epoch, code, now=None):
        now = int(time.time()) if now is None else now
        with self.write() as db:
            s = self.row(db)
            p = db.execute('SELECT * FROM enrollment WHERE id=1').fetchone()
            if s['secret'] or not p or p['owner']!=digest(owner) or p['expires']<=now or p['epoch']!=epoch or epoch!=s['epoch'] or self._limited(db,now):
                return None
            step=matching_step(p['secret'],code.strip(),now,-1)
            if step is None:
                self._failure(db,now)
                return None
            db.execute('UPDATE security SET secret=?, last_step=? WHERE id=1',(p['secret'],step))
            codes=self._new_codes(db)
            self._invalidate(db)
            return epoch+1,codes

    def change(self, epoch, code, disable, now=None):
        now = int(time.time()) if now is None else now
        with self.write() as db:
            s=self.row(db)
            if not s['secret'] or epoch!=s['epoch'] or self._limited(db,now):
                return None
            if not self._factor(db,s,code,now):
                self._failure(db,now)
                return None
            if disable:
                db.execute('UPDATE security SET secret=NULL,last_step=-1 WHERE id=1')
                db.execute('DELETE FROM recovery')
                codes=[]
            else:
                codes=self._new_codes(db)
            self._invalidate(db)
            return epoch+1,codes

    def reset(self):
        with self.write() as db:
            db.execute('UPDATE security SET secret=NULL,last_step=-1 WHERE id=1')
            db.execute('DELETE FROM recovery')
            self._invalidate(db)


def main():
    import argparse
    from .core import load_config
    parser=argparse.ArgumentParser(description='Local administrator MFA recovery (requires access to private state). Stop web service first.')
    parser.add_argument('action',choices=['reset'])
    parser.add_argument('--confirm',required=True,choices=['disable-mfa'])
    args=parser.parse_args()
    cfg=load_config()
    if cfg.storage is None or cfg.config_source is None:
        parser.error('Managed installation required')
    from .backup_lock import lifetime,snapshot,primary_config_path
    primary=primary_config_path(cfg.config_source)
    with lifetime(primary.parent),snapshot(primary.parent,exclusive=True):
        AuthStore(primary.parent/'web-auth.sqlite3').reset()
    print('MFA disabled; all web sessions invalidated. Password login is required.')


if __name__=='__main__':
    main()
