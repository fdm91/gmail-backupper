"""Independent libpff readback of every message and its lossless MIME attachment."""
import hashlib
import re
import sqlite3
import struct
import sys
from pathlib import Path

PART_RE = re.compile(r'mailbox(?:-[0-9]{3,})?\.pst')
MAX_PART = 3555328000


def attachment_digest(attachment):
    size = int(attachment.get_size())
    if not 0 <= size <= 150 * 1024 * 1024:
        raise ValueError('Invalid verification attachment size')
    sha = hashlib.sha256()
    remaining = size
    while remaining:
        block = attachment.read_buffer(min(remaining, 1024 * 1024))
        if not block or len(block) > remaining:
            raise ValueError('Incomplete attachment')
        sha.update(block)
        remaining -= len(block)
    return sha.hexdigest(), size


def messages(folder):
    for i in range(folder.get_number_of_sub_messages()):
        yield folder.name, folder.get_sub_message(i)
    for i in range(folder.get_number_of_sub_folders()):
        yield from messages(folder.get_sub_folder(i))


def verify(directory, plan, nonce, *, synthetic_diagnostics=False):
    import pypff
    if str(pypff.get_version()) != '20261030':
        raise ValueError('Unexpected independent PST reader version')
    def trace(message):
        if synthetic_diagnostics:
            print('PST_TRACE: '+message, file=sys.stderr, flush=True)
    if synthetic_diagnostics:
        trace('reader='+str(getattr(pypff, 'get_version', lambda: 'unknown')()))
    if not re.fullmatch(r'[a-f0-9]{32}', nonce):
        raise ValueError('Invalid nonce')
    prefix = 'GB-' + nonce + '-'
    db = sqlite3.connect(plan)
    try:
        # Keep the independent readback plan disk-backed even for huge mailboxes.
        db.execute('CREATE INDEX IF NOT EXISTS ix_meta ON expected(meta_sha,meta_size)')
        db.execute('UPDATE expected SET seen=0')
        found = 0
        parts = sorted(directory.glob('*.pst'))
        if not parts or any(not PART_RE.fullmatch(p.name) for p in parts):
            raise ValueError('Invalid PST parts')
        for path in parts:
            if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_PART:
                raise ValueError('Invalid PST part')
            with path.open('rb') as f:
                head = f.read(12)
            trace(f'part={path.name} size={path.stat().st_size} header={head.hex()}')
            if len(head) != 12 or head[:4] != b'!BDN' or struct.unpack_from('<H',head,10)[0] != 23:
                raise ValueError('Expected genuine Unicode PST')
            pst = pypff.file()
            pst.open(str(path))
            trace('file_opened')
            try:
                for folder, message in messages(pst.get_root_folder()):
                    originals = {}
                    trace(f'message={found+1} folder={folder!r} attachments={message.get_number_of_attachments()}')
                    for i in range(message.get_number_of_attachments()):
                        attachment = message.get_attachment(i)
                        getter=getattr(attachment,'get_long_filename',None)
                        name=getter() if getter is not None else getattr(attachment,'long_filename',None)
                        if name and not name.startswith(prefix):
                            continue
                        if name and name in originals:
                            raise ValueError('Duplicate verification attachment')
                        # Some older libpff Python bindings do not expose the
                        # attachment name. Match exact metadata bytes instead.
                        trace(f'attachment={i} name={name!r} size={attachment.get_size()}')
                        originals[name or ('unnamed:'+str(i))]=attachment_digest(attachment)
                        trace(f'attachment={i} digest_verified_read={originals[name or ("unnamed:"+str(i))]}')
                    matches=[]
                    for key,(digest,size) in originals.items():
                        expected=db.execute("""SELECT gmail_id,raw_sha,raw_size,meta_sha,meta_size,folder,seen
                            FROM expected WHERE meta_sha=? AND meta_size=?""",(digest,size)).fetchall()
                        for entry in expected:
                            if key.startswith(prefix) and key!=prefix+entry[0]+'.json':
                                raise ValueError('Incorrect metadata filename')
                            matches.append((key,entry))
                    trace(f'metadata_matches={len(matches)}')
                    if len(matches)!=1:
                        raise ValueError('Missing or duplicate original metadata')
                    key,expected=matches[0]
                    msg_id=expected[0]
                    eml_name=prefix+msg_id+'.eml'
                    raw_matches=[name for name,value in originals.items()
                                 if name!=key and value==expected[1:3]
                                 and (name==eml_name or name.startswith('unnamed:'))]
                    trace(f'expected_folder={expected[5]!r} seen={expected[6]} raw_matches={len(raw_matches)}')
                    if (expected[6] or folder!=expected[5] or len(raw_matches)!=1 or
                        any(name.startswith(prefix) and name not in (key,raw_matches[0]) for name in originals)):
                        raise ValueError('Missing, duplicate or altered exported message')
                    db.execute('UPDATE expected SET seen=1 WHERE gmail_id=?',(msg_id,))
                    found += 1
            finally:
                pst.close()
        trace(f'found={found} pending={db.execute("SELECT COUNT(*) FROM expected WHERE seen=0").fetchone()[0]}')
        if found < 1 or db.execute('SELECT COUNT(*) FROM expected WHERE seen=0').fetchone()[0]:
            raise ValueError('Incomplete mailbox export')
        db.commit()
    finally:
        db.close()


if __name__ == '__main__':
    diagnostics = sys.argv[4:] == ['--synthetic-diagnostics']
    try:
        if len(sys.argv) != (5 if diagnostics else 4):
            raise ValueError('Invalid verifier arguments')
        verify(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], synthetic_diagnostics=diagnostics)
    except Exception:
        if diagnostics:
            import traceback
            traceback.print_exc()
        print('PST independent readback failed',file=sys.stderr)
        sys.exit(1)
