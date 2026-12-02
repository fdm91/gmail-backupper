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


def verify(directory, plan, nonce):
    import pypff
    if not re.fullmatch(r'[a-f0-9]{32}', nonce):
        raise ValueError('Invalid nonce')
    prefix = 'GB-' + nonce + '-'
    db = sqlite3.connect(plan)
    try:
        # Keep the independent readback plan disk-backed even for huge mailboxes.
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
            if len(head) != 12 or head[:4] != b'!BDN' or struct.unpack_from('<H',head,10)[0] != 23:
                raise ValueError('Expected genuine Unicode PST')
            pst = pypff.file()
            pst.open(str(path))
            try:
                for folder, message in messages(pst.get_root_folder()):
                    originals = {}
                    for i in range(message.get_number_of_attachments()):
                        attachment = message.get_attachment(i)
                        name = attachment.get_long_filename() or ''
                        if not name.startswith(prefix):
                            continue
                        if name in originals:
                            raise ValueError('Duplicate verification attachment')
                        originals[name] = attachment_digest(attachment)
                    if len(originals) != 2:
                        raise ValueError('Original MIME and metadata not found')
                    eml = [name for name in originals if name.endswith('.eml')]
                    if len(eml) != 1:
                        raise ValueError('Invalid original attachment')
                    msg_id = eml[0][len(prefix):-4]
                    metadata = prefix + msg_id + '.json'
                    expected = db.execute('SELECT raw_sha,raw_size,meta_sha,meta_size,folder,seen FROM expected WHERE gmail_id=?',(msg_id,)).fetchone()
                    if (expected is None or expected[5] or folder != expected[4] or
                        originals[eml[0]] != expected[:2] or originals.get(metadata) != expected[2:4]):
                        raise ValueError('Missing, duplicate or altered exported message')
                    db.execute('UPDATE expected SET seen=1 WHERE gmail_id=?',(msg_id,))
                    found += 1
            finally:
                pst.close()
        if found < 1 or db.execute('SELECT COUNT(*) FROM expected WHERE seen=0').fetchone()[0]:
            raise ValueError('Incomplete mailbox export')
        db.commit()
    finally:
        db.close()


if __name__ == '__main__':
    try:
        verify(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
    except Exception:
        print('PST independent readback failed',file=sys.stderr)
        sys.exit(1)
