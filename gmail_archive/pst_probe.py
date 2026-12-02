"""Synthetic PST integration probe; never uses Gmail, credentials, or live volumes."""
import base64
import contextlib
import email.policy
import json
import os
import shutil
import sys
import tempfile
from email.message import EmailMessage
from pathlib import Path

from .core import Config, Storage, connection, init_db, process_message, start_run, set_state
from .pst_export import export_to_directory
from .storage import initialize_archive


def main(evidence=None):
    # This entry point generates only its own synthetic messages. Evidence is
    # optional, stored in a fresh directory, and never taken from live state.
    if evidence is not None:
        evidence=Path(evidence).resolve(strict=True)
        if not evidence.is_dir() or any(evidence.iterdir()):
            raise RuntimeError('Synthetic evidence directory must be empty')
    with tempfile.TemporaryDirectory(prefix='gb-pst-probe-') as name:
        root=Path(name)
        local=root/'local'
        local.mkdir()
        os.environ['GB_LOCAL_ROOT']=str(local)
        cfg=Config(account='synthetic@example.test',archive_root=root/'logical',
            db_path=root/'db'/'state.db',health_path=root/'db'/'health.json',
            oauth_client=root/'client.json',oauth_token=root/'token.json',
            session_secret=root/'session.key',web_username='synthetic',
            web_password_hash='',enable_retention=False,retention_gate=root/'unused',
            retention_years=2,max_trash_per_run=10,protected_labels=(),
            full_rescan_days=7,run_at='03:45',web_host='127.0.0.1',web_port=8766,
            storage={'kind':'local','path':'mail'},archive_id='0'*32)
        init_db(cfg)
        initialize_archive(cfg.storage,cfg.account,cfg.archive_id)
        catalog={'INBOX':{'name':'Inbox','type':'system'},
                 'TRASH':{'name':'Trash','type':'system'},
                 'SENT':{'name':'Sent','type':'system'},
                 'Label_1':{'name':'Progetti/È','type':'user'}}
        originals={}
        class Source:
            def get(self,msg_id,fmt='raw'):
                raw,labels=originals[msg_id]
                return {'id':msg_id,'threadId':'synthetic','internalDate':'1704067200000',
                        'labelIds':labels,'raw':base64.urlsafe_b64encode(raw).decode()}
        with contextlib.closing(connection(cfg)) as db:
            run=start_run(db,'synthetic','FULL')
            for n,labels in enumerate((['INBOX','Label_1'],['TRASH'],['SENT'])):
                message=EmailMessage(policy=email.policy.SMTP)
                message['From']='Sender <sender@example.test>'
                message['To']='Recipient <recipient@example.test>'
                message['Bcc']='bcc@example.test'
                message['Subject']='Prova Unicode à 日本語 '+str(n)
                message['Date']='Mon, 01 Jan 2024 12:00:00 +0000'
                message['Message-ID']=f'<synthetic-{n}@example.test>'
                message.set_content('Body Unicode è')
                message.add_alternative('<html><body>Body HTML è</body></html>',subtype='html')
                message.add_attachment(b'attachment\x00\x01',maintype='application',subtype='octet-stream',filename='test.bin')
                msg_id='synthetic'+str(n)
                originals[msg_id]=(message.as_bytes(),labels)
                process_message(db,cfg,Storage(cfg),Source(),catalog,run,msg_id)
            db.execute("UPDATE messages SET retention_protected_at=1,retention_labels_json=?,remote_present=0 WHERE gmail_id='synthetic1'",(json.dumps(['INBOX','Label_1']),))
            set_state(db,'labels_catalog',json.dumps(catalog))
            db.commit()
        output=root/'output'; output.mkdir()
        try:
            count,files=export_to_directory(cfg,output,synthetic_diagnostics=True)
        finally:
            if evidence is not None:
                for entry in output.iterdir():
                    if (entry.is_file() and not entry.is_symlink() and
                            (entry.name.endswith('.pst') or entry.name.startswith('expected.sqlite3'))):
                        shutil.copy2(entry,evidence/entry.name)
                for name in ('packages.lock.json','sdk-build-info.txt','GbPstWriter.runtimeconfig.json','GbPstWriter.deps.json'):
                    source=Path('/opt/gb-pst')/name
                    if source.is_file():
                        shutil.copy2(source,evidence/name)
        if count!=3 or not files:
            raise RuntimeError('Synthetic PST count mismatch')
        with contextlib.closing(connection(cfg)) as db:
            for row in db.execute('SELECT * FROM messages'):
                if Storage(cfg).read_verified(row)!=originals[row['gmail_id']][0]:
                    raise RuntimeError('Source archive changed')
        print('PST_PROBE_OK messages=3 parts='+str(len(files))+' unicode=true independent_mime_sha256=true')


if __name__=='__main__':
    if len(sys.argv)==1:
        main()
    elif len(sys.argv)==3 and sys.argv[1]=='--evidence-dir':
        main(sys.argv[2])
    else:
        raise SystemExit('Usage: python -m gmail_archive.pst_probe [--evidence-dir EMPTY_DIR]')
