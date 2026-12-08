"""Network-free synthetic multi-account round-trip used by CI and release audit."""
from __future__ import annotations

import base64
import contextlib
import json
import os
import sqlite3
import tempfile
import zipfile
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from . import core, exclusions
from .accounts import account_config
from .disaster_recovery import backup, restore, ACTIVE
from .setup import save_json
from .storage import initialize_archive

SECOND='b'*32


def run_probe(root, *, snapshot_version=None, rule_count=0):
    root=Path(root).resolve()
    local=root/'storage';local.mkdir()
    state=root/'original';state.mkdir()
    new=root/'recovered';new.mkdir()
    primary=state/'config.json'
    catalog={'INBOX':{'name':'Inbox','type':'system'},'Label_1':{'name':'Etichetta','type':'user'}}
    originals={}
    with patch.dict(os.environ,{'GB_LOCAL_ROOT':str(local),'GB_PUBLIC_URL':'http://localhost:8766'}):
        for key,mail in [('primary','first@example.test'),(SECOND,'second@example.test')]:
            directory=state if key=='primary' else state/'accounts'/key
            directory.mkdir(parents=True,exist_ok=True)
            path=directory/'config.json'
            raw={'account':mail,'archive_id':('a' if key=='primary' else 'b')*32,
                 'archive_root':'/storage/logical-archive','db_path':str(directory/'archive.sqlite3'),
                 'health_path':str(directory/'health.json'),'oauth_client':str(directory/'client_secret.json'),
                 'oauth_token':str(directory/'token.json'),'session_secret':str(directory/'session.key'),
                 'retention_gate':str(directory/'retention.gate'),'web_username':'admin',
                 'web_password_hash':'DO-NOT-EXPORT-ADMIN','enable_retention':False,
                 'retention_years':2,'max_trash_per_run':10,'protected_labels':['KEEP_FOREVER'],
                 'full_rescan_days':7,'run_at':'03:45','web_host':'127.0.0.1','web_port':8766,
                 'schedule_enabled':True,'cleanup_days':365,'storage':{'kind':'local','path':'mail-'+key}}
            save_json(path,raw)
            cfg=core.load_config(path);core.init_db(cfg);initialize_archive(cfg.storage,mail,cfg.archive_id)
            for private in (cfg.oauth_client,cfg.oauth_token,cfg.session_secret):private.write_text('DO-NOT-EXPORT-SECRET')
            for msg in ('abcd1234','abcd5678'):
                email=EmailMessage();email['Subject']='Synthetic '+key+' '+msg;email['From']='sender@example.test';email['To']=mail
                email.set_content('Original Unicode: caff\u00e8');email.add_attachment(b'\x00\x01attachment',maintype='application',subtype='octet-stream',filename='file.bin')
                raw_email=email.as_bytes();originals[key,msg]=raw_email
            class Source:
                def get(self,msg_id,fmt='metadata'):
                    return {'id':msg_id,'threadId':msg_id,'internalDate':'1700000000000',
                            'labelIds':['INBOX','Label_1'],'raw':base64.urlsafe_b64encode(originals[key,msg_id]).decode()}
            with contextlib.closing(core.connection(cfg)) as db:
                core.refresh_label_preferences(db,catalog)
                core.set_state(db,'labels_catalog',json.dumps(catalog));core.set_state(db,'full_verified_cycles',2)
                rid=core.start_run(db,'synthetic','FULL')
                store=core.Storage(cfg)
                for msg in ('abcd1234','abcd5678'):core.process_message(db,cfg,store,Source(),catalog,rid,msg)
                core.finish_run(db,rid,'SUCCESS','synthetic')
                db.execute("UPDATE messages SET retention_protected_at=1700000000,retention_labels_json=labels_json,remote_present=0 WHERE gmail_id='abcd1234'")
                db.execute("UPDATE label_prefs SET enabled=0 WHERE label_id='Label_1'")
                db.execute("INSERT INTO requests(requested_at,reason,state) VALUES (1700000000,'local-delete:abcd5678','QUEUED')")
                db.execute("INSERT INTO notification_dismissals(kind,failure_id,dismissed_at) VALUES ('run',?,1700000000)",(rid,))
                if rule_count:
                    rules=[dict(field='subject',operator='contains',pattern=f'synthetic exclusion {key} {i}',
                                case_sensitive=bool(i%2),enabled=bool((i+1)%2)) for i in range(rule_count)]
                    core.set_state(db,exclusions.KEY,json.dumps(exclusions.validate_rules(rules),ensure_ascii=False))
                db.commit()
        opts={'kind':'local','path':'repository'}
        # Exercise the historical manifest version with the identical schema.
        # This is not a substitute for testing a real snapshot from the old image.
        with (patch('gmail_archive.disaster_recovery.__version__',snapshot_version)
              if snapshot_version is not None else contextlib.nullcontext()):
            result=backup(primary,opts,allow_local=True,part_bytes=100)
        assert result['accounts']==2 and result['messages']==4 and result['files']==5
        snap=local/'repository'/'snapshots'/result['id']
        assert (snap/'COMPLETE.json').is_file()
        recovered={}
        for p in sorted(snap.glob('messages-*.zip')):
            with zipfile.ZipFile(p) as z:
                for name in z.namelist():
                    if name.endswith('.eml'):
                        _,key,_,msg=name.split('/');recovered[key,msg[:-4]]=z.read(name)
        assert recovered==originals
        with zipfile.ZipFile(snap/'instance.zip') as z:
            for name in z.namelist():assert b'DO-NOT-EXPORT' not in z.read(name)
        targets={key:{'kind':'local','path':'restored-'+key} for key in ('primary',SECOND)}
        out=restore(new/'config.json',opts,result['id'],result['manifest_sha256'],targets,new_admin_password='synthetic-recovery-password')
        assert out['accounts']==2 and out['messages']==4
        for key in ('primary',SECOND):
            oldcfg=account_config(primary,'' if key=='primary' else key)
            cfg=account_config(new/'config.json','' if key=='primary' else key)
            assert cfg.account==oldcfg.account and cfg.archive_id==oldcfg.archive_id
            assert cfg.restore_pending and not cfg.schedule_enabled and cfg.cleanup_days==0
            assert not cfg.oauth_client.exists() and not cfg.oauth_token.exists()
            assert cfg.web_password_hash!='DO-NOT-EXPORT-ADMIN'
            with contextlib.closing(core.connection(cfg)) as db,contextlib.closing(core.connection(oldcfg)) as orig:
                for table in ('messages','runs','events','label_prefs','notification_dismissals','gmail_restores','request_items'):
                    assert [tuple(x) for x in db.execute('SELECT * FROM '+table)]==[tuple(x) for x in orig.execute('SELECT * FROM '+table)],table
                assert db.execute("SELECT state FROM requests").fetchone()[0]=='FAILED'
                assert core.get_state(db,'full_verified_cycles')=='0'
                assert exclusions.read_rules(db)==exclusions.read_rules(orig)
                assert len(exclusions.read_rules(db))==rule_count
                for row in db.execute('SELECT * FROM messages WHERE '+ACTIVE):
                    assert core.Storage(cfg).read_verified(row,read_only=True)==originals[key,row['gmail_id']]
                try:db.execute("DELETE FROM messages WHERE gmail_id='abcd1234'")
                except sqlite3.IntegrityError:db.rollback()
                else:raise AssertionError('Retention protection not enforced')
        return result


def main():
    with tempfile.TemporaryDirectory(prefix='gb-dr-probe-') as tmp:run_probe(tmp,rule_count=128)
    print('DR_PROBE_OK accounts=2 messages=4 original_eml=verified protected=verified')


if __name__=='__main__':main()
