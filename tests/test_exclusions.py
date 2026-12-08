import contextlib
import json
import pytest

from gmail_archive import core,exclusions as x
from test_portable import managed_config,row_for
from test_archive import FakeGmail


def rule(field='subject',operator='contains',pattern='promo',**kwargs):
    return dict(field=field,operator=operator,pattern=pattern,case_sensitive=False,enabled=True,**kwargs)


@pytest.mark.parametrize('op,pattern,text,expected',[
    ('starts','ré','RÉSUMÉ',True),('ends','end','The END',True),
    ('contains','promo','PROMOTION',True),('equals','a','ab',False),
    ('wildcard','[x]*?','[X]abc',True),('regex','^Promo [0-9]+$','PROMO 42',True),
])
def test_operators(op,pattern,text,expected):
    rows=x.validate_rules([rule(operator=op,pattern=pattern)])
    assert bool(x.matching_rules(rows,{'subject':text})) is expected


def test_regex_timeout(monkeypatch):
    import subprocess
    def timeout(*args,**kwargs):raise subprocess.TimeoutExpired('synthetic',1)
    monkeypatch.setattr(x.subprocess,'run',timeout)
    with pytest.raises(x.Incomplete):
        x.matching_rules([rule(operator='regex',pattern='(a+)+$')],{'subject':'a'*100+'b'})
    with pytest.raises(ValueError):
        x.validate_rules([rule(operator='regex',pattern='[')])


def test_body_html_without_attachments():
    from email.message import EmailMessage
    msg=EmailMessage()
    msg['From']='Newsletter <promo@example.test>'
    msg['Subject']='Synthetic'
    msg.set_content('<p>visible offer</p><script>hidden secret</script>',subtype='html')
    msg.add_attachment(b'attachment secret',maintype='text',subtype='plain',filename='test.txt')
    fields=x.raw_fields(msg.as_bytes(),body=True)
    assert 'visible offer' in fields['body'] and 'secret' not in fields['body']
    assert 'promo@example.test' in fields['sender']


def test_rules_full_incremental_rescan_and_preservation(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch)
    first=FakeGmail()
    assert core.do_sync(cfg,api_override=first)==0
    original=core.Storage(cfg).read_verified(row_for(cfg,first.id))
    new=FakeGmail(gmail_id='synthetic9876',payload=b'From: promo@example.test\r\nSubject: Promo alert\r\n\r\nbody')
    x.save_rules(cfg,[rule()])
    assert core.do_sync(cfg,api_override=new)==0
    assert row_for(cfg,new.id) is None
    with contextlib.closing(core.connection(cfg)) as db:
        assert core.get_state(db,'rule_excluded:'+new.id)
    assert core.Storage(cfg).read_verified(row_for(cfg,first.id))==original
    assert new.calls_to_trash==0
    x.save_rules(cfg,[])
    assert core.do_sync(cfg,api_override=new)==0
    assert core.Storage(cfg).read_verified(row_for(cfg,new.id))==new.raw
    with contextlib.closing(core.connection(cfg)) as db:
        assert not core.get_state(db,'rule_excluded:'+new.id)


def test_metadata_match_avoids_raw(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch)
    core.init_db(cfg)
    x.save_rules(cfg,[rule()])
    fake=FakeGmail()
    old=fake.get
    def get(mid,fmt):
        doc=old(mid,fmt)
        if fmt=='metadata':doc['payload']={'headers':[{'name':'Subject','value':'Promo news'}]}
        return doc
    fake.get=get
    assert core.do_sync(cfg,api_override=fake)==0
    assert fake.reads_raw==0 and row_for(cfg,fake.id) is None


def test_rule_edit_revision_rejects_stale(tmp_path,monkeypatch):
    cfg=managed_config(tmp_path,monkeypatch)
    core.init_db(cfg)
    old=x.rule_revision([])
    x.save_rules(cfg,[rule()],expected_revision=old)
    with pytest.raises(ValueError):
        x.save_rules(cfg,[],expected_revision=old)


def test_body_rule_and_cleanup_protection(tmp_path,monkeypatch):
    import dataclasses
    cfg=managed_config(tmp_path,monkeypatch)
    first=FakeGmail(payload=b'From: sender@example.test\r\nSubject: sample\r\n\r\nAutomatic notification')
    assert core.do_sync(cfg,api_override=first)==0
    original=core.Storage(cfg).read_verified(row_for(cfg,first.id))
    x.save_rules(cfg,[rule(field='body',pattern='automatic notification')])
    armed=dataclasses.replace(cfg,cleanup_days=365)
    assert core.do_sync(armed,api_override=first)==0
    assert core.do_sync(armed,api_override=first)==0
    assert first.calls_to_trash==0
    assert core.Storage(cfg).read_verified(row_for(cfg,first.id))==original
    second=FakeGmail(gmail_id='second9876',payload=first.raw)
    second.changes=lambda cursor:({second.id},set(),'1300')
    assert core.do_sync(cfg,api_override=second)==0
    assert second.reads_raw==1 and row_for(cfg,second.id) is None


def test_rule_count_boundary():
    rows=[rule(pattern=f'pattern-{i}') for i in range(128)]
    assert x.MAX_RULES==128 and x.validate_rules(rows)==rows
    with pytest.raises(ValueError):
        x.validate_rules(rows+[rule()])


def test_many_regex_rules_preserve_aggregate_bound(monkeypatch):
    # Fail closed before launching a subprocess with an oversized aggregate.
    def unexpected(*args,**kwargs):pytest.fail('oversized regex input launched')
    monkeypatch.setattr(x.subprocess,'run',unexpected)
    rows=x.validate_rules([rule(operator='regex',pattern=f'pattern-{i}') for i in range(128)])
    with pytest.raises(x.Incomplete):
        x.matching_rules(rows,{'subject':'a'*32768})
