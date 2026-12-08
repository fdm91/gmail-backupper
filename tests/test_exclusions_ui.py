"""Rendered exclusion rules, localization, and account-scoped preview regressions."""
import contextlib
import re
from html.parser import HTMLParser

import pytest
from gmail_archive import core, exclusions, i18n
from gmail_archive.accounts import account_config
from test_accounts_live import instance, add_account
from test_portable import csrf


class Options(HTMLParser):
    def __init__(self, source):
        super().__init__()
        self.options={}
        self.select=None
        self.option=None
        self.feed(source)
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag=='select':
            self.select=attrs.get('name')
        elif tag=='option' and self.select:
            self.option=attrs.get('value')
            self.options.setdefault(self.select,{})[self.option]=''
    def handle_endtag(self,tag):
        if tag=='option':self.option=None
        elif tag=='select':self.select=None
    def handle_data(self,data):
        if self.select and self.option is not None:
            self.options[self.select][self.option]+=data


@pytest.mark.parametrize('lang',i18n.LANGUAGES)
def test_rendered_dropdowns(instance,lang):
    client,path,root,exchanged=instance
    page=client.get('/exclusions?lang='+lang)
    opts=Options(page.text).options
    expected={'field':{'sender':'Mittente','subject':'Oggetto','body':'Corpo'},
              'operator':dict(zip(exclusions.OPERATORS,('Inizia con','Finisce con','Contiene','È uguale a','Pattern wildcard','Espressione regolare')))}
    for name,rows in expected.items():
        assert opts[name]=={value:i18n.CATALOG[key][lang] for value,key in rows.items()}
    settings=Options(client.get('/settings?lang='+lang).text).options
    for name,rows in {
        'storage_kind':{'local':'Locale','nfs':'NFS (volume montato)','sftp':None,'s3':'S3 / compatibile S3'},
        'storage_auth':{'password':'Password','key':'Chiave privata'},
        'schedule_mode':dict(zip(('realtime','hourly','daily','weekly','monthly'),('Quasi in tempo reale (ogni minuto)','Oraria','Giornaliera','Settimanale','Mensile'))),
        'schedule_weekday':dict(zip(map(str,range(7)),('Lunedì','Martedì','Mercoledì','Giovedì','Venerdì','Sabato','Domenica')))
    }.items():
        assert settings[name]=={value:i18n.CATALOG[key][lang] if key else 'SFTP' for value,key in rows.items()}


def state(cfg):
    with contextlib.closing(core.connection(cfg)) as db:
        return (list(map(tuple,db.execute('SELECT key,value FROM state ORDER BY key'))),
                db.execute('SELECT count(*) FROM requests').fetchone()[0])


def token_for(page):
    return re.search(r'<form id="exclusion-add-form".*?name="token" value="([^"]+)"',page.text,re.S).group(1)


def revision_for(page):
    return re.search(r'<form id="exclusion-add-form".*?name="revision" value="([^"]+)"',page.text,re.S).group(1)


def test_preview_preserves_draft_and_never_mutates(instance):
    client,path,root,exchanged=instance
    cfg=account_config(path)
    page=client.get('/exclusions?lang=en')
    assert "script-src 'self'" in page.headers['content-security-policy']
    assert "'unsafe-inline'" not in page.headers['content-security-policy']
    before=state(cfg)
    draft={'action':'preview','token':token_for(page),'field':'subject','operator':'contains',
           'pattern':'Promo <tag>','sample':'Promo <tag> text','case_sensitive':'1'}
    for data,expected in [(draft,'match'),({**draft,'sample':'promo <tag> text'},'no-match'),
                          ({**draft,'operator':'regex','pattern':'['},'error'),
                          ({**draft,'sample':'x'*16385},'error')]:
        result=client.post('/exclusions',data=data,headers={'Accept':'application/json'})
        assert result.status_code==200 and result.json()=={'outcome':expected}
        assert result.headers['cache-control']=='no-store'
        assert state(cfg)==before
    html=client.post('/exclusions',data=draft)
    assert 'value="Promo &lt;tag&gt;"' in html.text and 'Promo &lt;tag&gt; text</textarea>' in html.text
    assert re.search(r'id="exclusion-preview-result".*?data-outcome="match"\s+open',html.text,re.S)
    assert 'The rule matches the sample text.' in html.text
    invalid=client.post('/exclusions',data={**draft,'operator':'regex','pattern':'['})
    assert 'value="["' in invalid.text and 'data-outcome="error" open' in invalid.text
    assert state(cfg)==before
    assert client.post('/exclusions',data={**draft,'token':'bad'},headers={'Accept':'application/json'}).status_code==403


def test_compact_list_limit_and_high_index_actions(instance):
    client,path,root,exchanged=instance
    cfg=account_config(path)
    rows=[dict(field='sender',operator='equals',pattern=f'example-{i}@example.test',
               case_sensitive=False,enabled=i%2==0) for i in range(128)]
    exclusions.save_rules(cfg,rows)
    page=client.get('/exclusions?lang=en')
    assert page.text.count('<article class="exclusion-row')==128
    assert page.text.count('name="pattern"')==2 # only add and shared edit
    assert '128 / 128' in page.text and 'exclusion-inactive' in page.text
    assert 'exclusion-actions' in page.text and 'setup-check exclusion-case' in page.text
    token=token_for(page); revision=revision_for(page)
    payload={'token':token,'revision':revision,'index':'127','field':'body','operator':'contains','pattern':'last'}
    before=state(cfg)
    edit=client.get('/exclusions?edit=127')
    remove=client.get('/exclusions?remove=127')
    assert re.search(r'id="exclusion-edit-dialog"[^>]*\bopen\b',edit.text)
    assert re.search(r'id="exclusion-remove-dialog"[^>]*\bopen\b',remove.text)
    assert state(cfg)==before
    for bad in ('128','999','-1','0127'):
        assert client.post('/exclusions',data={**payload,'action':'delete','index':bad}).status_code==200
        assert state(cfg)==before
    assert client.post('/exclusions',data={**payload,'action':'add'}).status_code==200
    assert state(cfg)==before
    response=client.post('/exclusions',data={**payload,'action':'edit'},follow_redirects=False)
    assert response.status_code==303
    with contextlib.closing(core.connection(cfg)) as db:
        updated=exclusions.read_rules(db)
    assert updated[-1]['pattern']=='last' and len(updated)==128 and not updated[-1]['enabled']
    assert client.post('/exclusions',data={**payload,'action':'delete'}).status_code==200 # stale
    payload['revision']=exclusions.rule_revision(updated)
    assert client.post('/exclusions',data={**payload,'action':'toggle'},follow_redirects=False).status_code==303
    with contextlib.closing(core.connection(cfg)) as db:
        updated=exclusions.read_rules(db)
    assert updated[-1]['enabled']
    payload['revision']=exclusions.rule_revision(updated)
    assert client.post('/exclusions',data={**payload,'action':'delete'},follow_redirects=False).status_code==303
    with contextlib.closing(core.connection(cfg)) as db:
        assert exclusions.read_rules(db)==rows[:-1]


def test_preview_secondary_account_scope(instance):
    client,path,root,exchanged=instance
    key=add_account(client,path)
    primary=account_config(path); secondary=account_config(path,key)
    main=client.get('/exclusions'); endpoint='/a/'+key+'/exclusions'
    other=client.get(endpoint)
    before=(state(primary),state(secondary))
    data={'action':'preview','field':'body','operator':'contains','pattern':'hello','sample':'hello world','token':token_for(main)}
    assert client.post(endpoint,data=data,headers={'Accept':'application/json'}).status_code==403
    data['token']=token_for(other)
    result=client.post(endpoint,data=data,headers={'Accept':'application/json'})
    assert result.json()=={'outcome':'match'}
    assert (state(primary),state(secondary))==before
