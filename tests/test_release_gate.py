"""Synthetic gate regression cases derived from the approved, non-secret scope.
These are policy tests, not evidence that a release image has passed Trivy.
"""
import copy
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import pytest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'security'))
import release_gate as gate

NOW=datetime(2026,12,2,12,tzinfo=timezone.utc)
REVISION='a'*40
DIGEST='sha256:'+'b'*64
LAYERS=['sha256:'+'c'*64]

@pytest.fixture
def scenario(tmp_path):
    p=gate.read_json(ROOT/'security/approved-risk.json')
    # Synthetic test reports are scoped to this checkout solely in memory.
    # Never persist this scope or treat it as a maintainer release approval.
    p['source_scope']=gate.source_scope(ROOT)
    report=tmp_path
    def write(name,data): (report/name).write_text(json.dumps(data))
    d=NOW.isoformat()
    os={'Class':'os-pkgs','Type':'debian','Target':'synthetic-debian','Packages':[],'Vulnerabilities':[]}
    for n,v in p['inventory']['debian']:
        os['Packages'].append({'Name':n,'Version':v,'InstalledFiles':[]})
    py={'Class':'lang-pkgs','Type':'python-pkg','Target':'Python','Packages':[{'Name':n,'Version':v} for n,v in p['inventory']['python-pkg']]}
    for e in p['exceptions']:
        k=e['key'];os['Vulnerabilities'].append({'VulnerabilityID':k[2],'PkgName':k[3],'InstalledVersion':k[4],'Severity':k[5],'Status':e['vendor_status']})
    conf={'Class':'config','Type':'dockerfile','Target':'synthetic-image','Misconfigurations':[{'ID':'DS-0026','Severity':'LOW'}]}
    meta={'OS':{'Family':'debian','Name':p['os_version']},'ImageID':DIGEST,'DiffIDs':LAYERS,'ImageConfig':{'os':'linux','architecture':'amd64','rootfs':{'diff_ids':LAYERS},'config':{'User':'10001:10001','Labels':{'org.opencontainers.image.source':gate.REPO,'org.opencontainers.image.revision':REVISION,'org.opencontainers.image.version':p['version']}}}}
    write('image.json',{'SchemaVersion':2,'Trivy':{'Version':p['scanner_version']},'CreatedAt':d,'ArtifactType':'container_image','ArtifactID':DIGEST,'Metadata':meta,'Results':[os,py,conf]})
    write('source.json',{'SchemaVersion':2,'Trivy':{'Version':p['scanner_version']},'CreatedAt':d,'ArtifactType':'filesystem','Results':[conf]})
    write('db-metadata.json',{'UpdatedAt':d,'NextUpdate':'2026-12-03T00:00:00Z'})
    write('sbom.cdx.json',{'bomFormat':'CycloneDX','components':[{'name':'synthetic'}]})
    s={k:'00000000' for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')};s.update(Uid='10001 10001 10001 10001',Gid='10001 10001 10001 10001',NoNewPrivs='1',Seccomp='2')
    evidence={'version':p['version'],'uid':[10001]*4,'status':s,'root_read_only':True,'engine_sockets_absent':True,'fstab_active':0,'installer_absent':True,'quic_packages':[],'changeset_exposed':False,'ordinary_query':1,'sqlite_version':p['sqlite_version'],'openssl_version':p['openssl_version'],'urllib3_version':'2.8.0','python_packages':p['inventory']['python-pkg'],'absence':{k:True for k in ('systemd-homed','Archive::Tar','dpkg-source','Net::FTP')}}
    for n in ('app','worker'):write(n+'-evidence.json',evidence)
    service={'read_only':True,'cap_drop':['ALL'],'security_opt':['no-new-privileges:true'],'volumes':[{'type':'volume','target':'/data'},{'type':'volume','target':'/storage/local'}]}
    compose={'services':{'app':dict(service,healthcheck={'test':['CMD','true']}),'worker':service}}
    for n in ('base','image','nfs','local','combined','image-combined'):write('compose-'+n+'.json',compose)
    (report/'debian-packages.txt').write_text('\n'.join(' '.join(x) for x in p['inventory']['debian']))
    (report/'inventory.txt').write_text('Isolated app and worker smoke: PASS\nFull Python and JavaScript regressions: PASS\n')
    (report/'pytest.log').write_text('Synthetic regression fixture')
    (report/'node.log').write_text('Synthetic JS fixture')
    return p,report


def evaluate(scenario,now=NOW):
    p,r=scenario
    return gate.evaluate(p,ROOT,r,REVISION,DIGEST,LAYERS,now)


def change(scenario,name,fn):
    _,r=scenario; f=r/name;d=gate.read_json(f);fn(d);f.write_text(json.dumps(d))


def test_approved_scope(scenario):
    r=evaluate(scenario)
    assert r['status']=='PASS_WITH_SCOPED_EXCEPTIONS'
    assert len(r['decisions'])==62
    assert sum(x['decision']=='not-affected-component-absence' for x in r['decisions'])==5
    assert r['raw_counts']['image:Vulnerabilities:HIGH']==53
    assert r['raw_counts']['image:Vulnerabilities:UNKNOWN']==9


@pytest.mark.parametrize('severity',['HIGH','CRITICAL','UNKNOWN'])
def test_new_blocking(scenario,severity):
    change(scenario,'image.json',lambda d:d['Results'][0]['Vulnerabilities'].append({'VulnerabilityID':'CVE-2099-0001','PkgName':'apt','InstalledVersion':'3.0.4','Severity':severity,'Status':'affected'}))
    with pytest.raises(ValueError,match='Unapproved blocking'):evaluate(scenario)


@pytest.mark.parametrize('field,value',[('FixedVersion','999'),('Severity','MEDIUM'),('InstalledVersion','999'),('PkgPath','different'),('Status','fixed')])
def test_changed_approved_record(scenario,field,value):
    change(scenario,'image.json',lambda d:d['Results'][0]['Vulnerabilities'][0].update({field:value}))
    with pytest.raises(ValueError,match='Reviewed finding changed'):evaluate(scenario)


@pytest.mark.parametrize('name,mutate,reason',[
    ('image.json',lambda d:d['Metadata'].update(ImageID='sha256:'+'d'*64),'identity mismatch'),
    ('image.json',lambda d:d['Results'][1]['Packages'].pop(),'inventory changed'),
    ('image.json',lambda d:d['Results'][0]['Packages'][0]['InstalledFiles'].append('/usr/bin/dpkg-source'),'absent component'),
    ('image.json',lambda d:d['Results'][0]['Vulnerabilities'].append(copy.deepcopy(d['Results'][0]['Vulnerabilities'][0])),'Duplicate blocking'),
    ('source.json',lambda d:d['Results'][0].update(Secrets=[{'Severity':'LOW'}]),'Secret finding'),
    ('source.json',lambda d:d['Results'][0]['Misconfigurations'].append({'Severity':'HIGH','ID':'synthetic'}),'Blocking misconfiguration'),
    ('source.json',lambda d:d.update(Results=[]),'Incomplete'),
    ('app-evidence.json',lambda d:d['status'].update(CapEff='1'),'Unexpected capabilities'),
    ('worker-evidence.json',lambda d:d.update(root_read_only=False),'mount/control drift'),
    ('app-evidence.json',lambda d:d['absence'].update({'Archive::Tar':False}),'Absence evidence'),
    ('compose-base.json',lambda d:d['services']['app'].update(privileged=True),'Unsafe Compose'),
    ('db-metadata.json',lambda d:d.update(UpdatedAt='2026-11-25T00:00:00Z'),'DB missing/stale'),
    ('sbom.cdx.json',lambda d:d.update(components=[]),'SBOM missing'),
])
def test_fail_closed(scenario,name,mutate,reason):
    change(scenario,name,mutate)
    with pytest.raises(ValueError,match=reason):evaluate(scenario)


def test_expiry(scenario):
    with pytest.raises(ValueError,match='expired'):evaluate(scenario,datetime(2027,1,1,tzinfo=timezone.utc))


def test_version_scope(scenario):
    scenario[0]['version']='1.1.3'
    with pytest.raises(ValueError,match='restricted'):evaluate(scenario)


def test_source_scope(scenario):
    scenario[0]['source_scope']['Dockerfile']='0'*64
    with pytest.raises(ValueError,match='source scope changed'):evaluate(scenario)


def test_original_review_does_not_cover_changed_scope(scenario):
    reviewed=gate.read_json(ROOT/'security/approved-risk.json')
    if reviewed['source_scope'] != gate.source_scope(ROOT):
        with pytest.raises(ValueError,match='source scope changed'):
            gate.evaluate(reviewed,ROOT,scenario[1],REVISION,DIGEST,LAYERS,NOW)
    else:
        assert gate.source_scope(ROOT)==reviewed['source_scope']


@pytest.fixture
def exact_scenario(scenario):
    p,r=scenario
    # Synthetic test only: independently construct a one-record reviewed scope.
    p['exceptions']=p['exceptions'][:1]
    p.update(schema=2,version='1.2.0',approval='maintainer-approved-1.2.0',
             approval_reference='synthetic test only',native_review='synthetic test only',
             reviewed_revision=REVISION,reviewed_config_digest=DIGEST,
             reviewed_diff_ids=LAYERS,reviewed_source_tree='e'*40,
             reviewed_manifest_digest=None,cryptography_openssl_version='OpenSSL 4.1.1 1 Dec 2026',
             native_wheels=[{'name':'synthetic','version':'1'}])
    change(scenario,'image.json',lambda d:d['Metadata']['ImageConfig']['config']['Labels'].update({'org.opencontainers.image.version':'1.2.0'}))
    change(scenario,'image.json',lambda d:d['Results'][0].update(Vulnerabilities=d['Results'][0]['Vulnerabilities'][:1]))
    for name in ('app','worker'):
        change(scenario,name+'-evidence.json',lambda d:d.update(version='1.2.0',native_wheels=p['native_wheels'],cryptography_openssl_version=p['cryptography_openssl_version']))
    for name in ('volume','local','nfs','combined'):
        (r/('compose-dockerhub-'+name+'.json')).write_bytes((r/'compose-base.json').read_bytes())
    (r/'identity.json').write_text(json.dumps({'revision':REVISION,'version':'1.2.0',
        'config_digest':DIGEST,'image_id':DIGEST,'diff_ids':LAYERS,
        'source_tree':'e'*40,'source_scope':p['source_scope']}))
    (r/'archive-identity.json').write_text(json.dumps({'engine_image_id':DIGEST,
        'config_digest':DIGEST,'diff_ids':LAYERS,'manifest_digest':None,'index_digests':[]}))
    p['reviewed_findings_sha256']=gate.findings_sha256(gate.read_json(r/'image.json'),gate.read_json(r/'source.json'))
    return scenario


def test_exact_candidate_policy(exact_scenario):
    result=evaluate(exact_scenario)
    assert result['status']=='PASS_WITH_SCOPED_EXCEPTIONS'
    assert len(result['decisions'])==1


@pytest.mark.parametrize('field,value',[
    ('reviewed_config_digest','sha256:'+'f'*64),
    ('reviewed_source_tree','f'*40),
    ('reviewed_revision','f'*40),
    ('reviewed_findings_sha256','f'*64),
    ('approval','maintainer-approved-2026-12-01'),
    ('cryptography_openssl_version','OpenSSL 4.0.3 29 Sep 2026'),
])
def test_exact_candidate_rejects_policy_drift(exact_scenario,field,value):
    exact_scenario[0][field]=value
    with pytest.raises(ValueError):evaluate(exact_scenario)


def test_exact_candidate_rejects_native_drift(exact_scenario):
    change(exact_scenario,'worker-evidence.json',lambda d:d.update(native_wheels=[]))
    with pytest.raises(ValueError,match='Native wheel'):evaluate(exact_scenario)


def test_exact_candidate_rejects_low_finding_drift(exact_scenario):
    change(exact_scenario,'image.json',lambda d:d['Results'][0]['Vulnerabilities'].append(
        {'VulnerabilityID':'CVE-2099-1111','PkgName':'apt','InstalledVersion':'3.0.4','Severity':'LOW','Status':'affected'}))
    with pytest.raises(ValueError,match='Raw finding inventory changed'):evaluate(exact_scenario)


def test_exact_candidate_no_unreviewed_absence(exact_scenario):
    exact_scenario[0]['exceptions'][0]['decision']='proposed-not-affected'
    with pytest.raises(ValueError,match='Invalid new-version exception scope'):evaluate(exact_scenario)



@pytest.fixture
def dr_131_scenario(exact_scenario):
    p,r=exact_scenario
    p.update(version='1.3.1',approval='maintainer-approved-1.3.1',
             backup_review='synthetic only',distribution_review='synthetic only')
    change(exact_scenario,'image.json',lambda d:d['Metadata']['ImageConfig']['config']['Labels'].update({'org.opencontainers.image.version':'1.3.1'}))
    for name in ('app','worker'):
        change(exact_scenario,name+'-evidence.json',lambda d:d.update(version='1.3.1'))
    change(exact_scenario,'identity.json',lambda d:d.update(version='1.3.1'))
    probe=r/'backup-probe.log'
    probe.write_text('PST_DEPENDENCIES_ABSENT\nDR_PROBE_OK accounts=2 messages=4 original_eml=verified protected=verified\n')
    p['backup_probe_sha256']=gate.sha256(probe)
    with (r/'inventory.txt').open('a') as f:f.write('Exact-image portable disaster recovery: PASS\n')
    p['reviewed_findings_sha256']=gate.findings_sha256(gate.read_json(r/'image.json'),gate.read_json(r/'source.json'))
    return exact_scenario


def test_131_requires_and_hashes_dr_evidence(dr_131_scenario):
    result=evaluate(dr_131_scenario)
    assert result['evidence_sha256']['backup-probe.log']==dr_131_scenario[0]['backup_probe_sha256']


@pytest.mark.parametrize('mode',['missing','changed','review','distribution','old_approval','unknown','schema1'])
def test_131_rejects_incomplete_or_unapproved_evidence(dr_131_scenario,mode):
    p,r=dr_131_scenario
    if mode=='missing':(r/'backup-probe.log').unlink()
    elif mode=='changed':
        with (r/'backup-probe.log').open('a') as f:f.write('modified\n')
    elif mode=='review':p.pop('backup_review')
    elif mode=='distribution':p.pop('distribution_review')
    elif mode=='old_approval':p['approval']='maintainer-approved-1.3.0'
    elif mode=='unknown':p.update(version='1.4.0',approval='maintainer-approved-1.4.0')
    else:p.update(schema=1,exceptions=[],approval='no-exceptions')
    with pytest.raises(ValueError):evaluate(dr_131_scenario)


@pytest.mark.parametrize('candidate_version',['1.3.2','1.3.3'])
def test_new_patch_requires_fresh_dr_approval(dr_131_scenario,candidate_version):
    p,r=dr_131_scenario
    p['version']=candidate_version
    with pytest.raises(ValueError):
        evaluate(dr_131_scenario)
    if candidate_version=='1.3.3':
        p['approval']='maintainer-approved-1.3.2'
        with pytest.raises(ValueError):
            evaluate(dr_131_scenario)
    p['approval']='maintainer-approved-'+candidate_version
    change(dr_131_scenario,'image.json',lambda d:d['Metadata']['ImageConfig']['config']['Labels'].update({'org.opencontainers.image.version':candidate_version}))
    for name in ('app','worker'):
        change(dr_131_scenario,name+'-evidence.json',lambda d:d.update(version=candidate_version))
    change(dr_131_scenario,'identity.json',lambda d:d.update(version=candidate_version))
    p['reviewed_findings_sha256']=gate.findings_sha256(gate.read_json(r/'image.json'),gate.read_json(r/'source.json'))
    assert evaluate(dr_131_scenario)['evidence_sha256']['backup-probe.log']==p['backup_probe_sha256']
    (r/'backup-probe.log').unlink()
    with pytest.raises(ValueError):
        evaluate(dr_131_scenario)
