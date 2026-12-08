"""Fail-closed review of raw Trivy reports; never pass ignore/VEX filters to Trivy.
Trusted maintainer/build-host workflow, not a substitute for branch protection.
"""
import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import re
import sys

REPO = 'https://github.com/fdm91github/gmail-backupper'
SEVERITIES = {'UNKNOWN','LOW','MEDIUM','HIGH','CRITICAL'}
BLOCKING = {'UNKNOWN','HIGH','CRITICAL'}
PREFIXES = ('gmail_archive/', 'templates/', 'static/', 'tests/', 'security/')
SCOPE_FILES = {'.dockerignore','Dockerfile','requirements.txt','LanguagePolicy.md','requirements-dev.txt','requirements-runtime.lock','requirements-runtime-linux-amd64.lock',
               'compose.yaml','compose.portainer.yaml','compose.local.yaml','compose.nfs.yaml',
               'compose.dockerhub.yaml','compose.dockerhub.local.yaml','compose.dockerhub.nfs.yaml','compose.dockerhub.local-nfs.yaml'}
# Policy includes runtime, test and audit sources, excluding the policy itself.
SCOPE_EXCLUDED = {'security/approved-risk.json'}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read_json(p):
    return json.loads(Path(p).read_text(encoding='utf-8'))


def instant(s):
    v = datetime.fromisoformat(s.replace('Z','+00:00'))
    require(v.tzinfo is not None, 'Timestamp has no timezone')
    return v


def normalized_name(s):
    return re.sub(r'[-_.]+','-',s).lower()


def sha256(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def source_scope(root):
    root = Path(root)
    out = {}
    for path in root.rglob('*'):
        name = path.relative_to(root).as_posix()
        if any(s in ('__pycache__','.pytest_cache') for s in path.relative_to(root).parts):
            continue
        if path.is_file() and (name in SCOPE_FILES or name.startswith(PREFIXES)) and name not in SCOPE_EXCLUDED:
            require(not path.is_symlink(), 'Unexpected symlink in reviewed source scope')
            out[name] = sha256(path)
    return out


def package_version(p):
    return (str(p['Epoch'])+':' if p.get('Epoch') else '') + p['Version'] + ('-'+p['Release'] if p.get('Release') else '')


def inventory(results):
    out = {'debian': [], 'python-pkg': []}
    for r in results:
        typ = r.get('Type')
        if typ not in out:
            continue
        expected_class = 'os-pkgs' if typ == 'debian' else 'lang-pkgs'
        require(r.get('Class') == expected_class and isinstance(r.get('Packages'), list), 'Missing installed-package inventory')
        for p in r['Packages']:
            name = p['Name'] if typ == 'debian' else normalized_name(p['Name'])
            out[typ].append([name,package_version(p)])
    for k in out:
        require(bool(out[k]) and len({tuple(x) for x in out[k]})==len(out[k]), 'Missing or duplicate '+k+' package inventory')
        out[k].sort()
    return out


def finding_key(r, f):
    return (r.get('Class'), r.get('Type'), f.get('VulnerabilityID'), f.get('PkgName'), f.get('InstalledVersion'), f.get('Severity'), f.get('PkgPath') or '')


def findings_sha256(image, source):
    """Fingerprint all scanner finding identities, without including secret values."""
    records=[]
    for scope,report in [('image',image),('source',source)]:
        for result in report['Results']:
            prefix=[scope,result.get('Class'),result.get('Type'),result.get('Target')]
            for field in ('Vulnerabilities','Misconfigurations','Secrets'):
                for finding in result.get(field) or []:
                    fields=['VulnerabilityID','PkgName','InstalledVersion','Severity','FixedVersion','Status','PkgPath'] if field=='Vulnerabilities' else ['ID','Severity','Status']
                    records.append(json.dumps(prefix+[field]+[finding.get(k) or '' for k in fields],
                                              sort_keys=True,separators=(',',':'),ensure_ascii=False))
    return hashlib.sha256(json.dumps(sorted(records),separators=(',',':')).encode()).hexdigest()


ABSENCE_PAIRS = {('CVE-2026-91094','dpkg'),('CVE-2026-16742','libsystemd0'),
                 ('CVE-2026-16742','libudev1'),('CVE-2026-9538','perl-base'),
                 ('CVE-2026-40558','perl-base')}


EXACT_RELEASE_VERSIONS = frozenset(('1.2.0','1.3.0','1.3.1','1.3.2','1.3.3'))
DR_RELEASE_VERSIONS = frozenset(('1.3.0','1.3.1','1.3.2','1.3.3'))


def exact_candidate_policy(policy, report, revision, digest, layers):
    from image_identity import verify_identity_record
    require(policy['version'] in EXACT_RELEASE_VERSIONS and policy['approval']=='maintainer-approved-'+policy['version'],
            'Explicit version-specific maintainer approval required')
    require(isinstance(policy.get('approval_reference'),str) and policy['approval_reference'].strip(),
            'Missing maintainer approval reference')
    require(isinstance(policy.get('conditions'),list) and policy['conditions']
            and all(isinstance(s,str) and s.strip() for s in policy['conditions']), 'Missing review conditions')
    require(isinstance(policy.get('native_review'),str) and policy['native_review'].strip(),
            'Missing separate native dependency review')
    start=instant(policy['valid_from']); end=instant(policy['expires_at'])
    require(timedelta(0)<end-start<=timedelta(days=30), 'Invalid exception validity window')
    identity=read_json(report/'identity.json')
    archive=read_json(report/'archive-identity.json')
    verify_identity_record(identity,archive)
    require(identity['revision']==revision==policy['reviewed_revision']
            and identity['version']==policy['version']
            and identity['config_digest']==digest==policy['reviewed_config_digest']
            and identity['diff_ids']==layers==policy['reviewed_diff_ids']
            and identity['source_tree']==policy['reviewed_source_tree']
            and identity['source_scope']==policy['source_scope']
            and archive['manifest_digest']==policy['reviewed_manifest_digest'],
            'Exact reviewed candidate identity mismatch')
    require(re.fullmatch(r'[0-9a-f]{40}',identity['source_tree']), 'Invalid reviewed source tree')
    require(isinstance(policy.get('native_wheels'),list) and policy['native_wheels'],
            'Missing reviewed native inventory')
    require(isinstance(policy.get('cryptography_openssl_version'),str)
            and re.fullmatch(r'OpenSSL 4\.1\.[0-9]+ .+',policy['cryptography_openssl_version'])
            and int(policy['cryptography_openssl_version'].split()[1].split('.')[2])>=1,
            'Patched cryptography OpenSSL runtime not established')


def evidence_ok(e, policy):
    require(e['version'] == policy['version'], 'Runtime version mismatch')
    require(e['uid'] == [10001]*4, 'Runtime UID/GID drift')
    s=e['status']
    require(all(s[k].split()==['10001']*4 for k in ('Uid','Gid')), 'Saved runtime UID/GID drift')
    require(all(int(s[k],16)==0 for k in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb')), 'Unexpected capabilities')
    require(s['NoNewPrivs']=='1' and s['Seccomp']=='2', 'Isolation controls missing')
    require(e['root_read_only'] is True and e['engine_sockets_absent'] is True and e['fstab_active']==0, 'Runtime mount/control drift')
    require(e['installer_absent'] is True and not e['quic_packages'], 'Installer or QUIC runtime drift')
    require(e['changeset_exposed'] is False and e['ordinary_query']==1, 'SQLite API/test drift')
    require(e['sqlite_version']==policy['sqlite_version'] and e['openssl_version']==policy['openssl_version'] and e['urllib3_version']=='2.8.0','Runtime library version drift')
    require(sorted([normalized_name(n),v] for n,v in e['python_packages'])==policy['inventory']['python-pkg'], 'Actual Python inventory differs from reviewed inventory')
    if policy['schema']==2:
        require(e['cryptography_openssl_version']==policy['cryptography_openssl_version'] and e['native_wheels']==policy['native_wheels'], 'Native wheel inventory or OpenSSL runtime changed')
    # Do not mark the compiled SQLite features absent. The risk is explicitly accepted.
    require(set(e['absence'])=={'systemd-homed','Archive::Tar','dpkg-source','Net::FTP'} and all(v is True for v in e['absence'].values()), 'Absence evidence incomplete')


def compose_ok(c):
    services=c['services']
    require(set(services)=={'app','worker'}, 'Unexpected Compose services')
    for name,s in services.items():
        require(s.get('read_only') is True and not s.get('privileged'), 'Unsafe Compose root/privilege: '+name)
        require(set(s.get('cap_drop',[]))=={'ALL'} and not s.get('cap_add'), 'Unsafe Compose capabilities: '+name)
        require(any(x in ('no-new-privileges:true','no-new-privileges=true','no-new-privileges') for x in s.get('security_opt',[])), 'NoNewPrivs missing: '+name)
        require(all(x in ('no-new-privileges:true','no-new-privileges=true','no-new-privileges') for x in s.get('security_opt',[])), 'Unexpected security override: '+name)
        require(not any(s.get(k) for k in ('pid','ipc','network_mode','devices','device_cgroup_rules','volumes_from','userns_mode','uts','user')), 'Unexpected namespace, device or user override: '+name)
        mounts=s.get('volumes',[])
        targets={v['target'] for v in mounts}
        require({'/data','/storage/local'}<=targets<={'/data','/storage/local','/storage/nfs'} and len(targets)==len(mounts), 'Unexpected mount target: '+name)
        require(all(v.get('type') in ('volume','bind') and (v['target']=='/storage/local' or v.get('type')=='volume') for v in mounts), 'Unexpected mount type: '+name)
        require(not s.get('post_start') and not s.get('pre_stop'), 'Unexpected lifecycle hooks: '+name)
    require('healthcheck' in services['app'], 'Compose app healthcheck missing')


def evaluate(policy, root, report, revision, digest, layers, now=None):
    now=now or datetime.now(timezone.utc)
    report=Path(report)
    require(policy['schema'] in (1,2), 'Unknown policy schema')
    if policy['schema']==1:
        require(policy['version']=='1.1.2', 'Schema 1 is restricted to historical 1.1.2')
        if policy['exceptions']:
            require(policy['version']=='1.1.2' and policy['approval']=='maintainer-approved-2026-12-01', 'Exceptions are restricted to reviewed 1.1.2')
        else:
            require(policy['approval']=='no-exceptions','Unknown approval')
    else:
        exact_candidate_policy(policy,report,revision,digest,layers)
    require(instant(policy['valid_from']) <= now < instant(policy['expires_at']), 'Risk acceptance has expired or is not effective')
    require(re.fullmatch(r'[0-9a-f]{40}',revision) and re.fullmatch(r'sha256:[0-9a-f]{64}',digest), 'Invalid release identity')
    require(source_scope(root)==policy['source_scope'], 'Reviewed runtime/test/validation source scope changed')
    db=read_json(report/'db-metadata.json')
    require(timedelta(hours=-1)<=now-instant(db['UpdatedAt'])<=timedelta(hours=48), 'DB missing/stale or incorrect host time')
    require(instant(db['NextUpdate'])>=now, 'Vulnerability DB next-update deadline passed')
    data=read_json(report/'image.json'); source=read_json(report/'source.json')
    for d in (data,source):
        require(d['SchemaVersion']==2 and d['Trivy']['Version']==policy['scanner_version'] and isinstance(d['Results'],list) and d['Results'], 'Incomplete/unsupported raw scan report')
        require(timedelta(hours=-1)<=now-instant(d['CreatedAt'])<=timedelta(hours=2), 'Stale or future scan')
    meta=data['Metadata']; cfg=meta['ImageConfig']; labels=cfg['config']['Labels']
    require(source['ArtifactType']=='filesystem','Wrong source artifact type')
    require(data['ArtifactType']=='container_image' and meta['ImageID']==digest and data['ArtifactID']==digest and meta['DiffIDs']==layers and cfg['rootfs']['diff_ids']==layers, 'Image config/layer identity mismatch')
    require(cfg['os']=='linux' and cfg['architecture']=='amd64' and cfg['config']['User']=='10001:10001', 'Image platform/user mismatch')
    require(labels.get('org.opencontainers.image.source')==REPO and labels.get('org.opencontainers.image.revision')==revision and labels.get('org.opencontainers.image.version')==policy['version'], 'Image provenance mismatch')
    require(meta['OS']=={'Family':'debian','Name':policy['os_version']}, 'Operating system changed')
    require(inventory(data['Results'])==policy['inventory'], 'OS/Python package inventory changed; new review required')
    require(sorted(x.split() for x in (report/'debian-packages.txt').read_text().splitlines() if x.strip())==policy['inventory']['debian'], 'Actual Debian package inventory differs from reviewed inventory')
    inv=(report/'inventory.txt').read_text()
    require('Isolated app and worker smoke: PASS' in inv and 'Full Python and JavaScript regressions: PASS' in inv, 'Missing regression/smoke completion evidence')
    require((report/'pytest.log').stat().st_size>0 and (report/'node.log').stat().st_size>0, 'Regression logs missing')
    require(any(r.get('Type')=='dockerfile' and r.get('Class')=='config' for r in data['Results']), 'Image configuration scan missing')
    require(any(r.get('Type')=='dockerfile' and r.get('Class')=='config' for r in source['Results']), 'Source Dockerfile scan missing')
    sbom=read_json(report/'sbom.cdx.json')
    require(sbom.get('bomFormat')=='CycloneDX' and isinstance(sbom.get('components'),list) and sbom['components'], 'SBOM missing/invalid')
    for service in ('app','worker'):
        evidence_ok(read_json(report/(service+'-evidence.json')),policy)
    if policy['version'] in DR_RELEASE_VERSIONS:
        require(policy['schema']==2,'Backup/restore requires exact reviewed candidate policy')
        probe=report/'backup-probe.log'
        require(probe.is_file() and set(probe.read_text().splitlines()) >= {
            'PST_DEPENDENCIES_ABSENT',
            'DR_PROBE_OK accounts=2 messages=4 original_eml=verified protected=verified'},
            'Missing exact-image portable backup/restore evidence')
        require(policy.get('backup_probe_sha256')==sha256(probe),'Backup/restore evidence changed')
        require(isinstance(policy.get('backup_review'),str) and bool(policy['backup_review'].strip()),
                'Explicit backup/restore review required')
        require(isinstance(policy.get('distribution_review'),str) and bool(policy['distribution_review'].strip()),
                'New legal/source/notice review required')
        require('Exact-image portable disaster recovery: PASS' in inv,'Backup/restore smoke not recorded')
    configs=sorted(report.glob('compose-*.json'))
    expected_configs={'compose-base.json','compose-image.json','compose-nfs.json','compose-local.json','compose-combined.json','compose-image-combined.json'}
    if tuple(map(int,policy['version'].split('.'))) >= (1,2,0):
        expected_configs.update({'compose-dockerhub-volume.json','compose-dockerhub-local.json','compose-dockerhub-nfs.json','compose-dockerhub-combined.json'})
    require({p.name for p in configs}==expected_configs, 'Missing Compose variants')
    for p in configs: compose_ok(read_json(p))
    entries={tuple(e['key']):e for e in policy['exceptions']}
    require(len(entries)==len(policy['exceptions']), 'Duplicate exception scope')
    if policy['schema']==1:
        require(not entries or Counter(e['decision'] for e in entries.values())=={'accepted-residual':57,'proposed-not-affected':5}, 'Invalid exception scope')
    else:
        require(all(len(k)==7 and k[0]=='os-pkgs' and k[1]=='debian'
                    and k[5] in {'HIGH','UNKNOWN'} and not k[6]
                    and e['decision'] in ('accepted-residual','proposed-not-affected')
                    and isinstance(e.get('reason'),str) and e['reason'].strip()
                    and (e['decision']!='proposed-not-affected' or (k[2],k[3]) in ABSENCE_PAIRS)
                    for k,e in entries.items()), 'Invalid new-version exception scope')
    reviewed_pairs={(k[2],k[3]) for k in entries}
    counts=Counter(); decisions=[]; seen=set()
    # Cross-check package-file inventory as well as runtime probes before a not-affected decision.
    patterns={'systemd-homed':r'(?:^|/)systemd-homed$', 'dpkg-source':r'(?:^|/)(?:dpkg-source$|Dpkg/Source(?:\.pm|/|$))', 'Archive::Tar':r'(?:^|/)Archive/Tar\.pm$', 'Net::FTP':r'(?:^|/)Net/FTP\.pm$'}
    for r in data['Results']:
        if r.get('Type')=='debian':
            for p in r['Packages']:
                require(isinstance(p.get('InstalledFiles'),list), 'Debian installed-file inventory missing')
                require(not any(re.search(pat, f) for pat in patterns.values() for f in p['InstalledFiles']), 'Previously absent component appears in package file inventory')
    for scope,d in [('image',data),('source',source)]:
        for r in d['Results']:
            require(not (r.get('Errors') or r.get('Error')), 'Scanner reported an error')
            for field in ('Vulnerabilities','Misconfigurations','Secrets'):
                fs=r.get(field) or []
                require(isinstance(fs,list),'Malformed findings list')
                for f in fs:
                    sev=f.get('Severity')
                    require(sev in SEVERITIES,'Missing/invalid finding severity')
                    counts[scope,field,sev]+=1
                    require(field!='Secrets','Secret finding (redacted)')
                    if field=='Vulnerabilities':
                        key=finding_key(r,f)
                        require(all(isinstance(x,str) and x for x in key[:6]), 'Invalid vulnerability identity')
                        # Reviewed identities cannot change severity, version, path or fix availability.
                        if scope=='image' and (key[2],key[3]) in reviewed_pairs:
                            require(key in entries and not f.get('FixedVersion') and f.get('Status')==entries[key]['vendor_status'], 'Reviewed finding changed or fix available: '+str(key[2:6]))
                        if sev not in BLOCKING: continue
                        require(scope=='image' and sev!='CRITICAL' and key in entries and not f.get('FixedVersion') and f.get('Status')==entries[key]['vendor_status'], 'Unapproved blocking finding: '+str(key[2:6]))
                        require(key not in seen,'Duplicate blocking finding')
                        seen.add(key)
                        e=entries[key]
                        decisions.append({'key':list(key),'decision':'not-affected-component-absence' if e['decision']=='proposed-not-affected' else 'accepted-residual','reason':e['reason']})
                    else:
                        require(sev not in BLOCKING, 'Blocking misconfiguration: '+str(f.get('ID')))
    if policy['schema']==2:
        require(seen==set(entries), 'Reviewed blocking inventory changed')
        require(findings_sha256(data,source)==policy['reviewed_findings_sha256'],
                'Raw finding inventory changed; new review required')
    # A missing approved record can indicate an updated DB; never add an exclusion for a missing finding.
    return {'status':'PASS_WITH_SCOPED_EXCEPTIONS' if decisions else 'PASS', 'version':policy['version'], 'revision':revision,
            'config_digest':digest,'checked_at':now.isoformat(),'expires_at':policy['expires_at'],
            'raw_counts':{':'.join(k):v for k,v in sorted(counts.items())},'decisions':decisions,
            'note':'Exceptions are not fixes. Conditional decisions require the documented runtime profile. No host-runtime assurance.',
            'evidence_sha256':{p.name:sha256(p) for p in [report/'image.json',report/'source.json',report/'db-metadata.json',report/'sbom.cdx.json',report/'app-evidence.json',report/'worker-evidence.json',report/'debian-packages.txt',report/'inventory.txt',report/'pytest.log',report/'node.log',*([report/'backup-probe.log'] if policy['version'] in DR_RELEASE_VERSIONS else []),*configs]}}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source',required=True,type=Path);p.add_argument('--report',required=True,type=Path)
    p.add_argument('--revision',required=True);p.add_argument('--config-digest',required=True);p.add_argument('--layers',required=True,type=Path)
    p.add_argument('--policy',type=Path,help='External, separately approved exact-candidate policy (schema 2 only)')
    a=p.parse_args(); out=a.report/'gate.json'
    # Never leave a stale PASS after a failed rerun.
    out.unlink(missing_ok=True)
    try:
        policy_path=a.policy or (a.source/'security/approved-risk.json')
        policy=read_json(policy_path)
        require(policy['schema']==(2 if a.policy else 1),'Incorrect policy source or schema')
        result=evaluate(policy,a.source,a.report,a.revision,a.config_digest,read_json(a.layers))
        result['policy_sha256']=sha256(policy_path)
        if policy['schema']==2:
            result['reviewed_source_tree']=policy['reviewed_source_tree']
            result['reviewed_manifest_digest']=policy['reviewed_manifest_digest']
            result['reviewed_findings_sha256']=policy['reviewed_findings_sha256']
            result['evidence_sha256'].update({name:sha256(a.report/name) for name in ('identity.json','archive-identity.json')})
        out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
        print(result['status'], 'record dispositions:',dict(Counter(x['decision'] for x in result['decisions'])))
        print('Raw findings:',json.dumps(result['raw_counts'],sort_keys=True))
        print('Valid until:',result['expires_at'])
    except (ValueError,TypeError,KeyError,OSError,AttributeError) as exc:
        print('SECURITY GATE BLOCKED:',str(exc),file=sys.stderr)
        return 1
    return 0

if __name__=='__main__':
    sys.exit(main())
