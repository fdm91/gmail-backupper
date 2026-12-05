"""Sanitized diagnostic summary of a new release candidate.

This is evidence collection, not an approval or a replacement for release_gate.
It never writes gate.json, accepts exceptions, or sets a GitHub status.
"""
import json
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

import release_gate as gate
from image_identity import verify_identity_record


def summarize_findings(image, source):
    counts = Counter()
    blocking_vulns = []
    blocking_configs = []
    for scope, report in [('image', image), ('source', source)]:
        gate.require(report['SchemaVersion'] == 2 and isinstance(report['Results'], list)
                     and report['Results'], 'Incomplete Trivy report')
        for result in report['Results']:
            gate.require(not (result.get('Errors') or result.get('Error')), 'Scanner reported an error')
            for field in ('Vulnerabilities', 'Misconfigurations', 'Secrets'):
                findings = result.get(field) or []
                gate.require(isinstance(findings, list), 'Malformed findings')
                for item in findings:
                    severity = item.get('Severity')
                    gate.require(severity in gate.SEVERITIES, 'Invalid finding severity')
                    counts[scope, field, severity] += 1
                    # Never serialize secret values, matches, source lines or provider responses.
                    if severity in gate.BLOCKING and field == 'Vulnerabilities':
                        blocking_vulns.append(dict(scope=scope, type=result.get('Type'),
                            id=item.get('VulnerabilityID'), package=item.get('PkgName'),
                            installed=item.get('InstalledVersion'), fixed=item.get('FixedVersion') or '',
                            severity=severity, vendor_status=item.get('Status')))
                    elif severity in gate.BLOCKING and field == 'Misconfigurations':
                        blocking_configs.append(dict(scope=scope, id=item.get('ID'), severity=severity))
    return {'counts': {':'.join(k): v for k,v in sorted(counts.items())},
            'blocking_vulnerabilities': blocking_vulns, 'blocking_misconfigurations': blocking_configs,
            'secret_count': sum(v for (_,field,_),v in counts.items() if field == 'Secrets')}


def collect(report):
    report = Path(report)
    gate.require(not (report/'gate.json').exists(), 'Collection cannot reuse an existing gate result')
    identity = gate.read_json(report/'identity.json')
    gate.require(identity['version'] in gate.EXACT_RELEASE_VERSIONS, 'Unsupported candidate version')
    image = gate.read_json(report/'image.json')
    source = gate.read_json(report/'source.json')
    meta = image['Metadata']
    cfg = meta['ImageConfig']
    layers = gate.read_json(report/'layers.json')
    digest = identity['config_digest']
    archive = gate.read_json(report/'archive-identity.json')
    verify_identity_record(identity, archive)
    gate.require(digest == meta['ImageID'] == image['ArtifactID']
                 and identity['diff_ids'] == layers == meta['DiffIDs'] == cfg['rootfs']['diff_ids'],
                 'Image identity mismatch')
    labels = cfg['config']['Labels']
    gate.require(image['ArtifactType']=='container_image' and source['ArtifactType']=='filesystem'
                 and cfg['config']['User']=='10001:10001'
                 and (cfg['os'],cfg['architecture'])==('linux','amd64')
                 and labels.get('org.opencontainers.image.source')==gate.REPO
                 and labels.get('org.opencontainers.image.revision')==identity['revision']
                 and labels.get('org.opencontainers.image.version')==identity['version'],
                 'Candidate provenance mismatch')
    db = gate.read_json(report/'db-metadata.json')
    now = datetime.now(timezone.utc)
    gate.require(timedelta(hours=-1) <= now-gate.instant(db['UpdatedAt']) <= timedelta(hours=48),
                 'DB missing/stale or incorrect host time')
    scans = [gate.instant(item['CreatedAt']) for item in (image,source)]
    gate.require(all(timedelta(hours=-1) <= now-stamp <= timedelta(hours=2) for stamp in scans),
                 'Stale or future scan')
    deadline = min(gate.instant(db['NextUpdate']), *(stamp+timedelta(hours=2) for stamp in scans))
    gate.require(deadline > now, 'Evidence freshness expired')
    app = gate.read_json(report/'app-evidence.json')
    worker = gate.read_json(report/'worker-evidence.json')
    gate.require(app['version']==worker['version']==identity['version']
                 and app['native_wheels']==worker['native_wheels']
                 and app['cryptography_openssl_version']==worker['cryptography_openssl_version'],
                 'Runtime or native wheel drift between services')
    sbom = gate.read_json(report/'sbom.cdx.json')
    gate.require(sbom.get('bomFormat')=='CycloneDX' and sbom.get('components'), 'Missing SBOM')
    inv = (report/'inventory.txt').read_text()
    backup_probe_sha256 = None
    if identity['version'] in gate.DR_RELEASE_VERSIONS:
        probe=report/'backup-probe.log'
        gate.require(probe.is_file() and set(probe.read_text().splitlines()) >= {
            'PST_DEPENDENCIES_ABSENT',
            'DR_PROBE_OK accounts=2 messages=4 original_eml=verified protected=verified'},'Missing exact-image backup/restore evidence')
        gate.require('Exact-image portable disaster recovery: PASS' in inv,'Missing DR inventory evidence')
        backup_probe_sha256=gate.sha256(probe)
    gate.require('Isolated app and worker smoke: PASS' in inv
                 and 'Full Python and JavaScript regressions: PASS' in inv, 'Missing test completion evidence')
    gate.require((report/'pytest.log').stat().st_size>0 and (report/'node.log').stat().st_size>0,
                 'Missing regression logs')
    return {'status':'COLLECTED_NOT_APPROVED','version':identity['version'],
            'revision':identity['revision'],'source_tree':identity['source_tree'],
            'candidate_tag':identity['candidate_tag'],'image_id':identity['image_id'],
            'backup_probe_sha256':backup_probe_sha256,
            'config_digest':digest,'manifest_digest':archive['manifest_digest'],
            'scan_fresh_until_utc':deadline.isoformat(),
            'scanner_version':image['Trivy']['Version'],
            'findings_sha256':gate.findings_sha256(image,source),
            'os':meta['OS'],'python_ssl':app['openssl_version'],
            'cryptography_openssl':app['cryptography_openssl_version'],
            'native_wheels':[{'name':item['name'],'version':item['version']} for item in app['native_wheels']],
            **summarize_findings(image,source),
            'note':'Fresh evidence only. No risk acceptance, release gate success or native-linkage/legal certification.'}


if __name__ == '__main__':
    report = Path(sys.argv[1])
    summary = collect(report)
    raw = json.dumps(summary, indent=2, sort_keys=True)+'\n'
    (report/'candidate-summary.json').write_text(raw)
    print(raw,end='')
