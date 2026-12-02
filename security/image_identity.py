"""Verify Docker archive identity for classic and containerd image stores.

The engine's local ID may be a configuration digest or an OCI descriptor
digest. An OCI descriptor is accepted only when the saved index links it to
the same single-platform config and ordered layers used by Trivy.
"""
import hashlib
import json
from pathlib import Path
import re
import sys
import tarfile

DIGEST = re.compile(r'sha256:[a-f0-9]{64}')
INDEX_TYPES = {'application/vnd.oci.image.index.v1+json',
               'application/vnd.docker.distribution.manifest.list.v2+json'}
MANIFEST_TYPES = {'application/vnd.oci.image.manifest.v1+json',
                  'application/vnd.docker.distribution.manifest.v2+json'}
CONFIG_TYPES = {'application/vnd.oci.image.config.v1+json',
                'application/vnd.docker.container.image.v1+json'}
REPO = 'https://github.com/fdm91github/gmail-backupper'


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return 'sha256:' + hashlib.sha256(raw).hexdigest()


def blob_path(digest):
    need(isinstance(digest, str) and DIGEST.fullmatch(digest),
         'Invalid OCI descriptor digest')
    return 'blobs/sha256/' + digest[7:]


def verify_saved_image(archive, revision, version, platform, expected_layers, engine_id):
    need(isinstance(engine_id, str) and DIGEST.fullmatch(engine_id), 'Invalid engine image ID')
    with tarfile.open(archive, mode='r:*') as tar:
        def read(name):
            entry = tar.getmember(name)
            need(entry.isfile() and 0 < entry.size <= 16*1024*1024,
                 'Invalid image archive metadata member')
            with tar.extractfile(entry) as stream:
                return stream.read()

        def descriptor(desc):
            raw = read(blob_path(desc['digest']))
            need(type(desc['size']) is int and desc['size'] == len(raw)
                 and sha(raw) == desc['digest'], 'OCI descriptor hash or size mismatch')
            return raw

        manifests = json.loads(read('manifest.json'))
        need(isinstance(manifests, list) and len(manifests)==1,
             'Expected exactly one image in Docker save archive')
        saved = manifests[0]
        raw = read(saved['Config'])
        cfg = json.loads(raw)
        digest = sha(raw)
        rootfs = cfg.get('rootfs') or {}
        layers = rootfs.get('diff_ids') or []
        need(rootfs.get('type')=='layers' and isinstance(layers,list) and layers
             and len(layers)==len(saved.get('Layers') or [])
             and all(isinstance(v,str) and DIGEST.fullmatch(v) for v in layers),
             'Image archive layer metadata invalid')
        config = cfg.get('config') or {}
        labels = config.get('Labels') or {}
        need(config.get('User')=='10001:10001'
             and cfg.get('os','')+'/'+cfg.get('architecture','')==platform,
             'Image archive user/platform mismatch')
        expected = {'org.opencontainers.image.source':REPO,
                    'org.opencontainers.image.revision':revision,
                    'org.opencontainers.image.version':version}
        need(all(labels.get(k)==v for k,v in expected.items()),
             'Image archive provenance labels mismatch')
        need(layers==expected_layers, 'Image archive rootfs differs from Docker inspect')

        manifest_digest = None
        index_digests = []
        if engine_id != digest:
            # The containerd ID must be reachable through the exported OCI graph.
            # Do not accept an unrelated blob, an unverified digest, or another
            # platform just because the engine uses a different ID convention.
            index_raw = read('index.json')
            index = json.loads(index_raw)
            index_digests.append(sha(index_raw))
            for _ in range(5):
                entries = index.get('manifests')
                need(index.get('schemaVersion')==2 and isinstance(entries,list) and entries,
                     'Invalid OCI image index')
                first = entries[0]
                need(all((v.get('digest'),v.get('size'),v.get('mediaType')) ==
                         (first.get('digest'),first.get('size'),first.get('mediaType')) for v in entries),
                     'Archive contains more than one distinct OCI image')
                for item in entries:
                    if item.get('platform'):
                        p = item['platform']
                        need(p.get('os','')+'/'+p.get('architecture','')==platform,
                             'OCI descriptor platform mismatch')
                child_raw = descriptor(first)
                child = json.loads(child_raw)
                kind = first.get('mediaType')
                if kind in INDEX_TYPES:
                    need(first['digest'] not in index_digests, 'Cyclic OCI index')
                    index_digests.append(first['digest'])
                    index = child
                    continue
                need(kind in MANIFEST_TYPES and child.get('schemaVersion')==2,
                     'Unsupported OCI image manifest')
                manifest_digest = first['digest']
                target = child.get('config') or {}
                need(target.get('mediaType') in CONFIG_TYPES and target.get('digest')==digest
                     and descriptor(target)==raw, 'OCI manifest config differs from Docker save config')
                oci_layers = child.get('layers')
                need(isinstance(oci_layers,list) and len(oci_layers)==len(layers)
                     and [blob_path(item['digest']) for item in oci_layers]==saved['Layers'],
                     'OCI manifest layers differ from Docker save layers')
                for item in oci_layers:
                    entry = tar.getmember(blob_path(item['digest']))
                    need(entry.isfile() and type(item['size']) is int
                         and entry.size==item['size'], 'OCI layer size mismatch')
                break
            else:
                raise ValueError('OCI index nesting limit exceeded')
            need(engine_id in [manifest_digest, *index_digests],
                 'Engine image ID does not identify the saved OCI graph')
        return {'engine_image_id':engine_id,'config_digest':digest,
                'manifest_digest':manifest_digest,'index_digests':index_digests,
                'diff_ids':layers}


def verify_identity_record(identity, archive):
    # This record is produced locally by verify_saved_image, not accepted
    # directly from registry text or from a user-supplied digest.
    need(identity['image_id']==archive['engine_image_id']
         and identity['config_digest']==archive['config_digest']
         and identity['diff_ids']==archive['diff_ids'], 'Saved image identity record mismatch')
    engine, config = archive['engine_image_id'], archive['config_digest']
    need(all(isinstance(v,str) and DIGEST.fullmatch(v) for v in (engine,config)),
         'Invalid recorded image digests')
    if engine!=config:
        manifest = archive['manifest_digest']
        indexes = archive['index_digests']
        need(isinstance(indexes,list) and indexes
             and all(isinstance(v,str) and DIGEST.fullmatch(v) for v in [manifest,*indexes])
             and engine in [manifest,*indexes], 'Unverified engine descriptor identity')


if __name__ == '__main__':
    archive,revision,version,platform,layers,engine_id,output=sys.argv[1:]
    result=verify_saved_image(archive,revision,version,platform,
                              json.loads(Path(layers).read_text()),engine_id)
    Path(output).write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(result['config_digest'])
