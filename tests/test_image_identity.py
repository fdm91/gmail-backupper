"""Classic config ID vs OCI manifest/index identity with synthetic archives."""
import io
import json
from pathlib import Path
import sys
import tarfile

import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'security'))
from image_identity import verify_saved_image, verify_identity_record, sha, blob_path, REPO

REV='a'*40
VERSION='1.2.0'
PLATFORM='linux/amd64'
LAYERS=['sha256:'+'1'*64]


def encoded(data):
    return json.dumps(data,separators=(',',':')).encode()


def archive(tmp_path, *, oci=True, wrong_config=False, wrong_layer=False, multiple=False, corrupt=False, nested=False):
    cfg=encoded({'os':'linux','architecture':'amd64','rootfs':{'type':'layers','diff_ids':LAYERS},
        'config':{'User':'10001:10001','Labels':{'org.opencontainers.image.source':REPO,
            'org.opencontainers.image.revision':REV,'org.opencontainers.image.version':VERSION}}})
    cd=sha(cfg)
    layer=b'synthetic-layer'
    ld=sha(layer)
    manifest=encoded({'schemaVersion':2,'config':{'mediaType':'application/vnd.oci.image.config.v1+json',
        'digest':sha(b'other-config') if wrong_config else cd,'size':len(cfg)},
        'layers':[{'mediaType':'application/vnd.oci.image.layer.v1.tar+gzip',
            'digest':sha(b'other-layer') if wrong_layer else ld,'size':len(layer)}]})
    md=sha(manifest)
    desc={'mediaType':'application/vnd.oci.image.manifest.v1+json','digest':md,'size':len(manifest),
          'platform':{'os':'linux','architecture':'amd64'}}
    inner=encoded({'schemaVersion':2,'manifests':[desc]})
    inner_digest=sha(inner)
    if nested:
        desc={'mediaType':'application/vnd.oci.image.index.v1+json','digest':inner_digest,'size':len(inner)}
    index=encoded({'schemaVersion':2,'manifests':[desc]+([dict(desc,digest='sha256:'+'f'*64)] if multiple else [])})
    cp=blob_path(cd) if oci else 'config.json'
    lp=blob_path(ld) if oci else 'layer.tar'
    files={'manifest.json':encoded([{'Config':cp,'Layers':[lp]}]),cp:cfg,lp:layer}
    if oci:
        files.update({'index.json':index,blob_path(md):manifest+b' ' if corrupt else manifest})
        if nested:
            files[blob_path(inner_digest)]=inner
    path=tmp_path/'image.tar'
    with tarfile.open(path,'w') as tar:
        for name,value in files.items():
            entry=tarfile.TarInfo(name)
            entry.size=len(value)
            tar.addfile(entry,io.BytesIO(value))
    return path,cd,md,inner_digest


def verify(path, engine_id, layers=LAYERS):
    return verify_saved_image(path,REV,VERSION,PLATFORM,layers,engine_id)


def test_classic_engine(tmp_path):
    p,cd,_,_=archive(tmp_path,oci=False)
    result=verify(p,cd)
    assert result['engine_image_id']==result['config_digest']==cd


def test_containerd_manifest_engine(tmp_path):
    p,cd,md,_=archive(tmp_path)
    result=verify(p,md)
    assert result['engine_image_id']==result['manifest_digest']==md
    assert result['config_digest']==cd and md!=cd
    verify_identity_record({'image_id':md,'config_digest':cd,'diff_ids':LAYERS},result)
    with pytest.raises(ValueError):
        verify_identity_record({'image_id':cd,'config_digest':cd,'diff_ids':LAYERS},result)


def test_containerd_index_engine(tmp_path):
    p,cd,md,idx=archive(tmp_path,nested=True)
    result=verify(p,idx)
    assert result['engine_image_id']==idx
    assert result['manifest_digest']==md and result['config_digest']==cd


@pytest.mark.parametrize('kw,message', [
    ({'wrong_config':True},'config differs'),
    ({'wrong_layer':True},'layers differ'),
    ({'multiple':True},'more than one'),
    ({'corrupt':True},'hash or size mismatch'),
])
def test_bad_oci_graph_is_rejected(tmp_path,kw,message):
    p,_,md,_=archive(tmp_path,**kw)
    with pytest.raises(ValueError,match=message):
        verify(p,md)


def test_unknown_engine_and_wrong_diff_ids_are_rejected(tmp_path):
    p,_,md,_=archive(tmp_path)
    with pytest.raises(ValueError,match='does not identify'):
        verify(p,'sha256:'+'9'*64)
    with pytest.raises(ValueError,match='rootfs differs'):
        verify(p,md,['sha256:'+'2'*64])
