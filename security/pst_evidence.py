"""PST release evidence: inventory exact published bytes and prove scan coverage.

The inventory is not an upstream signature or redistribution approval. Bind it
to the exact candidate policy after separately reviewing official package bytes,
apphost/runtime provenance, notices and corresponding source obligations.
"""
import base64
import hashlib
import importlib.metadata as md
import json
import os
from pathlib import Path
import re
import subprocess


RUNTIME = '10.0.15'
PACK = 'Microsoft.NETCore.App.Runtime.linux-x64'
READER_PACKAGE = 'libpff-python'
READER_VERSION = '20261030'
READER_WHEEL_SHA256 = '697d12582c4c963a9e2c8c7789ef59a8a5ff8dd4ef7ddbd3fa5717512d9ec51a'
READER_MODULE_SHA256 = 'a959a806f11dfb1a8755683d00cbdc84f0f21d5abdd0ba225c5e8ddbf943c1f2'
READER_MODULE = 'pypff.cpython-313-x86_64-linux-gnu.so'
READER_LOCK = 'security/pst-reader/requirements.txt'


def obsolete_reader_package(name):
    return bool(re.match(r'^(?:libpff|libbfio|libpython3|python3(?:$|[.-]))', name))
PACKAGES = {'PstBuilder':'1.3.0', 'PstBuilder.Eml':'1.3.0',
            'MimeKit':'4.17.0', 'BouncyCastle.Cryptography':'2.6.2',
            'System.Security.Cryptography.Pkcs':RUNTIME}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream,'sha256').hexdigest()


def read(path):
    return json.loads(Path(path).read_text(encoding='utf-8'))


def collect(directory=Path('/opt/gb-pst')):
    directory=Path(directory)
    from gmail_archive.pst_export import available
    require(available(), 'Validated PST writer unavailable')
    require(directory.is_dir() and not directory.is_symlink() and not os.access(directory,os.W_OK),
            'PST directory is mutable')
    files={}
    for path in sorted(directory.rglob('*')):
        require(not path.is_symlink() and path.stat().st_uid==0 and not os.access(path,os.W_OK),
                'Unexpected mutable PST artifact')
        if path.is_file():
            files[path.relative_to(directory).as_posix()]={'sha256':sha(path),'size':path.stat().st_size}
        else:
            require(path.is_dir(),'Unexpected PST artifact type')
    from gmail_archive.pst_export import READER
    reader=json.loads(subprocess.check_output([str(READER),'-I','-c',
        'import importlib.metadata as md,json,pypff,sys; print(json.dumps({"reader_version":str(pypff.get_version()),"reader_file":pypff.__file__,"python_version":sys.version.split()[0],"python_file":sys.executable,"distribution_version":md.version("libpff-python")}))'],text=True))
    reader_file=Path(reader.pop('reader_file')).resolve(strict=True)
    python_file=Path(reader.pop('python_file')).resolve(strict=True)
    require(reader_file.is_relative_to(Path('/opt/venv')) and reader_file.name==READER_MODULE
            and reader_file.stat().st_uid==0 and not os.access(reader_file,os.W_OK),
            'Unexpected mutable independent reader')
    require(python_file.is_relative_to(Path('/usr/local/bin')) and not os.access(python_file,os.W_OK)
            and not Path('/usr/bin/python3').exists(), 'Unexpected secondary interpreter')
    reader['reader_sha256']=sha(reader_file)
    reader['python_sha256']=sha(python_file)
    reader['module_name']=reader_file.name
    reader['wheel_sha256']=READER_WHEEL_SHA256
    dist=md.distribution(READER_PACKAGE)
    reader_files={}
    for entry in dist.files or ():
        rel=Path(str(entry))
        path=Path(dist.locate_file(entry))
        require(not rel.is_absolute() and '..' not in rel.parts and not path.is_symlink()
                and path.resolve(strict=True).is_relative_to(Path('/opt/venv'))
                and path.is_file() and path.stat().st_uid==0 and not os.access(path,os.W_OK),
                'Unexpected independent reader distribution file')
        reader_files[rel.as_posix()]={'sha256':sha(path),'size':path.stat().st_size}
    reader['distribution_files']=reader_files
    reader['obsolete_debian_packages']=sorted(
        n for n in subprocess.check_output(['dpkg-query','-W','-f=${Package}\n'],text=True).splitlines()
        if obsolete_reader_package(n))
    reader['linkage']=sorted(re.sub(r'\s*\(0x[0-9a-fA-F]+\)', '', line.strip())
                             for line in subprocess.check_output(['ldd',str(reader_file)],text=True).splitlines()
                             if line.strip())
    result={'schema':2,'validated':True,'files':files,
            'lock':read(directory/'packages.lock.json'),
            'deps':read(directory/'GbPstWriter.deps.json'),
            'runtimeconfig':read(directory/'GbPstWriter.runtimeconfig.json'),
            'sdk_info':(directory/'sdk-build-info.txt').read_text(encoding='utf-8'),
            'reader':reader}
    validate(result)
    return result


def validate(e,lock_sha256=None,reader_lock_sha256=None):
    require(e['schema']==2 and e['validated'] is True,'PST validation marker missing')
    files=e['files']
    require(isinstance(files,dict) and len(files)>=195 and all(
        isinstance(n,str) and n and not n.startswith('/') and '..' not in n.split('/') and
        isinstance(v['size'],int) and v['size']>=0 and re.fullmatch(r'[0-9a-f]{64}',v['sha256'])
        for n,v in files.items()), 'Incomplete PST file inventory')
    require({'GbPstWriter','GbPstWriter.dll','GbPstWriter.deps.json',
             'GbPstWriter.runtimeconfig.json','packages.lock.json','sdk-build-info.txt','reader-requirements.txt','validated'}<=set(files),
            'PST runtime artifacts missing')
    if lock_sha256 is not None:
        require(files['packages.lock.json']['sha256']==lock_sha256,'PST installed lock differs from reviewed source')
    if reader_lock_sha256 is not None:
        require(files['reader-requirements.txt']['sha256']==reader_lock_sha256,'Installed reader lock differs from reviewed source')
    lock=e['lock']
    require(lock['version']==1 and set(lock['dependencies'])=={'net10.0','net10.0/linux-x64'},'Unexpected NuGet lock format')
    locked={}
    for group in lock['dependencies'].values():
        for name,value in group.items():
            pair=(value['resolved'],value['contentHash'])
            require(len(base64.b64decode(pair[1],validate=True))==64,'Invalid NuGet content hash')
            require(name not in locked or locked[name]==pair,'Conflicting NuGet lock entry')
            locked[name]=pair
    require({n:v[0] for n,v in locked.items()}==PACKAGES,'Unexpected NuGet versions')
    runtime=e['runtimeconfig']['runtimeOptions']
    require(runtime['tfm']=='net10.0' and runtime['includedFrameworks']==[
        {'name':'Microsoft.NETCore.App','version':RUNTIME}], 'PST runtime version mismatch')
    deps=e['deps']
    target=deps['runtimeTarget']['name']
    require(target=='.NETCoreApp,Version=v10.0/linux-x64','PST platform mismatch')
    packages={}
    runtime_name='runtimepack.'+PACK+'/'+RUNTIME
    for name,value in deps['libraries'].items():
        package,version=name.rsplit('/',1)
        if value['type']=='package':
            packages[package]=(version,value['sha512'].removeprefix('sha512-'))
        elif value['type']=='runtimepack':
            require(name==runtime_name,'Unexpected bundled runtime')
        else:
            require(value['type']=='project' and package=='GbPstWriter','Unexpected .NET library type')
    require(packages==locked and deps['libraries'][runtime_name]['type']=='runtimepack',
            'PST dependency inventory differs from lock')
    targets=deps['targets'][target]
    require(set(targets)==set(deps['libraries']),'PST dependency target inventory mismatch')
    seen=set()
    for library,entry in targets.items():
        for kind in ('runtime','native','resources','runtimeTargets'):
            for asset in entry.get(kind,{}):
                name=asset.rsplit('/',1)[-1]
                require(name in files and files[name]['size']>0 and name not in seen,
                        'Missing or duplicate published .NET asset')
                seen.add(name)
    require(len(targets[runtime_name]['runtime'])>=172 and len(targets[runtime_name]['native'])>=15,
            'Incomplete self-contained runtime asset list')
    reader=e['reader']
    require(reader['reader_version']==READER_VERSION and reader['distribution_version']==READER_VERSION
            and reader['python_version'].startswith('3.13.')
            and reader['reader_sha256']==READER_MODULE_SHA256
            and reader['module_name']==READER_MODULE
            and reader['wheel_sha256']==READER_WHEEL_SHA256
            and re.fullmatch(r'[0-9a-f]{64}',reader['python_sha256'])
            and reader['obsolete_debian_packages']==[], 'Independent reader identity or old Debian runtime drift')
    native_files=reader['distribution_files']
    require(isinstance(native_files,dict) and READER_MODULE in native_files
            and native_files[READER_MODULE]['sha256']==READER_MODULE_SHA256
            and all(isinstance(n,str) and n and not n.startswith('/') and '..' not in n.split('/')
                    and isinstance(v['size'],int) and v['size']>=0
                    and re.fullmatch(r'[0-9a-f]{64}',v['sha256']) for n,v in native_files.items())
            and all(any(n.endswith('.dist-info/'+suffix) for n in native_files)
                    for suffix in ('METADATA','RECORD','WHEEL')), 'Incomplete independent reader wheel inventory')
    require(reader['linkage'] and all(isinstance(line,str) and 'not found' not in line
                    and 'libpff.so' not in line and 'libbfio.so' not in line
                    for line in reader['linkage']), 'Independent reader linkage drift')
    return {'packages':PACKAGES,'runtime':{PACK:RUNTIME},'asset_count':len(seen)}


def scan_inventory(image,source):
    """Trivy must actually enumerate all five packages AND the bundled runtime.

    Keeping a deps.json/SBOM is insufficient if the scanner skipped its target.
    Inventory returned here includes all scanned .NET packages, not just CVEs.
    """
    required={(n.casefold(),v) for n,v in PACKAGES.items()}
    bundled=(PACK.casefold(),RUNTIME)
    out={}
    for scope,report,typ,suffix in [('image',image,'dotnet-core','GbPstWriter.deps.json'),
                                   ('source',source,'nuget','packages.lock.json')]:
        found=set()
        records=[]
        for r in report['Results']:
            if r.get('Class')!='lang-pkgs' or r.get('Type')!=typ:
                continue
            target=r.get('Target') or ''
            if not target.replace('\\','/').endswith(suffix):
                continue
            require(isinstance(r.get('Packages'),list) and r['Packages'],
                    'Missing Trivy .NET package inventory: '+scope)
            for p in r['Packages']:
                pair=(p['Name'].casefold(),p['Version'])
                found.add(pair)
                records.append([target,*pair])
        require(required<=found and (scope!='image' or bundled in found),
                'Trivy .NET coverage incomplete: '+scope)
        out[scope]=sorted(records)
    for scope,report in [('image',image),('source',source)]:
        found=[]
        for r in report['Results']:
            typ=r.get('Type')
            if scope=='image' and typ=='debian':
                require(not any(obsolete_reader_package(p['Name']) for p in r.get('Packages',[])),
                        'Obsolete Debian PST reader/runtime still installed')
            if r.get('Class')!='lang-pkgs':
                continue
            target=(r.get('Target') or '').replace('\\','/')
            if not (scope=='image' and typ=='python-pkg' or scope=='source' and typ in ('pip','python-pkg')
                    and target.endswith(READER_LOCK)):
                continue
            for p in r.get('Packages',[]):
                if re.sub(r'[-_.]+','-',p['Name']).lower()==READER_PACKAGE:
                    found.append([target,READER_PACKAGE,p['Version']])
        require(len(found)==1 and found[0][2]==READER_VERSION,
                'Trivy independent reader coverage incomplete: '+scope)
        out[scope].extend(found)
        out[scope].sort()
    return out


def check_report(report,image,source,source_lock_hash,reader_lock_hash):
    report=Path(report)
    app=read(report/'pst-app-evidence.json')
    worker=read(report/'pst-worker-evidence.json')
    require(app==worker,'PST inventory differs between services')
    info=validate(app,source_lock_hash,reader_lock_hash)
    logs=(report/'pst-probe.log').read_text(encoding='utf-8')
    require('PST_PROBE_OK messages=3 parts=1 unicode=true independent_mime_sha256=true' in logs.splitlines(),
            'Exact candidate PST probe missing')
    return {**info,'evidence_sha256':sha(report/'pst-app-evidence.json'),
            'scan_inventory':scan_inventory(image,source)}


if __name__=='__main__':
    print(json.dumps(collect(),sort_keys=True))
