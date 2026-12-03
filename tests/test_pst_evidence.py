import base64
import json
from pathlib import Path
import sys
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'security'))
from pst_evidence import PACKAGES, PACK, RUNTIME, READER_PACKAGE, READER_VERSION, scan_inventory, validate


def reports():
    packages=[{'Name':n,'Version':v} for n,v in PACKAGES.items()]
    return (
        {'Results':[{'Class':'lang-pkgs','Type':'dotnet-core',
                     'Target':'opt/gb-pst/GbPstWriter.deps.json',
                     'Packages':packages+[{'Name':PACK,'Version':RUNTIME}]},
                    {'Class':'lang-pkgs','Type':'python-pkg','Target':'Python',
                     'Packages':[{'Name':READER_PACKAGE,'Version':READER_VERSION}]}]},
        {'Results':[{'Class':'lang-pkgs','Type':'nuget',
                     'Target':'gmail_archive/pst_writer/packages.lock.json',
                     'Packages':packages.copy()},
                    {'Class':'lang-pkgs','Type':'pip','Target':'security/pst-reader/requirements.txt',
                     'Packages':[{'Name':READER_PACKAGE,'Version':READER_VERSION}]}]})

def test_dotnet_scan_coverage():
    image,source=reports()
    assert len(scan_inventory(image,source)['image'])==7
    assert len(scan_inventory(image,source)['source'])==6

@pytest.mark.parametrize('which', ['runtime','package','source','wrong_version','wrong_target'])
def test_dotnet_scan_coverage_fails_closed(which):
    image,source=reports()
    if which=='runtime':
        image['Results'][0]['Packages'].pop()
    elif which=='package':
        image['Results'][0]['Packages'].pop(0)
    elif which=='source':
        source['Results'][0]['Packages'].pop()
    elif which=='wrong_version':
        image['Results'][0]['Packages'][-1]['Version']='10.0.0'
    else:
        image['Results'][0]['Target']='other.deps.json'
    with pytest.raises(ValueError,match='coverage incomplete'):
        scan_inventory(image,source)


@pytest.mark.parametrize('which', ['image','source','version','old_debian'])
def test_independent_reader_coverage_fails_closed(which):
    image,source=reports()
    if which=='image':
        image['Results'].pop()
    elif which=='source':
        source['Results'].pop()
    elif which=='version':
        image['Results'][1]['Packages'][0]['Version']='20180714'
    else:
        image['Results'].append({'Class':'os-pkgs','Type':'debian','Packages':[{'Name':'python3-pypff','Version':'20180714'}]})
    with pytest.raises(ValueError,match='reader coverage incomplete|Obsolete Debian'):
        scan_inventory(image,source)
