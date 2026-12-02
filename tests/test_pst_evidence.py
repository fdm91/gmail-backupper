import base64
import json
from pathlib import Path
import sys
import pytest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'security'))
from pst_evidence import PACKAGES, PACK, RUNTIME, scan_inventory, validate


def reports():
    packages=[{'Name':n,'Version':v} for n,v in PACKAGES.items()]
    return (
        {'Results':[{'Class':'lang-pkgs','Type':'dotnet-core',
                     'Target':'opt/gb-pst/GbPstWriter.deps.json',
                     'Packages':packages+[{'Name':PACK,'Version':RUNTIME}]}]},
        {'Results':[{'Class':'lang-pkgs','Type':'nuget',
                     'Target':'gmail_archive/pst_writer/packages.lock.json',
                     'Packages':packages.copy()}]})

def test_dotnet_scan_coverage():
    image,source=reports()
    assert len(scan_inventory(image,source)['image'])==6
    assert len(scan_inventory(image,source)['source'])==5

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
