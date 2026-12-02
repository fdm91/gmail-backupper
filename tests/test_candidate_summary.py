import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'security'))
from candidate_summary import summarize_findings


def test_summary_redacts_secret_values_and_retains_blocking_findings():
    img={'SchemaVersion':2,'Results':[{'Type':'debian','Vulnerabilities':[
        {'Severity':'HIGH','VulnerabilityID':'CVE-2099-0001','PkgName':'pkg',
         'InstalledVersion':'1','FixedVersion':'2','Status':'affected'}]}]}
    src={'SchemaVersion':2,'Results':[{'Type':'secret','Secrets':[
        {'Severity':'LOW','Match':'synthetic-do-not-serialize','Code':'private-source-line'}]}]}
    result=summarize_findings(img,src)
    assert result['secret_count']==1
    assert result['blocking_vulnerabilities'][0]['fixed']=='2'
    assert 'synthetic-do-not-serialize' not in json.dumps(result)
    assert 'private-source-line' not in json.dumps(result)
    assert result['counts']=={'image:Vulnerabilities:HIGH':1,'source:Secrets:LOW':1}
