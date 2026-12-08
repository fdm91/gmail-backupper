from gmail_archive import update_check as u
import pytest


@pytest.mark.parametrize('name,expected',[('1.3.10',(1,3,10)),('latest',None),('1.3.2-rc1',None),('01.3.2',None),('v1.3.2',None)])
def test_stable_versions(name,expected):
    assert u.version_tuple(name)==expected


def test_cache_ordering_and_failure(monkeypatch):
    checks=[]
    check=u.UpdateCheck()
    def fetch():
        checks.append(1)
        return '1.3.10'
    monkeypatch.setattr(u,'latest_stable',fetch)
    assert check.snapshot('1.3.2')['status']=='not_checked'
    assert check.check('1.3.2')['status']=='available'
    assert check.check('1.3.10')['status']=='current'
    assert check.check('2.0.0')['status']=='current'
    assert len(checks)==1
    check.last_attempt-=u.TTL+1
    def failure():raise ValueError('synthetic unavailable')
    monkeypatch.setattr(u,'latest_stable',failure)
    result=check.check('1.3.2')
    assert result['status']=='unavailable' and result['checked_at'] is not None


def test_platform_pagination_and_fixed_endpoint(monkeypatch):
    import json
    pages=[
        {'next':'https://example.test/untrusted-next','results':[{'name':'1.4.0','images':[{'os':'linux','architecture':'arm64'}]},{'name':'latest','images':[]}]},
        {'next':None,'results':[{'name':'1.3.2','images':[{'os':'linux','architecture':'amd64'}]},{'name':'1.3.10','images':[{'os':'linux','architecture':'amd64'}]}]},
    ]
    class Response:
        status_code=200
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def iter_content(self,chunk_size):yield json.dumps(pages.pop(0)).encode()
    class Session:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        def get(self,url,**kw):
            assert url==u.URL and not kw['allow_redirects']
            assert self.trust_env is False
            return Response()
    monkeypatch.setattr(u.requests,'Session',Session)
    assert u.latest_stable()=='1.3.10'
    assert not pages
