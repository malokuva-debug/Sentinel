import pytest
from backend.app.security_integrations_r1727 import run_two_principal_lab_http_check

A='canary-aaaaaaaaaaaaaaaa'; B='canary-bbbbbbbbbbbbbbbb'

@pytest.mark.asyncio
async def test_two_principal_lab_matrix_passes_with_exact_canary_binding():
    async def auth(principal): return 'short-lived-'+principal
    async def request(**kw):
        assert kw['method']=='GET' and kw['allow_redirects'] is False
        assert kw['trust_env'] is False and kw['cookie_jar'] is False
        principal=kw['headers']['Authorization'].split('short-lived-',1)[1]
        object_id=kw['url'].rsplit('/',1)[1]
        own=(principal=='synthetic:alice' and object_id==A) or (principal=='synthetic:bob' and object_id==B)
        return {'status_code':200,'json':{'canary_id':object_id}} if own else {'status_code':404,'json':None}
    out=await run_two_principal_lab_http_check(environment='isolated_lab',isolated_lab=True,
        registered_identifier='127.0.0.1',registered_origin='http://127.0.0.1:8080',
        principal_a='synthetic:alice',principal_b='synthetic:bob',canary_a=A,canary_b=B,
        auth_resolver=auth,requester=request)
    assert out['status']=='matrix_passed' and out['requests_sent']==4
    assert out['credentials_persisted'] is False

@pytest.mark.asyncio
async def test_cross_principal_access_is_reported_as_violation():
    async def auth(p): return 'token-'+p
    async def request(**kw): return {'status_code':200,'json':{'canary_id':B}}
    out=await run_two_principal_lab_http_check(environment='isolated_lab',isolated_lab=True,
        registered_identifier='localhost',registered_origin='http://localhost:8081',
        principal_a='synthetic:alice',principal_b='synthetic:bob',canary_a=A,canary_b=B,
        auth_resolver=auth,requester=request)
    assert out['status']=='matrix_incomplete_or_failed'
    assert out['authorization_violations'] >= 1

@pytest.mark.asyncio
async def test_non_lab_and_non_loopback_origins_fail_closed():
    async def auth(p): return 'token'
    async def request(**kw): raise AssertionError('must not send')
    base=dict(registered_identifier='example.com',registered_origin='https://example.com',
        principal_a='synthetic:alice',principal_b='synthetic:bob',canary_a=A,canary_b=B,
        auth_resolver=auth,requester=request)
    with pytest.raises(PermissionError):
        await run_two_principal_lab_http_check(environment='production',isolated_lab=False,**base)
    with pytest.raises(PermissionError):
        await run_two_principal_lab_http_check(environment='isolated_lab',isolated_lab=True,**base)

@pytest.mark.asyncio
async def test_origin_must_match_registered_loopback_identifier():
    async def auth(p): return 'token'
    async def request(**kw): raise AssertionError('must not send')
    with pytest.raises(PermissionError):
        await run_two_principal_lab_http_check(environment='isolated_lab',isolated_lab=True,
            registered_identifier='127.0.0.1',registered_origin='http://127.0.0.2:8080',
            principal_a='synthetic:alice',principal_b='synthetic:bob',canary_a=A,canary_b=B,
            auth_resolver=auth,requester=request)

@pytest.mark.asyncio
async def test_duplicate_principals_and_canaries_rejected():
    async def auth(p): return 'token'
    async def request(**kw): raise AssertionError('must not send')
    common=dict(environment='isolated_lab',isolated_lab=True,registered_identifier='localhost',
        registered_origin='http://localhost:8080',canary_a=A,canary_b=B,
        auth_resolver=auth,requester=request)
    with pytest.raises(ValueError):
        await run_two_principal_lab_http_check(principal_a='synthetic:same',principal_b='synthetic:same',**common)
    same_canary=dict(common); same_canary['canary_b']=A
    with pytest.raises(ValueError):
        await run_two_principal_lab_http_check(principal_a='synthetic:alice',principal_b='synthetic:bob',**same_canary)

@pytest.mark.asyncio
async def test_invalid_token_fails_before_http_request():
    async def auth(p): return 'bad\r\ntoken'
    async def request(**kw): raise AssertionError('must not send')
    with pytest.raises(PermissionError):
        await run_two_principal_lab_http_check(environment='isolated_lab',isolated_lab=True,
            registered_identifier='localhost',registered_origin='http://localhost:8080',
            principal_a='synthetic:alice',principal_b='synthetic:bob',canary_a=A,canary_b=B,
            auth_resolver=auth,requester=request)
