import asyncio, hashlib, json, time
import pytest

from backend.app.security_integrations_r1726 import (
    collect_postgres_metadata_rotating, collect_mysql_metadata_rotating,
    resolve_registry_addresses, fetch_allowlisted_oci_manifest_pinned,
)


class Tx:
    async def start(self): pass
    async def commit(self): pass
    async def rollback(self): pass
class Pg:
    def transaction(self, readonly=False): return Tx()
    async def fetchval(self, q): return True if 'pg_stat_ssl' in q else 'labdb'
    async def fetch(self, q): return []
    async def close(self): pass

@pytest.mark.asyncio
async def test_postgres_secret_is_rotated_per_call_and_verify_full_is_mandatory():
    secret={'host':'pg.lab.internal','database':'labdb','username':'reader','password':'ephemeral-secret','sslmode':'verify-full'}
    calls=[]
    async def resolver(ref): return secret
    async def connect(**kw):
        calls.append(kw)
        assert kw['sslmode']=='verify-full' and kw['server_hostname']=='pg.lab.internal'
        return Pg()
    result=await collect_postgres_metadata_rotating(secret_ref='vault://lab/pg',secret_resolver=resolver,
        connection_factory=connect,expected_host='pg.lab.internal',expected_database='labdb')
    assert result['tls_hostname_verification'] and result['secret_rotation']=='resolved_per_operation'
    assert secret['password'] is None and 'ephemeral-secret' not in json.dumps(result)
    assert len(calls)==1

@pytest.mark.asyncio
async def test_postgres_rejects_tls_require_without_hostname_verification():
    secret={'host':'pg.lab.internal','database':'labdb','username':'reader','password':'x','sslmode':'require'}
    async def resolver(_): return secret
    async def connect(**_): raise AssertionError('must not connect')
    with pytest.raises(PermissionError):
        await collect_postgres_metadata_rotating(secret_ref='vault://lab/pg',secret_resolver=resolver,
            connection_factory=connect,expected_host='pg.lab.internal',expected_database='labdb')
    assert secret['password'] is None

class MyConn:
    def __init__(self): self.closed=False
    def transaction(self): return Tx()
    async def execute(self,q): assert q=='SET TRANSACTION READ ONLY'
    async def fetchval(self,q):
        if 'DATABASE()' in q: return 'labdb'
        if '@@hostname' in q: return 'mysql.lab.internal'
        return 'TLS_AES_256_GCM_SHA384'
    async def fetch(self,q): return []
    async def close(self): self.closed=True

@pytest.mark.asyncio
async def test_mysql_secret_connection_enforces_ca_cert_and_hostname_verification():
    secret={'host':'mysql.lab.internal','database':'labdb','username':'reader','password':'ephemeral', 'ssl_ca':'/etc/sentinel/ca.pem'}
    captured={}; conn=MyConn()
    async def resolver(_): return secret
    async def factory(**kw): captured.update(kw); return conn
    result=await collect_mysql_metadata_rotating(secret_ref='aws-secretsmanager://lab/mysql',
        secret_resolver=resolver,connection_factory=factory,expected_host='mysql.lab.internal',expected_database='labdb')
    assert captured['ssl_verify_cert'] and captured['ssl_verify_identity'] and captured['ssl_ca']
    assert conn.closed and result['tls_hostname_verification'] and result['rows_read']==0
    assert secret['password'] is None and 'ephemeral' not in json.dumps(result)

@pytest.mark.asyncio
async def test_mysql_rejects_host_mismatch_before_connect():
    secret={'host':'attacker.internal','database':'labdb','username':'reader','password':'x','ssl_ca':'ca'}
    async def resolver(_): return secret
    async def factory(**_): raise AssertionError('must not connect')
    with pytest.raises(PermissionError):
        await collect_mysql_metadata_rotating(secret_ref='vault://lab/mysql',secret_resolver=resolver,
            connection_factory=factory,expected_host='mysql.lab.internal',expected_database='labdb')
    assert secret['password'] is None


def test_registry_dns_requires_every_answer_inside_egress_allowlist():
    resolve=lambda host,port:['203.0.113.10']
    assert resolve_registry_addresses('registry.example.test',{'203.0.113.0/24'},resolve)==['203.0.113.10']
    with pytest.raises(PermissionError):
        resolve_registry_addresses('registry.example.test',{'203.0.113.0/24'},lambda h,p:['203.0.113.10','198.51.100.4'])
    with pytest.raises(PermissionError):
        resolve_registry_addresses('registry.example.test',set(),resolve)

@pytest.mark.asyncio
async def test_oci_manifest_uses_single_pinned_ip_and_short_lived_workload_token():
    body=json.dumps({'schemaVersion':2,'mediaType':'application/vnd.oci.image.manifest.v1+json','layers':[]},separators=(',',':')).encode()
    digest='sha256:'+hashlib.sha256(body).hexdigest(); seen={}
    token_material={'access_token':'short-lived-secret','expires_at_epoch':time.time()+600}
    async def token(): return token_material
    def fetch(**kw):
        seen.update(kw)
        return body
    ref=f'registry.example.test/team/app@{digest}'
    result=await fetch_allowlisted_oci_manifest_pinned(registry='registry.example.test',repository='team/app',digest=digest,
        expected_reference=ref,allowed_registries={'registry.example.test'},allowed_egress_cidrs={'203.0.113.0/24'},
        token_resolver=token,dns_resolver=lambda h,p:['203.0.113.9'],fetcher=fetch)
    assert result['status']=='manifest_digest_verified' and result['dns_answers_pinned']==['203.0.113.9']
    assert seen['pinned_ip']=='203.0.113.9' and seen['bearer_token']=='short-lived-secret'
    assert 'short-lived-secret' not in json.dumps(result) and result['layers_downloaded'] is False
    assert token_material['access_token'] is None

@pytest.mark.asyncio
async def test_oci_rejects_expired_identity_and_dns_rebinding_before_fetch():
    body=b'{}'; digest='sha256:'+hashlib.sha256(body).hexdigest(); ref=f'registry.example.test/team/app@{digest}'
    async def expired(): return {'access_token':'x','expires_at_epoch':time.time()-1}
    with pytest.raises(PermissionError):
        await fetch_allowlisted_oci_manifest_pinned(registry='registry.example.test',repository='team/app',digest=digest,
            expected_reference=ref,allowed_registries={'registry.example.test'},allowed_egress_cidrs={'203.0.113.0/24'},
            token_resolver=expired,dns_resolver=lambda h,p:['203.0.113.9'],fetcher=lambda **_:body)
    with pytest.raises(PermissionError):
        await fetch_allowlisted_oci_manifest_pinned(registry='registry.example.test',repository='team/app',digest=digest,
            expected_reference=ref,allowed_registries={'registry.example.test'},allowed_egress_cidrs={'203.0.113.0/24'},
            dns_resolver=lambda h,p:['203.0.113.9','198.51.100.2'],fetcher=lambda **_:body)
