import asyncio, hashlib, json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import pytest

from backend.app.security_integrations_r1724 import (
    evaluate_aws_simulation, evaluate_azure_role_snapshot, evaluate_gcp_iam_snapshot,
    collect_postgres_metadata, validate_oci_manifest, validate_loopback_web,
)


def test_aws_simulation_requires_exact_account_principal_resource_and_all_actions():
    account='123456789012'; principal=f'arn:aws:iam::{account}:role/ReadOnly'; resource=f'arn:aws:s3:::{account}-bucket'
    doc={'EvaluationResults':[{'EvalActionName':'s3:GetObject','EvalResourceName':resource,'EvalDecision':'allowed'},
                             {'EvalActionName':'s3:PutObject','EvalResourceName':resource,'EvalDecision':'implicitDeny'}]}
    result=evaluate_aws_simulation(doc,expected_account=account,expected_principal_arn=principal,expected_resource_arn=resource,requested_actions=['s3:GetObject','s3:PutObject'])
    assert result['allowed_actions']==['s3:GetObject']
    with pytest.raises(PermissionError):
        evaluate_aws_simulation(doc,expected_account='000000000000',expected_principal_arn=principal,expected_resource_arn=resource,requested_actions=['s3:GetObject'])
    with pytest.raises(ValueError):
        evaluate_aws_simulation(doc,expected_account=account,expected_principal_arn=principal,expected_resource_arn='*',requested_actions=['s3:GetObject'])


def test_azure_snapshot_keeps_conditions_indeterminate_and_binds_tenant_subscription():
    tid='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'; sid='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'
    result=evaluate_azure_role_snapshot(tenant_id=tid,expected_tenant_id=tid,subscription_id=sid,expected_subscription_id=sid,
        principal_id='p1',assignments=[{'principalId':'p1','roleDefinitionId':'/roles/r1','scope':f'/subscriptions/{sid}'},
        {'principalId':'p1','roleDefinitionId':'/roles/r1','scope':f'/subscriptions/{sid}','condition':'@x'}],
        role_definitions={'r1':{'permissions':[{'actions':['Microsoft.Storage/storageAccounts/read'],'notActions':[]}]}},
        requested_actions=['Microsoft.Storage/storageAccounts/read'])
    assert result['candidate_allowed_actions']==['Microsoft.Storage/storageAccounts/read']
    assert len(result['uncertain_assignments'])==1
    with pytest.raises(PermissionError):
        evaluate_azure_role_snapshot(tenant_id=tid,expected_tenant_id='cccccccc-cccc-cccc-cccc-cccccccccccc',subscription_id=sid,expected_subscription_id=sid,principal_id='p1',assignments=[],role_definitions={},requested_actions=['x/y'])


def test_gcp_snapshot_does_not_assume_conditional_binding():
    policy={'bindings':[{'role':'roles/viewer','members':['user:a@example.test']},
                        {'role':'roles/admin','members':['user:a@example.test'],'condition':{'title':'time'}}]}
    result=evaluate_gcp_iam_snapshot(project_id='project-12345',expected_project_id='project-12345',principal='user:a@example.test',policy=policy,
        role_permissions={'roles/viewer':['resourcemanager.projects.get']},requested_permissions=['resourcemanager.projects.get','resourcemanager.projects.setIamPolicy'])
    assert result['candidate_allowed_permissions']==['resourcemanager.projects.get']
    assert result['uncertain_bindings'][0]['role']=='roles/admin'


class FakeTx:
    def __init__(self): self.readonly=None; self.committed=False
    async def start(self): pass
    async def commit(self): self.committed=True
    async def rollback(self): pass
class FakeConn:
    def __init__(self, ssl=True, db='expected'): self.ssl=ssl; self.db=db; self.sql=[]; self.tx=FakeTx(); self.closed=False
    async def fetchval(self, sql):
        self.sql.append(sql)
        return self.ssl if 'pg_stat_ssl' in sql else self.db
    async def fetch(self, sql):
        self.sql.append(sql)
        return [{'schema_name':'public'}] if 'schemata' in sql else [{'table_schema':'public','table_name':'accounts'}]
    def transaction(self, readonly=False): self.tx.readonly=readonly; return self.tx
    async def close(self): self.closed=True

@pytest.mark.asyncio
async def test_postgres_metadata_connector_is_tls_exact_database_and_readonly():
    conn=FakeConn()
    result=await collect_postgres_metadata(lambda: asyncio.sleep(0,result=conn),expected_database='expected')
    assert result['database']=='expected' and result['tls'] is True
    assert conn.tx.readonly is True and conn.closed is True
    assert all(q.lstrip().upper().startswith('SELECT') for q in conn.sql)
    with pytest.raises(PermissionError):
        await collect_postgres_metadata(lambda: asyncio.sleep(0,result=FakeConn(ssl=False)),expected_database='expected')
    with pytest.raises(PermissionError):
        await collect_postgres_metadata(lambda: asyncio.sleep(0,result=FakeConn(db='other')),expected_database='expected')


def test_oci_manifest_requires_exact_immutable_digest():
    body=json.dumps({'schemaVersion':2,'mediaType':'application/vnd.oci.image.manifest.v1+json','layers':[]},separators=(',',':')).encode()
    digest='sha256:'+hashlib.sha256(body).hexdigest(); ref=f'ghcr.io/acme/app@{digest}'
    result=validate_oci_manifest(ref,body,expected_registry='ghcr.io',expected_repository='acme/app',expected_digest=digest)
    assert result['status']=='manifest_digest_verified' and result['image_executed'] is False
    with pytest.raises(PermissionError): validate_oci_manifest(ref,body+b' ',expected_registry='ghcr.io',expected_repository='acme/app',expected_digest=digest)
    with pytest.raises(PermissionError): validate_oci_manifest('ghcr.io/acme/app:latest',body,expected_registry='ghcr.io',expected_repository='acme/app',expected_digest=digest)


@pytest.mark.asyncio
async def test_loopback_validator_runs_only_safe_get_and_detects_headers():
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.send_header('Access-Control-Allow-Origin','*'); self.end_headers(); self.wfile.write(b'ok')
        def log_message(self,*args): pass
    server=HTTPServer(('127.0.0.1',0),Handler); thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try:
        result=await validate_loopback_web(url=f'http://127.0.0.1:{server.server_port}/',asset_id=9,environment='isolated_lab')
        assert 'missing_nosniff' in result['candidate_signals']
        assert 'cors_origin_permitted_for_synthetic_origin' in result['candidate_signals']
        with pytest.raises(PermissionError):
            await validate_loopback_web(url='http://example.com:8080/',asset_id=9,environment='isolated_lab')
        with pytest.raises(PermissionError):
            await validate_loopback_web(url=f'http://127.0.0.1:{server.server_port}/',asset_id=9,environment='production')
    finally:
        server.shutdown(); thread.join(timeout=2); server.server_close()
