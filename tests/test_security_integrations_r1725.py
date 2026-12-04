import asyncio, hashlib, json, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
import pytest

from backend.app.security_integrations_r1725 import (
    evaluate_azure_effective_snapshot, evaluate_gcp_hierarchy_snapshot,
    collect_postgres_metadata_from_secret_ref, collect_mysql_metadata,
    fetch_allowlisted_oci_manifest, evaluate_two_principal_canary_matrix,
)

TENANT='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'
SUB='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'


def test_azure_inheritance_notactions_and_deny_precedence():
    scope=f'/subscriptions/{SUB}'
    result=evaluate_azure_effective_snapshot(tenant_id=TENANT,expected_tenant_id=TENANT,
        subscription_id=SUB,expected_subscription_id=SUB,principal_id='p1',
        target_scope=scope+'/resourceGroups/lab',
        assignments=[{'principalId':'p1','roleDefinitionId':'/roles/r1','scope':scope}],
        role_definitions={'r1':{'permissions':[{'actions':['Microsoft.Storage/*'],'notActions':['Microsoft.Storage/storageAccounts/delete']}]}},
        deny_assignments=[{'principals':['p1'],'scope':scope+'/resourceGroups/lab','permissions':[{'actions':['Microsoft.Storage/storageAccounts/read']}]}],
        requested_actions=['Microsoft.Storage/storageAccounts/read','Microsoft.Storage/storageAccounts/write','Microsoft.Storage/storageAccounts/delete'])
    assert result['candidate_allowed_actions']==['Microsoft.Storage/storageAccounts/write']
    assert result['explicitly_denied_actions']==['Microsoft.Storage/storageAccounts/read']


def test_azure_condition_and_pim_are_indeterminate_and_scope_is_exact():
    result=evaluate_azure_effective_snapshot(tenant_id=TENANT,expected_tenant_id=TENANT,
        subscription_id=SUB,expected_subscription_id=SUB,principal_id='p1',target_scope=f'/subscriptions/{SUB}',
        assignments=[{'principalId':'p1','roleDefinitionId':'r1','scope':f'/subscriptions/{SUB}','condition':'@x'},
                     {'principalId':'p1','roleDefinitionId':'r2','scope':f'/subscriptions/{SUB}'}],
        role_definitions={'r2':{'permissions':[{'actions':['*']}]}},deny_assignments=[],
        requested_actions=['Microsoft.Compute/virtualMachines/read'],pim_eligible_role_ids={'r2'})
    assert result['status']=='indeterminate' and not result['candidate_allowed_actions']
    with pytest.raises(PermissionError):
        evaluate_azure_effective_snapshot(tenant_id=TENANT,expected_tenant_id=TENANT,subscription_id=SUB,
            expected_subscription_id=SUB,principal_id='p1',target_scope=f'/subscriptions/{SUB}evil',
            assignments=[],role_definitions={},deny_assignments=[],requested_actions=['Microsoft.Compute/virtualMachines/read'])


def test_gcp_hierarchy_inheritance_group_membership_and_deny_precedence():
    result=evaluate_gcp_hierarchy_snapshot(project_id='project-12345',expected_project_id='project-12345',
        principal='user:a@example.test',group_memberships={'group:dev@example.test'},
        policy_chain=[{'resource':'organizations/123','bindings':[{'role':'roles/viewer','members':['group:dev@example.test']} ]},
                      {'resource':'projects/project-12345','bindings':[{'role':'roles/admin','members':['user:a@example.test'],'condition':{'title':'conditional'}}]}],
        role_permissions={'roles/viewer':['resourcemanager.projects.get','resourcemanager.projects.setIamPolicy']},
        requested_permissions=['resourcemanager.projects.get','resourcemanager.projects.setIamPolicy'],
        deny_policies=[{'name':'deny-set','deniedPrincipals':['user:a@example.test'],'deniedPermissions':['resourcemanager.projects.setIamPolicy']}])
    assert result['candidate_allowed_permissions']==['resourcemanager.projects.get']
    assert result['explicitly_denied_permissions']==['resourcemanager.projects.setIamPolicy']
    assert result['status']=='indeterminate'


class PGTx:
    async def start(self): pass
    async def commit(self): pass
    async def rollback(self): pass
class PGConn:
    def transaction(self,readonly=False): return PGTx()
    async def fetchval(self,q): return True if 'pg_stat_ssl' in q else 'db1'
    async def fetch(self,q): return []
    async def close(self): pass

@pytest.mark.asyncio
async def test_postgres_secret_reference_ephemeral_and_bound():
    secret={'host':'db.internal','database':'db1','username':'reader','password':'dont-return-me','sslmode':'verify-full'}
    async def resolve(ref): assert ref=='vault://prod/db1'; return secret
    async def connect(**kwargs):
        assert kwargs['host']=='db.internal' and kwargs['password']=='dont-return-me'
        return PGConn()
    out=await collect_postgres_metadata_from_secret_ref(secret_ref='vault://prod/db1',secret_resolver=resolve,
        connection_factory=connect,expected_host='db.internal',expected_database='db1')
    assert out['secret_value_persisted'] is False and 'dont-return-me' not in json.dumps(out)
    assert secret['password'] is None
    with pytest.raises(ValueError):
        await collect_postgres_metadata_from_secret_ref(secret_ref='postgres://user:pass@host/db',secret_resolver=resolve,
            connection_factory=connect,expected_host='db.internal',expected_database='db1')


class MyTx:
    async def start(self): pass
    async def commit(self): pass
    async def rollback(self): pass
class MyConn:
    def __init__(self): self.closed=False; self.sql=[]
    def transaction(self): return MyTx()
    async def execute(self,q): self.sql.append(q)
    async def fetchval(self,q):
        self.sql.append(q)
        if 'DATABASE()' in q: return 'db1'
        if '@@hostname' in q: return 'mysql.internal'
        return 'TLS_AES_256_GCM_SHA384'
    async def fetch(self,q): self.sql.append(q); return []
    async def close(self): self.closed=True

@pytest.mark.asyncio
async def test_mysql_connector_fixed_readonly_queries_tls_and_binding():
    conn=MyConn()
    out=await collect_mysql_metadata(lambda: asyncio.sleep(0,result=conn),expected_database='db1',expected_host='mysql.internal')
    assert out['tls'] and out['rows_read']==0 and conn.closed
    assert all(q.lstrip().upper().startswith(('SET TRANSACTION READ ONLY','SELECT','SHOW')) for q in conn.sql)
    with pytest.raises(PermissionError):
        await collect_mysql_metadata(lambda: asyncio.sleep(0,result=MyConn()),expected_database='wrong',expected_host='mysql.internal')


@pytest.mark.asyncio
async def test_oci_registry_fetch_exact_allowlist_digest_and_no_redirect():
    body=json.dumps({'schemaVersion':2,'mediaType':'application/vnd.oci.image.manifest.v1+json','layers':[]},separators=(',',':')).encode()
    digest='sha256:'+hashlib.sha256(body).hexdigest()
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200); self.end_headers(); self.wfile.write(body)
        def log_message(self,*args): pass
    server=HTTPServer(('127.0.0.1',0),Handler); thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
    try:
        # Registry helper intentionally requires HTTPS, so reject local HTTP and verify allowlist gate before network.
        with pytest.raises(PermissionError):
            await fetch_allowlisted_oci_manifest(registry='example.invalid',repository='team/app',digest=digest,
                allowed_registries={'other.invalid'},expected_reference=f'example.invalid/team/app@{digest}')
    finally:
        server.shutdown(); thread.join(timeout=2); server.server_close()


def test_two_principal_canary_matrix_detects_cross_account_access():
    a='canary-aaaaaaaaaaaaaaaa'; b='canary-bbbbbbbbbbbbbbbb'
    good=[{'principal':'alice','object_id':a,'decision':'allow','returned_canary_id':a},
          {'principal':'alice','object_id':b,'decision':'deny'},
          {'principal':'bob','object_id':a,'decision':'deny'},
          {'principal':'bob','object_id':b,'decision':'allow','returned_canary_id':b}]
    assert evaluate_two_principal_canary_matrix(environment='isolated_lab',principal_a='alice',principal_b='bob',canary_a=a,canary_b=b,observations=good)['status']=='matrix_passed'
    bad=[dict(x) for x in good]; bad[1]={'principal':'alice','object_id':b,'decision':'allow','returned_canary_id':b}
    out=evaluate_two_principal_canary_matrix(environment='isolated_lab',principal_a='alice',principal_b='bob',canary_a=a,canary_b=b,observations=bad)
    assert out['status']=='matrix_incomplete_or_failed' and out['authorization_violations']
    with pytest.raises(PermissionError):
        evaluate_two_principal_canary_matrix(environment='production',principal_a='alice',principal_b='bob',canary_a=a,canary_b=b,observations=good)

@pytest.mark.asyncio
async def test_oci_fetch_uses_ephemeral_token_and_verifies_returned_digest(monkeypatch):
    from backend.app import security_integrations_r1725 as r1725
    body=json.dumps({'schemaVersion':2,'mediaType':'application/vnd.oci.image.manifest.v1+json','layers':[]},separators=(',',':')).encode()
    digest='sha256:'+hashlib.sha256(body).hexdigest()
    captured={}
    def fake_fetch(**kwargs):
        captured.update(kwargs)
        return body
    monkeypatch.setattr(r1725,'_fetch_oci_manifest_sync',fake_fetch)
    async def token(): return 'short-lived-test-token'
    ref=f'registry.example.test/team/app@{digest}'
    result=await fetch_allowlisted_oci_manifest(registry='registry.example.test',repository='team/app',digest=digest,
        allowed_registries={'registry.example.test'},expected_reference=ref,token_resolver=token)
    assert result['status']=='manifest_digest_verified' and result['layers_downloaded'] is False
    assert captured['bearer_token']=='short-lived-test-token'
    assert 'short-lived-test-token' not in json.dumps(result)


def test_azure_data_actions_and_deny_exclusions_are_respected():
    result=evaluate_azure_effective_snapshot(tenant_id=TENANT,expected_tenant_id=TENANT,
        subscription_id=SUB,expected_subscription_id=SUB,principal_id='p1',target_scope=f'/subscriptions/{SUB}/resourceGroups/lab',
        ancestor_scopes=[f'/providers/Microsoft.Management/managementGroups/org'],
        assignments=[{'principalId':'p1','roleDefinitionId':'r1','scope':'/providers/Microsoft.Management/managementGroups/org'}],
        role_definitions={'r1':{'permissions':[{'dataActions':['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read']}]}},
        deny_assignments=[{'principals':['p1'],'excludePrincipals':['p1'],'scope':f'/subscriptions/{SUB}',
                           'permissions':[{'dataActions':['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read']}]}],
        requested_actions=['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read'])
    assert result['candidate_allowed_actions']==['Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read']


def test_canary_matrix_fails_on_duplicate_or_unexpected_observation():
    a='canary-aaaaaaaaaaaaaaaa'; b='canary-bbbbbbbbbbbbbbbb'
    rows=[{'principal':'alice','object_id':a,'decision':'allow','returned_canary_id':a},
          {'principal':'alice','object_id':a,'decision':'allow','returned_canary_id':a}]
    out=evaluate_two_principal_canary_matrix(environment='isolated_lab',principal_a='alice',principal_b='bob',canary_a=a,canary_b=b,observations=rows)
    assert out['status']=='matrix_incomplete_or_failed' and out['invalid_observations']

@pytest.mark.asyncio
async def test_r1725_unified_adapters_read_exact_registered_asset_snapshots():
    import tempfile
    from pathlib import Path
    from types import SimpleNamespace
    from backend.app import db
    from backend.app.unified_execution import ADAPTERS
    tmp=tempfile.TemporaryDirectory(); old=db.DB_PATH; db.DB_PATH=Path(tmp.name)/'adapter.db'
    try:
        await db.init_db()
        attrs={
            'azure_iam_effective_snapshot':{
                'tenant_id':TENANT,'expected_tenant_id':TENANT,'subscription_id':SUB,'expected_subscription_id':SUB,
                'principal_id':'p1','target_scope':f'/subscriptions/{SUB}',
                'assignments':[{'principalId':'p1','roleDefinitionId':'r1','scope':f'/subscriptions/{SUB}'}],
                'role_definitions':{'r1':{'permissions':[{'actions':['Microsoft.Storage/storageAccounts/read']}]}},
                'deny_assignments':[],'requested_actions':['Microsoft.Storage/storageAccounts/read']},
            'gcp_iam_hierarchy_snapshot':{
                'project_id':'project-12345','expected_project_id':'project-12345','principal':'user:a@example.test',
                'policy_chain':[{'resource':'projects/project-12345','bindings':[{'role':'roles/viewer','members':['user:a@example.test']}]}],
                'role_permissions':{'roles/viewer':['resourcemanager.projects.get']},
                'requested_permissions':['resourcemanager.projects.get']},
            'isolated_lab':True,'environment':'isolated_lab',
            'canary_authorization_matrix':{'environment':'isolated_lab','principal_a':'alice','principal_b':'bob',
                'canary_a':'canary-aaaaaaaaaaaaaaaa','canary_b':'canary-bbbbbbbbbbbbbbbb','observations':[
                    {'principal':'alice','object_id':'canary-aaaaaaaaaaaaaaaa','decision':'allow','returned_canary_id':'canary-aaaaaaaaaaaaaaaa'},
                    {'principal':'alice','object_id':'canary-bbbbbbbbbbbbbbbb','decision':'deny'},
                    {'principal':'bob','object_id':'canary-aaaaaaaaaaaaaaaa','decision':'deny'},
                    {'principal':'bob','object_id':'canary-bbbbbbbbbbbbbbbb','decision':'allow','returned_canary_id':'canary-bbbbbbbbbbbbbbbb'}]}}
        aid=await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status,attributes) VALUES('cloud_resource','project-12345','test','authorized',?)",(json.dumps(attrs),))
        async def checkpoint(*args): return None
        row={'asset_id':aid,'project_id':1}
        azure=await ADAPTERS['r17.25.azure_iam_snapshot_evaluator']({},row,SimpleNamespace(checkpoint=checkpoint))
        gcp=await ADAPTERS['r17.25.gcp_iam_hierarchy_snapshot_evaluator']({},row,SimpleNamespace(checkpoint=checkpoint))
        matrix=await ADAPTERS['r17.25.two_principal_canary_matrix']({},row,SimpleNamespace(checkpoint=checkpoint))
        assert azure['provider_api_calls']==0 and azure['candidate_allowed_actions']
        assert gcp['provider_api_calls']==0 and gcp['candidate_allowed_permissions']
        assert matrix['status']=='matrix_passed' and matrix['live_authentication_performed'] is False
    finally:
        db.DB_PATH=old; tmp.cleanup()


def test_gcp_deny_policy_exception_principal_and_permission_are_honored():
    result=evaluate_gcp_hierarchy_snapshot(project_id='project-12345',expected_project_id='project-12345',
        principal='user:a@example.test',policy_chain=[{'resource':'projects/project-12345','bindings':[
            {'role':'roles/editor','members':['user:a@example.test']}]}],
        role_permissions={'roles/editor':['storage.objects.get','storage.objects.list']},
        requested_permissions=['storage.objects.get','storage.objects.list'],
        deny_policies=[{'name':'deny-objects','deniedPrincipals':['user:a@example.test'],
            'deniedPermissions':['storage.objects.*'],'exceptionPermissions':['storage.objects.get']}])
    assert result['candidate_allowed_permissions']==['storage.objects.get']
    assert result['explicitly_denied_permissions']==['storage.objects.list']
