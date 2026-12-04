import json
from unittest.mock import patch
import pytest
from backend.app import infrastructure_r175 as r

def test_udp_allowlist_and_bounds():
    import asyncio
    with pytest.raises(ValueError): asyncio.run(r.udp_check('example.test', 9999))
    with pytest.raises(ValueError): asyncio.run(r.udp_check('example.test', 53, 5))

def test_dns_hostname_validation():
    with pytest.raises(ValueError): r.resolve_dns('bad..example')
    with patch.object(r.socket, 'getaddrinfo', return_value=[(2,1,6,'',('192.0.2.5',0))]):
        out=r.resolve_dns('example.test')
    assert out['addresses']==['192.0.2.5'] and out['source']=='system resolver'
    assert out['verification'].endswith('not validated')

def test_tls_rejects_unapproved_port():
    import asyncio
    with pytest.raises(ValueError): asyncio.run(r.tls_assess('example.test', 25))

def test_bounded_command_missing_tool(monkeypatch):
    monkeypatch.setattr(r.shutil,'which',lambda _:None)
    out=r.bounded_command(['kubectl','get','pods'])
    assert out['status']=='unavailable'

def test_bounded_command_rejects_shell_or_bad_bounds():
    with pytest.raises(r.AdapterError): r.bounded_command(['echo','x'],timeout=999)

def test_container_runtime_allowlist():
    with pytest.raises(ValueError): r.container_inventory('containerd')

def test_kubernetes_context_validation():
    with pytest.raises(ValueError): r.kubernetes_inventory(context='--insecure-skip-tls-verify')

def test_cloud_provider_allowlist_and_scope_validation():
    with pytest.raises(ValueError): r.cloud_inventory('unknown')
    with pytest.raises(ValueError): r.cloud_inventory('aws_ec2','not-an-account')
    with pytest.raises(ValueError): r.cloud_inventory('gcp_compute','BAD')

def test_secret_free_cloud_result_when_tool_missing(monkeypatch):
    monkeypatch.setattr(r.shutil,'which',lambda _:None)
    out=r.cloud_inventory('gcp_compute','project-12345')
    assert out['status']=='unavailable'
    assert 'credential' not in json.dumps(out).lower()

def test_active_directory_ldif_normalizes_kerberos_metadata_and_risk():
    from backend.app.identity_r10 import normalize_ad_ldif, analyze_risk, normalize_inventory
    records=[{'dn':['CN=svc,DC=example,DC=test'],'objectclass':['top','person','user'],'cn':['svc'],
              'samaccountname':['svc'],'useraccountcontrol':['4194304'],'msds-supportedencryptiontypes':['4'],
              'serviceprincipalname':['HTTP/app.example.test']}]
    normalized=normalize_ad_ldif(records,'example.test')
    findings=analyze_risk(normalize_inventory('test','active_directory',normalized))
    checks={x['check_id'] for x in findings}
    assert 'identity.kerberos_no_preauth' in checks
    assert 'identity.kerberos_legacy_encryption' in checks

def test_identity_normalizer_deduplicates_paginated_principals_groups_and_edges():
    from backend.app.identity_r10 import normalize_inventory
    payload={'users':[{'id':'u1','displayName':'User One'},{'id':'u1','displayName':'User One Updated'}],
             'groups':[{'id':'g1','displayName':'Admins','members':['u1']},{'id':'g1','displayName':'Admins','members':['u2']}],
             'relationships':[{'source_type':'principal','source_id':'u1','relation':'member_of','target_type':'group','target_id':'g1'},
                              {'source_type':'principal','source_id':'u1','relation':'member_of','target_type':'group','target_id':'g1'}]}
    out=normalize_inventory('test','active_directory',payload)
    assert len(out['principals'])==2 # u1 and relationship-referenced u2
    assert len(out['groups'])==1
    assert {e['source_id'] for e in out['relationships']}=={'u1','u2'}
    assert len(out['relationships'])==2

def test_r175_execution_adapters_are_registered():
    from backend.app.unified_execution import ADAPTERS
    for name in ('r8.dns_assessment','r8.udp_assessment','r8.tls_assessment','r8.container_inventory','r8.kubernetes_inventory','r8.cloud_inventory'):
        assert name in ADAPTERS

def test_cli_throttling_is_retried_bounded(monkeypatch):
    from types import SimpleNamespace
    calls=[]
    monkeypatch.setattr(r.shutil,'which',lambda _: '/usr/bin/fake')
    def run(*args,**kwargs):
        calls.append(1)
        if len(calls)==1: return SimpleNamespace(returncode=1,stdout=b'',stderr=b'TooManyRequests 429')
        return SimpleNamespace(returncode=0,stdout=b'{"ok":true}',stderr=b'')
    monkeypatch.setattr(r.subprocess,'run',run)
    out=r.bounded_command(['fake','list'])
    assert out['status']=='ok' and out['attempts']==2 and len(calls)==2

def test_cli_permission_and_expired_credential_errors_are_not_retried(monkeypatch):
    from types import SimpleNamespace
    calls=[]
    monkeypatch.setattr(r.shutil,'which',lambda _: '/usr/bin/fake')
    monkeypatch.setattr(r.subprocess,'run',lambda *a,**k:(calls.append(1) or SimpleNamespace(returncode=1,stdout=b'',stderr=b'ExpiredCredentials: AccessToken=verysecret')))
    out=r.bounded_command(['fake','list'])
    assert out['status']=='error' and len(calls)==1
    assert 'verysecret' not in out['stderr']

def test_container_inventory_is_batched_and_capped(monkeypatch):
    ids=[f'{i:064x}' for i in range(501)]
    def fake(argv,**kwargs):
        if argv[0]=='docker' and argv[1]=='version': return {'status':'ok','stdout':'{"Version":"test"}'}
        if argv[1]=='ps': return {'status':'ok','stdout':'\n'.join(json.dumps({'ID':x,'Names':'c'+str(i)}) for i,x in enumerate(ids))}
        if argv[1]=='image' and argv[2]=='inspect':
            imgs=[{'Id':x,'RepoTags':['fixture:latest'],'RepoDigests':[],'Created':'2026-01-01','Os':'linux','Architecture':'amd64','Size':1234} for x in argv[3:]]
            return {'status':'ok','stdout':json.dumps(imgs)}
        if argv[1]=='inspect':
            objs=[{'Id':x,'Image':'sha256:'+str(i),'Config':{'Image':'fixture'},'HostConfig':{},'NetworkSettings':{},'Mounts':[]} for i,x in enumerate(argv[2:])]
            return {'status':'ok','stdout':json.dumps(objs)}
        raise AssertionError(argv)
    monkeypatch.setattr(r,'bounded_command',fake)
    out=r.container_inventory('docker')
    assert out['status']=='ok' and out['container_count']==500 and out['truncated'] is True
    assert out['containers'][0]['image_metadata']['architecture']=='amd64'

def test_graph_continuation_links_are_same_origin_https_only():
    from backend.app.identity_r10 import valid_graph_next_link
    assert valid_graph_next_link('https://graph.microsoft.com/v1.0/users?$skiptoken=abc')
    assert not valid_graph_next_link('http://graph.microsoft.com/v1.0/users')
    assert not valid_graph_next_link('https://evil.example/v1.0/users')
    assert not valid_graph_next_link('https://graph.microsoft.com.evil.example/v1.0/users')

def test_dns_network_failure_is_reported_not_raised(monkeypatch):
    def fail(*a,**k): raise OSError('network unreachable')
    monkeypatch.setattr(r.socket,'getaddrinfo',fail)
    out=r.resolve_dns('example.test')
    assert out['status']=='error' and out['error_class']=='OSError'

def test_cloud_permission_denied_is_not_retried(monkeypatch):
    from types import SimpleNamespace
    calls=[]
    monkeypatch.setattr(r.shutil,'which',lambda _: '/usr/bin/fake')
    monkeypatch.setattr(r.subprocess,'run',lambda *a,**k:(calls.append(1) or SimpleNamespace(returncode=1,stdout=b'',stderr=b'AccessDenied: not authorized')))
    out=r.bounded_command(['fake','describe'])
    assert out['status']=='error' and out['attempts']==1 and len(calls)==1


def test_r175_adapters_are_assessment_plan_eligible():
    from backend.app.assessment_orchestration_r174 import OPERATIONS
    for name in ('r8.dns_assessment','r8.udp_assessment'):
        assert name in OPERATIONS['discovery']
    for name in ('r8.tls_assessment','r8.container_inventory','r8.kubernetes_inventory','r8.cloud_inventory','r10.connector_read'):
        assert name in OPERATIONS['assessment']

def test_tls_failure_is_explicit_when_socket_cannot_connect(monkeypatch):
    import asyncio
    from backend.app import infrastructure_r8
    monkeypatch.setattr(infrastructure_r8,'safe_addresses',lambda host:['192.0.2.44'])
    def fail(*a,**k): raise ConnectionRefusedError()
    monkeypatch.setattr(r.socket,'create_connection',fail)
    out=asyncio.run(r.tls_assess('tls.example.test',443))
    assert out['status']=='verification_failed' and out['chain_verification']=='not verified'

def test_entra_collection_warnings_are_retained_as_policy_evidence():
    from backend.app.identity_r10 import normalize_inventory
    out=normalize_inventory('entra cli','entra_id',{'users':[],'collection_warnings':[{'collection':'role_assignments','status':'permission_or_cli_error'}]})
    assert any(x.get('collection_warning',{}).get('collection')=='role_assignments' for x in out['policies'])
