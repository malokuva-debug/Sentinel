import os
os.environ["SENTINEL_TESTING"]="1"
import unittest
from backend.app import identity_r10 as ident

class R10NormalizationTests(unittest.TestCase):
 def test_ad_normalizes_users_groups_and_trusts(self):
  data=ident.normalize_inventory('fixture','active_directory',{'users':[{'id':'S-1','displayName':'Alice','adminCount':1,'password':'do-not-store'}],'groups':[{'id':'G-1','name':'Domain Admins','members':['S-1']}],'trusts':[{'name':'child.example'}],'domains':[{'dnsRoot':'example.test'}]})
  self.assertEqual(data['principals'][0]['external_id'],'S-1')
  self.assertTrue(data['principals'][0]['privileged'])
  self.assertNotIn('do-not-store',str(data))
  self.assertEqual(data['relationships'][0]['relation'],'member_of')
  self.assertEqual(data['resources'][0]['kind'],'domains')
 def test_aws_iam_cli_response_shapes(self):
  data=ident.normalize_inventory('aws-cli','aws_iam',{'UserDetailList':[{'UserName':'alice','UserId':'U1'}],'GroupDetailList':[{'GroupName':'Admins','GroupId':'G1','Users':[{'UserName':'alice','UserId':'U1'}]}],'RoleDetailList':[{'RoleName':'AdminRole','Arn':'arn:aws:iam::123:role/AdminRole'}],'Policies':[{'Arn':'arn:policy','PolicyName':'AdministratorAccess'}]})
  self.assertEqual(len(data['principals']),2)
  self.assertEqual(len(data['groups']),1)
  self.assertTrue(data['relationships'])
 def test_gcp_iam_bindings_create_privilege_edges(self):
  data=ident.normalize_inventory('gcp','gcp_iam',{'bindings':[{'role':'roles/owner','members':['user:alice@example.test','serviceAccount:svc@example.test']}]})
  self.assertEqual(len(data['relationships']),2)
  self.assertTrue(all(x['privileged'] for x in data['principals']))
 def test_secret_fields_are_redacted(self):
  data=ident.normalize_inventory('fixture','generic',{'users':[{'id':'u1','displayName':'Alice','clientSecret':'abc','accessKey':'123'}]})
  self.assertNotIn('abc',str(data)); self.assertNotIn('123',str(data))
 def test_risk_flags_privilege_mfa_and_sensitive_group(self):
  data=ident.normalize_inventory('fixture','active_directory',{'users':[{'id':'u1','displayName':'Alice','isGlobalAdmin':True,'mfaEnabled':False}],'groups':[{'id':'g1','name':'Domain Admins'}]})
  codes={x['check_id'] for x in ident.analyze_risk(data)}
  self.assertIn('identity.privileged_principal',codes)
  self.assertIn('identity.mfa_missing',codes)
  self.assertIn('identity.sensitive_group',codes)
 def test_ldif_parser_and_active_directory_normalization(self):
  ldif='''dn: CN=Alice,OU=Users,DC=example,DC=test
objectClass: top
objectClass: person
objectClass: user
cn: Alice
sAMAccountName: alice
adminCount: 1
userAccountControl: 512

dn: CN=Admins,OU=Groups,DC=example,DC=test
objectClass: top
objectClass: group
cn: Admins
member: CN=Alice,OU=Users,DC=example,DC=test

dn: CN=DC01,OU=Domain Controllers,DC=example,DC=test
objectClass: top
objectClass: computer
cn: DC01
userAccountControl: 8192

dn: DC=example,DC=test
objectClass: top
objectClass: domainDNS
minPwdLength: 6
pwdHistoryLength: 0
lockoutThreshold: 0

'''
  records=ident.parse_ldif(ldif)
  normalized=ident.normalize_ad_ldif(records,'example.test')
  self.assertEqual(normalized['users'][0]['SamAccountName'],'alice')
  self.assertEqual(normalized['groups'][0]['members'][0],'CN=Alice,OU=Users,DC=example,DC=test')
  self.assertEqual(normalized['domain_controllers'][0]['name'],'DC01')
  self.assertEqual(normalized['policies'][0]['minPwdLength'],'6')
 def test_unknown_provider_rejected(self):
  with self.assertRaises(ValueError): ident.normalize_inventory('x','unknown',{})
 def test_invalid_root_rejected(self):
  with self.assertRaises(ValueError): ident.normalize_inventory('x','generic','null')
 def test_connector_catalog_never_claims_missing_cli(self):
  from unittest.mock import patch
  with patch.object(ident.shutil,'which',return_value=None):
   catalog=ident.connector_catalog()
  self.assertFalse(catalog['connectors']['aws_iam']['available'])
  self.assertFalse(catalog['connectors']['entra_id']['available'])
  self.assertFalse(catalog['connectors']['gcp_iam']['available'])

if __name__=='__main__': unittest.main()

class R10ApiTests(unittest.TestCase):
 def setUp(self):
  import asyncio, datetime, tempfile
  from pathlib import Path
  from fastapi.testclient import TestClient
  from backend.app import db, main
  self.asyncio=asyncio; self.db=db; self.main=main; self.temp=tempfile.TemporaryDirectory(); self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR; self.old_key=main.REVIEWER_KEY
  db.DB_PATH=Path(self.temp.name)/'sentinel.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.temp.name); main.REVIEWER_KEY='r10-test-reviewer-key'
  self.client=TestClient(main.app); self.client.__enter__()
  expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
  self.did=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('r10.pdf','/tmp/r10.pdf','f'*64,'example.test','Client','R10-01',expiry,'Uploader','approved')))
  p=self.client.post('/api/r5/projects',json={'name':'R10 identity lab','client':'Client','assessment_type':'identity','authorization_document_id':self.did,'scope':['example.test'],'status':'active'})
  self.assertEqual(p.status_code,200,p.text); self.pid=p.json()['id']
  self.aid=asyncio.run(db.execute("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status,attributes) VALUES('identity_domain','example.test','Example AD','r10-test','authorized','{}')"))
  asyncio.run(db.execute('INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,?)',(self.pid,self.aid,'in_scope')))
 def tearDown(self):
  self.client.__exit__(None,None,None); self.db.DB_PATH=self.old_db; self.main.DB_PATH=self.old_main_db; self.main.DATA_DIR=self.old_data; self.main.REVIEWER_KEY=self.old_key; self.temp.cleanup()
 def grant(self):
  return self.client.post(f'/api/r10/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},json={'asset_id':self.aid,'provider':'active_directory','exact_identifier':'example.test','operations':['inventory_import'],'reviewer':'Independent Reviewer'})
 def test_exact_permission_and_import_are_enforced(self):
  payload={'asset_id':self.aid,'provider':'active_directory','source':'fixture','operator':'Directory Auditor','confirmation':'IMPORT ACTIVE_DIRECTORY INVENTORY example.test','payload':{'users':[{'id':'S-1','displayName':'Alice','adminCount':1}],'groups':[{'id':'G-1','name':'Domain Admins','members':['S-1']}],'domains':[{'dnsRoot':'example.test'}]}}
  denied=self.client.post(f'/api/r10/projects/{self.pid}/inventory/import',json=payload); self.assertEqual(denied.status_code,403)
  wrong=self.client.post(f'/api/r10/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},json={'asset_id':self.aid,'provider':'active_directory','exact_identifier':'other.test','operations':['inventory_import'],'reviewer':'Independent Reviewer'}); self.assertEqual(wrong.status_code,403)
  grant=self.grant(); self.assertEqual(grant.status_code,200,grant.text)
  bad={**payload,'confirmation':'wrong'}; self.assertEqual(self.client.post(f'/api/r10/projects/{self.pid}/inventory/import',json=bad).status_code,400)
  ok=self.client.post(f'/api/r10/projects/{self.pid}/inventory/import',json=payload); self.assertEqual(ok.status_code,200,ok.text)
  self.assertEqual(ok.json()['counts']['principals'],1)
  self.assertEqual(len(self.client.get(f'/api/r10/projects/{self.pid}/graph').json()['nodes']),3)
  self.assertGreaterEqual(len(self.client.get(f'/api/r10/projects/{self.pid}/findings').json()['findings']),2)
 def test_revoked_permission_and_revoked_document_block_import(self):
  grant=self.grant(); self.assertEqual(grant.status_code,200,grant.text); pid=grant.json()['permission_ids'][0]
  rev=self.client.post(f'/api/r10/projects/{self.pid}/permissions/{pid}/revoke',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},data={'reviewer':'Independent Reviewer','notes':'revoked test'}); self.assertEqual(rev.status_code,200)
  payload={'asset_id':self.aid,'provider':'active_directory','source':'fixture','operator':'Tester','confirmation':'IMPORT ACTIVE_DIRECTORY INVENTORY example.test','payload':{'users':[]}}
  self.assertEqual(self.client.post(f'/api/r10/projects/{self.pid}/inventory/import',json=payload).status_code,403)
  self.asyncio.run(self.db.execute("UPDATE authorization_documents SET status='revoked' WHERE id=?",(self.did,)))
  self.assertEqual(self.client.post(f'/api/r10/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},json={'asset_id':self.aid,'provider':'active_directory','exact_identifier':'example.test','operations':['inventory_import'],'reviewer':'Independent Reviewer'}).status_code,403)
 def test_live_connector_requires_separate_connector_read_permission(self):
  payload={'asset_id':self.aid,'operation':'connector_read','operator':'Directory Auditor','confirmation':'READ ACTIVE_DIRECTORY IDENTITY example.test','details':{}}
  denied=self.client.post(f'/api/r10/projects/{self.pid}/connectors/read?provider=active_directory',json=payload)
  self.assertEqual(denied.status_code,403)
  bad=self.client.post(f'/api/r10/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},json={'asset_id':self.aid,'provider':'active_directory','exact_identifier':'example.test','operations':['account_write'],'reviewer':'Independent Reviewer'})
  self.assertEqual(bad.status_code,400)
  grant=self.client.post(f'/api/r10/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},json={'asset_id':self.aid,'provider':'active_directory','exact_identifier':'example.test','operations':['connector_read'],'reviewer':'Independent Reviewer'})
  self.assertEqual(grant.status_code,200,grant.text)
  wrong_confirmation=self.client.post(f'/api/r10/projects/{self.pid}/connectors/read?provider=active_directory',json={**payload,'confirmation':'wrong'})
  self.assertEqual(wrong_confirmation.status_code,400)
 def test_uploader_cannot_grant_and_expired_document_denied(self):
  same=self.client.post(f'/api/r10/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},json={'asset_id':self.aid,'provider':'active_directory','exact_identifier':'example.test','operations':['inventory_import'],'reviewer':'Uploader'}); self.assertEqual(same.status_code,403)
  import datetime
  old=(datetime.date.today()-datetime.timedelta(days=1)).isoformat()
  self.asyncio.run(self.db.execute('UPDATE authorization_documents SET valid_until=? WHERE id=?',(old,self.did)))
  self.assertEqual(self.grant().status_code,403)
 def test_remediation_status_is_tracked_without_identity_mutation(self):
  self.assertEqual(self.grant().status_code,200)
  payload={'asset_id':self.aid,'provider':'active_directory','source':'fixture','operator':'Tester','confirmation':'IMPORT ACTIVE_DIRECTORY INVENTORY example.test','payload':{'users':[{'id':'S-1','displayName':'Admin','isPrivileged':True}]}}
  imported=self.client.post(f'/api/r10/projects/{self.pid}/inventory/import',json=payload); self.assertEqual(imported.status_code,200,imported.text)
  finding=self.client.get(f'/api/r10/projects/{self.pid}/findings').json()['findings'][0]
  tracked=self.client.post(f'/api/r10/projects/{self.pid}/findings/{finding["id"]}/remediation',json={'status':'in_progress','owner':'Identity Team','notes':'Review access','verification_evidence':''})
  self.assertEqual(tracked.status_code,200,tracked.text); self.assertFalse(tracked.json()['identity_configuration_changed'])
 def test_r1724_effective_permission_simulation_is_aws_only_and_asset_bound(self):
  invalid=self.client.post(f'/api/r10/projects/{self.pid}/permissions',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},json={'asset_id':self.aid,'provider':'active_directory','exact_identifier':'example.test','operations':['effective_permission_simulation'],'reviewer':'Independent Reviewer'})
  self.assertEqual(invalid.status_code,400)
  denied=self.client.post(f'/api/r10/projects/{self.pid}/effective-permissions/aws/simulate',json={'asset_id':self.aid,'provider':'aws_iam','principal_arn':'arn:aws:iam::123456789012:role/ReadOnly','resource_arn':'arn:aws:s3:::example-bucket','actions':['s3:GetObject'],'operator':'Cloud Auditor','confirmation':'SIMULATE AWS IAM arn:aws:iam::123456789012:role/ReadOnly ON arn:aws:s3:::example-bucket'})
  self.assertEqual(denied.status_code,403)
