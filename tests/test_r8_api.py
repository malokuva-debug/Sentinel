import os, tempfile, unittest, asyncio, datetime
from pathlib import Path
from unittest.mock import patch, AsyncMock
os.environ['SENTINEL_TESTING']='1'
from fastapi.testclient import TestClient
from backend.app import db, main

class R8ApiTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(); self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR
  db.DB_PATH=Path(self.temp.name)/'sentinel.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.temp.name)
  self.client=TestClient(main.app); self.client.__enter__()
  expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
  self.did=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('r8.pdf','/tmp/r8.pdf','d'*64,'infra.test','Client','R8-01',expiry,'Operator','approved')))
  p=self.client.post('/api/r5/projects',json={'name':'R8 infrastructure','client':'Client','assessment_type':'infrastructure','authorization_document_id':self.did,'scope':['infra.test'],'status':'active'})
  self.assertEqual(p.status_code,200,p.text); self.pid=p.json()['id']
  a=self.client.post(f'/api/r5/projects/{self.pid}/assets',json={'asset_type':'domain','identifier':'infra.test'})
  self.assertEqual(a.status_code,200,a.text); self.aid=a.json()['asset_id']
 def tearDown(self):
  self.client.__exit__(None,None,None); db.DB_PATH=self.old_db; main.DB_PATH=self.old_main_db; main.DATA_DIR=self.old_data; self.temp.cleanup()
 def test_scoped_network_inventory_graph_and_database_profile(self):
  fake={'host':'infra.test','port':22,'state':'open','resolved_address':'192.0.2.10','tls':None,'observed_at':'2026-11-26T00:00:00Z','method':'TCP connect only; no application payload sent'}
  with patch('backend.app.infrastructure_r8.observe_tcp',new=AsyncMock(return_value=fake)):
   scan=self.client.post(f'/api/r8/projects/{self.pid}/network/assess',json={'asset_id':self.aid,'ports':[22]})
  self.assertEqual(scan.status_code,200,scan.text); self.assertEqual(scan.json()['open_count'],1)
  graph=self.client.get(f'/api/r8/projects/{self.pid}/graph'); self.assertEqual(graph.status_code,200); self.assertEqual(graph.json()['edge_count'],1)
  inv=self.client.get(f'/api/r8/projects/{self.pid}/inventory').json(); self.assertEqual(len(inv['services']),1); self.assertEqual(inv['services'][0]['service_name'],'ssh')
  correlated=asyncio.run(db.rows("SELECT f.title,e.source_tool FROM r6_findings f JOIN r6_finding_evidence e ON e.finding_id=f.id WHERE f.project_id=? AND f.dedup_key LIKE 'r8:exposed:%'",(self.pid,)))
  self.assertEqual(correlated[0]['source_tool'],'SENTINEL R8')
  self.assertEqual(self.client.post(f'/api/r8/projects/{self.pid}/network/assess',json={'asset_id':999999,'ports':[22]}).status_code,403)
  self.assertEqual(self.client.post(f'/api/r8/projects/{self.pid}/network/assess',json={'asset_id':self.aid,'ports':[4444]}).status_code,400)
  prof=self.client.post(f'/api/r8/projects/{self.pid}/databases/profiles',json={'asset_id':self.aid,'engine':'postgresql','port':5432,'database_name':'inventory','authentication_mode':'not_assessed'})
  self.assertEqual(prof.status_code,200,prof.text); self.assertFalse(prof.json()['credentials_stored'])
  self.assertEqual(self.client.get(f'/api/r8/projects/{self.pid}/graph').json()['edge_count'],2)
 def test_inventory_import_redacts_secrets_and_checks_scope(self):
  r=self.client.post(f'/api/r8/projects/{self.pid}/inventory/import',json={'asset_id':self.aid,'source':'local-fixture','inventory_type':'docker','items':[{'name':'web','password':'dont-store','image':'example/web:1','metadata':{'access_token':'nested-secret'}}]})
  self.assertEqual(r.status_code,200,r.text)
  evidence=asyncio.run(db.rows('SELECT evidence_json FROM r8_observations WHERE project_id=?',(self.pid,)))[0]['evidence_json']
  self.assertNotIn('dont-store',evidence); self.assertNotIn('nested-secret',evidence); self.assertIn('[REDACTED]',evidence)
  self.assertEqual(self.client.post(f'/api/r8/projects/{self.pid}/inventory/import',json={'asset_id':99999,'source':'fixture','inventory_type':'docker','items':[{'name':'x'}]}).status_code,403)
 def test_revoked_authorization_blocks_r8(self):
  asyncio.run(db.execute("UPDATE authorization_documents SET status='revoked' WHERE id=?",(self.did,)))
  self.assertEqual(self.client.get(f'/api/r8/projects/{self.pid}/inventory').status_code,403)
 def test_adapter_catalog_and_database_engine_port_validation(self):
  self.assertEqual(self.client.get('/api/r8/adapters').status_code,200)
  coverage=self.client.get('/api/r8/coverage').json(); self.assertIn('scoped_tcp_service_inventory',coverage['implemented']); self.assertIn('aws',coverage['adapter_readiness_only'])
  bad=self.client.post(f'/api/r8/projects/{self.pid}/databases/profiles',json={'asset_id':self.aid,'engine':'postgresql','port':3306})
  self.assertEqual(bad.status_code,400)

 def test_network_review_is_unverified_and_readonly(self):
  result=self.client.post(f'/api/r8/projects/{self.pid}/network/reviews',json={'asset_id':self.aid,'review_type':'segmentation','title':'Management VLAN review','evidence':{'diagram':'reviewed','api_token':'do-not-store'}})
  self.assertEqual(result.status_code,200,result.text); self.assertFalse(result.json()['verified']); self.assertFalse(result.json()['configuration_changed'])
  observation=asyncio.run(db.rows('SELECT evidence_json,status FROM r8_observations WHERE project_id=?',(self.pid,)))[0]
  self.assertEqual(observation['status'],'operator_review'); self.assertNotIn('do-not-store',observation['evidence_json'])
  denied=self.client.post(f'/api/r8/projects/{self.pid}/network/reviews',json={'asset_id':99999,'review_type':'segmentation','title':'Out of scope','evidence':{}})
  self.assertEqual(denied.status_code,403)

if __name__=='__main__': unittest.main()
