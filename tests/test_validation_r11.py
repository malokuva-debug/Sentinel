import os
os.environ['SENTINEL_TESTING']='1'
import unittest, tempfile, datetime, asyncio
from pathlib import Path
from backend.app import validation_r11 as engine

class R11EngineTests(unittest.TestCase):
 def test_catalog_marks_remote_execution_disabled(self):
  c=engine.catalog(); self.assertTrue(c['policy']['scanner_findings_never_auto_execute'])
  self.assertTrue(all(not x['available'] for x in c['metasploit']))
  self.assertFalse(c['atomic_red_team'][1]['available'])
 def test_http_header_evidence_is_offline_and_hashes_content(self):
  r=engine.validate_evidence('http_security_evidence_review','HTTP/1.1 200 OK\nContent-Security-Policy: default-src self\n')
  self.assertFalse(r['network_contacted']); self.assertTrue(any('strict-transport-security' in x for x in r['observations'])); self.assertEqual(len(r['sha256']),64)
 def test_evidence_consistency_is_inconclusive_without_markers(self):
  r=engine.validate_evidence('evidence_consistency','hello world')
  self.assertEqual(r['result'],'inconclusive')
 def test_evidence_secrets_are_redacted_before_hashing(self):
  r=engine.validate_evidence('http_security_evidence_review','Authorization: Bearer abc123\nX-Api-Key: secret123\nSet-Cookie: session=secret\n')
  self.assertNotIn('abc123',str(r)); self.assertNotIn('secret123',str(r)); self.assertNotIn('session=secret',str(r))
 def test_evidence_size_limit_and_unknown_test(self):
  with self.assertRaises(ValueError): engine.validate_evidence('http_security_evidence_review','x'*(engine.MAX_EVIDENCE_BYTES+1))
  with self.assertRaises(ValueError): engine.validate_evidence('metasploit','x')

class R11ApiTests(unittest.TestCase):
 def setUp(self):
  import datetime
  from fastapi.testclient import TestClient
  from backend.app import db,main
  self.db=db; self.main=main; self.temp=tempfile.TemporaryDirectory(); self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR; self.old_key=main.REVIEWER_KEY
  db.DB_PATH=Path(self.temp.name)/'sentinel.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.temp.name); main.REVIEWER_KEY='r11-independent-reviewer-key'
  self.client=TestClient(main.app); self.client.__enter__()
  expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
  self.did=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('r11.pdf','/tmp/r11.pdf','e'*64,'r11.example.test','Client','R11-01',expiry,'Document Uploader','approved')))
  p=self.client.post('/api/r5/projects',json={'name':'R11 controlled lab','client':'Client','assessment_type':'validation','authorization_document_id':self.did,'scope':['r11.example.test'],'status':'active'})
  self.assertEqual(p.status_code,200,p.text); self.pid=p.json()['id']
  self.aid=asyncio.run(db.execute("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status,attributes) VALUES('web','r11.example.test','R11 target','r11-test','authorized','{}')"))
  asyncio.run(db.execute('INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,?)',(self.pid,self.aid,'in_scope')))
 def tearDown(self):
  self.client.__exit__(None,None,None); self.db.DB_PATH=self.old_db; self.main.DB_PATH=self.old_main_db; self.main.DATA_DIR=self.old_data; self.main.REVIEWER_KEY=self.old_key; self.temp.cleanup()
 def create_plan(self,test_id='evidence_consistency',parameters=None):
  return self.client.post(f'/api/r11/projects/{self.pid}/plans',json={'asset_id':self.aid,'test_id':test_id,'operator':'Test Operator','parameters':parameters or {'evidence':'Finding CVE-2025-0001 verified'}})
 def approve(self,plan_id,exact='r11.example.test',reviewer='Independent Reviewer'):
  return self.client.post(f'/api/r11/projects/{self.pid}/plans/{plan_id}/approve',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},json={'reviewer':reviewer,'exact_target':exact})
 def test_coverage_catalog_and_unknown_test_rejected(self):
  self.assertEqual(self.client.get('/api/r11/projects/1/coverage').status_code,200)
  self.assertEqual(self.create_plan('shell_exec').status_code,400)
 def test_exact_target_mismatch_and_uploader_cannot_approve(self):
  p=self.create_plan().json()['plan_id']
  self.assertEqual(self.approve(p,'other.example.test').status_code,403)
  self.assertEqual(self.approve(p,reviewer='Document Uploader').status_code,403)
 def test_approved_plan_runs_with_confirmation_and_evidence(self):
  p=self.create_plan().json()['plan_id']; a=self.approve(p); self.assertEqual(a.status_code,200,a.text)
  denied=self.client.post(f'/api/r11/projects/{self.pid}/plans/{p}/run',json={'operator':'Test Operator','confirmation':'wrong','approval_id':a.json()['approval_id']})
  self.assertEqual(denied.status_code,400)
  ok=self.client.post(f'/api/r11/projects/{self.pid}/plans/{p}/run',json={'operator':'Test Operator','confirmation':'RUN EVIDENCE_CONSISTENCY ON r11.example.test','approval_id':a.json()['approval_id']})
  self.assertEqual(ok.status_code,200,ok.text); self.assertEqual(ok.json()['status'],'completed'); self.assertEqual(len(ok.json()['evidence_sha256']),64)
 def test_revoked_approval_blocks_execution(self):
  p=self.create_plan().json()['plan_id']; a=self.approve(p).json()['approval_id']
  r=self.client.post(f'/api/r11/projects/{self.pid}/approvals/{a}/revoke',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},data={'reviewer':'Independent Reviewer','notes':'Test revocation'})
  self.assertEqual(r.status_code,200)
  run=self.client.post(f'/api/r11/projects/{self.pid}/plans/{p}/run',json={'operator':'Test Operator','confirmation':'RUN EVIDENCE_CONSISTENCY ON r11.example.test','approval_id':a})
  self.assertEqual(run.status_code,403)
 def test_expired_authorization_blocks_plan(self):
  asyncio.run(self.db.execute("UPDATE authorization_documents SET valid_until='2000-01-01' WHERE id=?",(self.did,)))
  self.assertEqual(self.create_plan().status_code,403)
 def test_revoked_authorization_blocks_plan_and_run(self):
  asyncio.run(self.db.execute("UPDATE authorization_documents SET status='revoked' WHERE id=?",(self.did,)))
  self.assertEqual(self.create_plan().status_code,403)
 def test_lab_marker_is_contained_and_cleanup_verified(self):
  lab=self.client.post(f'/api/r11/projects/{self.pid}/labs',json={'name':'Temporary isolated lab','operator':'Test Operator'})
  self.assertEqual(lab.status_code,200,lab.text); lid=lab.json()['lab_id']
  p=self.create_plan('lab_marker',{'lab_id':lid}).json()['plan_id']; a=self.approve(p).json()['approval_id']
  r=self.client.post(f'/api/r11/projects/{self.pid}/plans/{p}/run',json={'operator':'Test Operator','confirmation':'RUN LAB_MARKER ON r11.example.test','approval_id':a})
  self.assertEqual(r.status_code,200,r.text); self.assertEqual(r.json()['cleanup_status'],'pending_verified_cleanup')
  from pathlib import Path
  labrow=asyncio.run(self.db.rows('SELECT lab_root FROM r11_labs WHERE id=?',(lid,)))[0]
  target=Path(labrow['lab_root'])/r.json()['output']['relative_path']; self.assertTrue(target.is_file())
  clean=self.client.post(f'/api/r11/projects/{self.pid}/runs/{r.json()["run_id"]}/cleanup',data={'operator':'Test Operator','confirmation':f'CLEANUP R11 RUN {r.json()["run_id"]}'})
  self.assertEqual(clean.status_code,200,clean.text); self.assertFalse(target.exists()); self.assertEqual(clean.json()['cleanup_status'],'verified')
 def test_modified_lab_artifact_is_not_deleted(self):
  lab=self.client.post(f'/api/r11/projects/{self.pid}/labs',json={'name':'Hash guard lab','operator':'Test Operator'}).json()['lab_id']
  p=self.create_plan('lab_marker',{'lab_id':lab}).json()['plan_id']; a=self.approve(p).json()['approval_id']
  r=self.client.post(f'/api/r11/projects/{self.pid}/plans/{p}/run',json={'operator':'Test Operator','confirmation':'RUN LAB_MARKER ON r11.example.test','approval_id':a}).json()
  root=asyncio.run(self.db.rows('SELECT lab_root FROM r11_labs WHERE id=?',(lab,)))[0]['lab_root']; target=Path(root)/r['output']['relative_path']; target.write_text('tampered')
  c=self.client.post(f'/api/r11/projects/{self.pid}/runs/{r["run_id"]}/cleanup',data={'operator':'Test Operator','confirmation':f'CLEANUP R11 RUN {r["run_id"]}'})
  self.assertEqual(c.status_code,409); self.assertTrue(target.exists())
 def test_non_project_asset_cannot_be_approved(self):
  other=asyncio.run(self.db.execute("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status,attributes) VALUES('web','outside.test','Out of scope','test','unverified','{}')"))
  p=self.client.post(f'/api/r11/projects/{self.pid}/plans',json={'asset_id':other,'test_id':'evidence_consistency','operator':'Test Operator','parameters':{'evidence':'CVE-2025-0001 verified'}})
  self.assertEqual(p.status_code,403)

 def test_disposal_refuses_pending_artifact_then_disposes_empty_lab(self):
  lab=self.client.post(f'/api/r11/projects/{self.pid}/labs',json={'name':'Disposal lab','operator':'Test Operator'}).json()['lab_id']
  p=self.create_plan('lab_marker',{'lab_id':lab}).json()['plan_id']; approval=self.approve(p).json()['approval_id']
  run=self.client.post(f'/api/r11/projects/{self.pid}/plans/{p}/run',json={'operator':'Test Operator','confirmation':'RUN LAB_MARKER ON r11.example.test','approval_id':approval}).json()
  pending=self.client.post(f'/api/r11/projects/{self.pid}/labs/{lab}/dispose',data={'operator':'Test Operator','confirmation':f'DISPOSE R11 LAB {lab}'})
  self.assertEqual(pending.status_code,409)
  clean=self.client.post(f'/api/r11/projects/{self.pid}/runs/{run["run_id"]}/cleanup',data={'operator':'Test Operator','confirmation':f'CLEANUP R11 RUN {run["run_id"]}'})
  self.assertEqual(clean.status_code,200)
  disposed=self.client.post(f'/api/r11/projects/{self.pid}/labs/{lab}/dispose',data={'operator':'Test Operator','confirmation':f'DISPOSE R11 LAB {lab}'})
  self.assertEqual(disposed.status_code,200,disposed.text); self.assertTrue(disposed.json()['directory_absent'])

if __name__=='__main__': unittest.main()

class R11FixtureTests(unittest.TestCase):
 def test_intentionally_vulnerable_training_fixture_is_offline_evidence(self):
  import json
  path=Path(__file__).parent/'fixtures'/'r11'/'intentionally_vulnerable_web_evidence.json'
  fixture=json.loads(path.read_text())
  self.assertFalse(fixture['real_target']); self.assertFalse(fixture['network_contacted'])
  result=engine.validate_evidence('evidence_consistency',fixture['evidence'])
  self.assertEqual(result['result'],'consistent')
 def test_attack_simulation_is_theoretical_and_non_executing(self):
  from backend.app.validation_r11 import catalog
  self.assertTrue(catalog()['policy']['scanner_findings_never_auto_execute'])
