import os,tempfile,datetime,hashlib,unittest
from pathlib import Path
from fastapi.testclient import TestClient
from backend.app import db,main
from backend.app import reporting_r15 as r15

class R15ApiTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.old_db=db.DB_PATH;self.old_main_db=main.DB_PATH;self.old_data=main.DATA_DIR;self.old_key=main.REVIEWER_KEY;self.old_test=os.environ.get('SENTINEL_TESTING')
  os.environ['SENTINEL_TESTING']='1';db.DB_PATH=Path(self.temp.name)/'sentinel.db';main.DB_PATH=db.DB_PATH;main.DATA_DIR=Path(self.temp.name);main.REVIEWER_KEY='test-reviewer-key'
  self.client=TestClient(main.app);self.client.__enter__()
  expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
  did=db._execute_sync('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('auth.pdf','/tmp/auth.pdf','a'*64,'r15.example.test','Client','ENG-R15',expiry,'Uploader','approved'))
  p=self.client.post('/api/r5/projects',json={'name':'R15 Project','client':'ClientCo','assessment_type':'security','authorization_document_id':did,'scope':['r15.example.test'],'status':'active'})
  self.assertEqual(p.status_code,200,p.text);self.pid=p.json()['id']
  b=self.client.post('/api/r15/auth/bootstrap',headers={'X-Sentinel-Reviewer-Key':'test-reviewer-key'},json={'username':'admin','display_name':'Administrator','password':'StrongAdminPassword123!'})
  self.assertEqual(b.status_code,200,b.text)
  self.admin=self.login('admin','StrongAdminPassword123!');self.client.headers.update({'Authorization':'Bearer '+self.admin})
  self.client.post(f'/api/r15/projects/{self.pid}/claim-owner')
 def tearDown(self):
  self.client.__exit__(None,None,None);db.DB_PATH=self.old_db;main.DB_PATH=self.old_main_db;main.DATA_DIR=self.old_data;main.REVIEWER_KEY=self.old_key
  if self.old_test is None:os.environ.pop('SENTINEL_TESTING',None)
  else:os.environ['SENTINEL_TESTING']=self.old_test
  self.temp.cleanup()
 def login(self,u,p):
  r=self.client.post('/api/r15/auth/login',json={'username':u,'password':p});self.assertEqual(r.status_code,200,r.text);return r.json()['access_token']
 def make_finding(self,title='TLS configuration issue'):
  return self.client.post(f'/api/r15/projects/{self.pid}/findings',json={'title':title,'summary':'The server allows outdated protocol negotiation.','asset':'r15.example.test','severity':'high','confidence':'high','business_impact':'Potential exposure of sensitive traffic.','reproduction':'Inspect TLS protocol negotiation using a safe handshake.','remediation':'Disable deprecated protocol versions.'})
 def test_auth_bootstrap_login_and_session(self):
  self.assertEqual(self.client.get('/api/r15/auth/me').status_code,200)
  self.assertEqual(self.client.post('/api/r15/auth/bootstrap',headers={'X-Sentinel-Reviewer-Key':'test-reviewer-key'},json={'username':'other','display_name':'Other User','password':'AnotherStrongPassword123!'}).status_code,409)
  self.assertEqual(self.client.post('/api/r15/auth/logout').status_code,200)
  self.assertEqual(self.client.get('/api/r15/auth/me').status_code,401)
 def test_finding_lifecycle_comments_and_compliance(self):
  x=self.make_finding();self.assertEqual(x.status_code,200,x.text);fid=x.json()['finding_id']
  self.assertEqual(self.client.patch(f'/api/r15/findings/{fid}',json={'status':'in_progress'}).status_code,200)
  self.assertEqual(self.client.post(f'/api/r15/findings/{fid}/comments',json={'comment':'Owner assigned remediation work.'}).status_code,200)
  m=self.client.post(f'/api/r15/findings/{fid}/compliance',json={'framework':'ISO27001','control_id':'A.8.8','notes':'Vulnerability management mapping.'})
  self.assertEqual(m.status_code,200,m.text);self.assertEqual(m.json()['control_name'],'Management of technical vulnerabilities')
  self.assertEqual(self.client.get(f'/api/r15/findings/{fid}/history').status_code,200)
 def test_verified_fixed_requires_reviewer_retest_and_hashed_evidence(self):
  fid=self.make_finding().json()['finding_id'];self.client.patch(f'/api/r15/findings/{fid}',json={'status':'remediated'})
  self.assertEqual(self.client.patch(f'/api/r15/findings/{fid}',json={'status':'verified_fixed'}).status_code,409)
  ev=self.client.post(f'/api/r15/projects/{self.pid}/evidence',data={'finding_id':str(fid)},files={'file':('retest.txt',b'patched TLS handshake verified','text/plain')})
  self.assertEqual(ev.status_code,200,ev.text)
  done=self.client.post(f'/api/r15/findings/{fid}/retest',json={'result':'fixed','notes':'Retest confirmed deprecated protocols are no longer offered.','evidence_id':ev.json()['evidence_id']})
  self.assertEqual(done.status_code,200,done.text);self.assertEqual(done.json()['status'],'verified_fixed')
 def test_risk_acceptance_requires_different_named_human(self):
  fid=self.make_finding().json()['finding_id'];exp=(datetime.date.today()+datetime.timedelta(days=10)).isoformat()
  bad=self.client.post(f'/api/r15/findings/{fid}/risk-acceptance',json={'approver_name':'Administrator','justification':'Business has decided to temporarily retain this risk until a scheduled maintenance window.','expires_at':exp})
  self.assertEqual(bad.status_code,400)
  self.client.post('/api/r15/users',json={'username':'reviewer','display_name':'Independent Reviewer','password':'StrongReviewerPassword123!','role':'reviewer'})
  self.client.post(f'/api/r15/projects/{self.pid}/members',json={'username':'reviewer','role':'reviewer'})
  req=self.client.post(f'/api/r15/findings/{fid}/risk-acceptance',json={'approver_name':'Independent Reviewer','justification':'Business has decided to temporarily retain this risk until a scheduled maintenance window.','expires_at':exp})
  self.assertEqual(req.status_code,200,req.text);rid=req.json()['request_id']
  reviewer=self.login('reviewer','StrongReviewerPassword123!');self.client.headers.update({'Authorization':'Bearer '+reviewer})
  decision=self.client.post(f'/api/r15/risk-acceptance/{rid}/decision',json={'decision':'approved','notes':'Approved by the named risk owner after review.'})
  self.assertEqual(decision.status_code,200,decision.text)
 def test_evidence_hash_and_permission(self):
  fid=self.make_finding().json()['finding_id'];payload=b'captured safe test evidence'
  r=self.client.post(f'/api/r15/projects/{self.pid}/evidence',data={'finding_id':str(fid),'source_type':'tool_output'},files={'file':('evidence.txt',payload,'text/plain')})
  self.assertEqual(r.status_code,200,r.text);self.assertEqual(r.json()['sha256'],hashlib.sha256(payload).hexdigest())
  eid=r.json()['evidence_id'];d=self.client.get(f'/api/r15/evidence/{eid}/download');self.assertEqual(d.content,payload)
  path=db._rows_sync('SELECT stored_path FROM r15_evidence WHERE id=?',(eid,))[0]['stored_path'];Path(path).write_bytes(b'tampered')
  self.assertEqual(self.client.get(f'/api/r15/evidence/{eid}/download').status_code,409)
 def test_exports_report_approval_and_client_boundary(self):
  fid=self.make_finding().json()['finding_id'];self.client.post(f'/api/r15/projects/{self.pid}/evidence',data={'finding_id':str(fid)},files={'file':('shot.txt',b'secret-internal-evidence','text/plain')})
  rep=self.client.post(f'/api/r15/projects/{self.pid}/reports',json={'title':'Client assessment','report_type':'combined'})
  self.assertEqual(rep.status_code,200,rep.text);rid=rep.json()['report_id']
  for fmt,mime in [('json','application/json'),('html','text/html'),('pdf','application/pdf'),('docx','application/vnd.openxmlformats-officedocument.wordprocessingml.document'),('csv','text/csv')]:
   out=self.client.get(f'/api/r15/reports/{rid}/export/{fmt}');self.assertEqual(out.status_code,200,out.text[:200]);self.assertIn(mime,out.headers['content-type'])
  self.assertEqual(self.client.post(f'/api/r15/reports/{rid}/approve').status_code,403)
  self.client.post('/api/r15/users',json={'username':'reviewer','display_name':'Independent Reviewer','password':'StrongReviewerPassword123!','role':'reviewer'})
  self.client.post(f'/api/r15/projects/{self.pid}/members',json={'username':'reviewer','role':'reviewer'})
  reviewer=self.login('reviewer','StrongReviewerPassword123!');self.client.headers.update({'Authorization':'Bearer '+reviewer})
  self.assertEqual(self.client.post(f'/api/r15/reports/{rid}/approve').status_code,200)
  self.client.headers.update({'Authorization':'Bearer '+self.admin})
  expiry=(datetime.date.today()+datetime.timedelta(days=5)).isoformat()
  published=self.client.post(f'/api/r15/reports/{rid}/publish',json={'client_label':'ClientCo','expires_at':expiry});self.assertEqual(published.status_code,200,published.text);token=published.json()['client_access_token']
  public=self.client.get('/api/r15/client/report',headers={'Authorization':'Bearer '+token});self.assertEqual(public.status_code,200,public.text)
  body=public.json();self.assertEqual(body['access'],'read_only');self.assertNotIn('project_id',body['report']);self.assertNotIn('secret-internal-evidence',body['report']['findings'][0].get('evidence',[]).__str__())
  client_pdf=self.client.get('/api/r15/client/export/pdf',headers={'Authorization':'Bearer '+token});self.assertEqual(client_pdf.status_code,200);self.assertIn('application/pdf',client_pdf.headers['content-type'])
  db._execute_sync("UPDATE authorization_documents SET status='revoked' WHERE id=(SELECT authorization_document_id FROM assessment_projects WHERE id=?)",(self.pid,))
  self.assertEqual(self.client.post(f"/api/r15/client-grants/{published.json()['grant_id']}/revoke").status_code,200)
  self.assertEqual(self.client.get('/api/r15/client/report',headers={'Authorization':'Bearer '+token}).status_code,404)
 def test_client_global_role_cannot_join_internal_project(self):
  self.client.post('/api/r15/users',json={'username':'client','display_name':'Client Contact','password':'StrongClientPassword123!','role':'client'})
  denied=self.client.post(f'/api/r15/projects/{self.pid}/members',json={'username':'client','role':'viewer'})
  self.assertEqual(denied.status_code,400,denied.text)
 def test_project_membership_boundary(self):
  self.client.post('/api/r15/users',json={'username':'outsider','display_name':'Outsider','password':'StrongOutsiderPassword123!','role':'operator'})
  outsider=self.login('outsider','StrongOutsiderPassword123!');self.client.headers.update({'Authorization':'Bearer '+outsider})
  self.assertEqual(self.client.get(f'/api/r15/projects/{self.pid}/findings').status_code,403)
 def test_fixed_comparison_requires_verified_retest(self):
  fid=self.make_finding().json()['finding_id'];self.client.post(f'/api/r15/projects/{self.pid}/snapshots',json={'label':'Before remediation'})
  self.client.patch(f'/api/r15/findings/{fid}',json={'status':'remediated'})
  ev=self.client.post(f'/api/r15/projects/{self.pid}/evidence',data={'finding_id':str(fid)},files={'file':('proof.txt',b'fixed after change','text/plain')})
  done=self.client.post(f'/api/r15/findings/{fid}/retest',json={'result':'fixed','notes':'Reviewer confirmed the remediation with this evidence artifact.','evidence_id':ev.json()['evidence_id']})
  self.assertEqual(done.status_code,200,done.text)
  self.client.post(f'/api/r15/projects/{self.pid}/snapshots',json={'label':'After retest'})
  comparison=self.client.get(f'/api/r15/projects/{self.pid}/comparison').json()
  self.assertEqual(len(comparison['fixed']),1);self.assertEqual(comparison['fixed'][0]['fingerprint'],db._rows_sync('SELECT fingerprint FROM r15_findings WHERE id=?',(fid,))[0]['fingerprint'])
 def test_expired_risk_acceptance_reopens_finding(self):
  fid=self.make_finding().json()['finding_id']
  self.client.post('/api/r15/users',json={'username':'reviewer','display_name':'Independent Reviewer','password':'StrongReviewerPassword123!','role':'reviewer'})
  self.client.post(f'/api/r15/projects/{self.pid}/members',json={'username':'reviewer','role':'reviewer'})
  exp=(datetime.date.today()+datetime.timedelta(days=10)).isoformat()
  request=self.client.post(f'/api/r15/findings/{fid}/risk-acceptance',json={'approver_name':'reviewer','justification':'Business accepts this residual risk temporarily until the maintenance window.','expires_at':exp})
  reviewer=self.login('reviewer','StrongReviewerPassword123!');self.client.headers.update({'Authorization':'Bearer '+reviewer})
  self.client.post(f"/api/r15/risk-acceptance/{request.json()['request_id']}/decision",json={'decision':'approved','notes':'Approved as named reviewer for the defined expiry.'})
  db._execute_sync("UPDATE r15_risk_acceptance SET expires_at='2000-01-01' WHERE id=?",(request.json()['request_id'],))
  self.client.headers.update({'Authorization':'Bearer '+self.admin})
  self.client.get(f'/api/r15/projects/{self.pid}/findings')
  status=db._rows_sync('SELECT status FROM r15_findings WHERE id=?',(fid,))[0]['status']
  acceptance=db._rows_sync('SELECT status FROM r15_risk_acceptance WHERE id=?',(request.json()['request_id'],))[0]['status']
  self.assertEqual(status,'open');self.assertEqual(acceptance,'expired')
 def test_snapshot_comparison(self):
  self.make_finding();self.assertEqual(self.client.post(f'/api/r15/projects/{self.pid}/snapshots',json={'label':'Baseline'}).status_code,200)
  self.make_finding('New API issue');self.assertEqual(self.client.post(f'/api/r15/projects/{self.pid}/snapshots',json={'label':'Retest'}).status_code,200)
  d=self.client.get(f'/api/r15/projects/{self.pid}/comparison');self.assertEqual(d.status_code,200);self.assertTrue(d.json()['ready']);self.assertEqual(len(d.json()['new']),1);self.assertEqual(d.json()['fixed'],[])

class R15UnitTests(unittest.TestCase):
 def test_csv_formula_injection_neutralized(self):
  data={'findings':[{'id':1,'title':'=HYPERLINK("https://bad")','summary':'@SUM(1,1)'}]}
  payload,_,_=r15.export_bytes(data,'csv');text=payload.decode('utf-8-sig')
  self.assertIn("'=HYPERLINK",text);self.assertIn("'@SUM",text)
 def test_date_only_expiry_is_valid_until_end_of_day(self):
  from datetime import date,timedelta
  self.assertTrue(r15.valid_expiry((date.today()+timedelta(days=1)).isoformat()))
  self.assertFalse(r15.valid_expiry((date.today()-timedelta(days=1)).isoformat()))
 def test_password_hash_and_verification(self):
  h=r15.password_hash('LongTestPassword123!');self.assertTrue(r15.verify_password('LongTestPassword123!',h));self.assertFalse(r15.verify_password('wrong',h))
 def test_html_escaping_and_framework_catalog(self):
  page=r15.build_html({'title':'<script>alert(1)</script>','findings':[]});self.assertNotIn('<script>alert',page);self.assertIn('&lt;script&gt;',page)
  self.assertIn('A.8.8',r15.FRAMEWORKS['ISO27001']);self.assertIn('API1',r15.FRAMEWORKS['OWASP_API_TOP10_2023'])

class R15LegacyAggregationTests(R15ApiTests):
 def test_legacy_module_finding_control_mapping_included_in_report(self):
  asset=db._execute_sync("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status) VALUES('web','r15.example.test','R15 host','test','authorized')",())
  fid=db._execute_sync("INSERT INTO r7_findings(project_id,asset_id,fingerprint,title,check_id,url,severity,confidence,status,reproduction,remediation) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(self.pid,asset,'r7-control-fp','Broken object authorization','bola','https://r15.example.test/api','high','high','Suspected','Compare access with two authorized test roles','Enforce object-level authorization'))
  mapped=self.client.post(f'/api/r15/projects/{self.pid}/compliance',json={'source_type':'r7','source_finding_id':fid,'framework':'OWASP_API_TOP10_2023','control_id':'API1','notes':'BOLA mapping reviewed.'})
  self.assertEqual(mapped.status_code,200,mapped.text)
  report=self.client.post(f'/api/r15/projects/{self.pid}/reports',json={'title':'Control mapped','report_type':'technical'})
  self.assertEqual(report.status_code,200,report.text)
  finding=next(x for x in report.json()['report']['findings'] if x['id']==f'R7-{fid}')
  self.assertEqual(finding['compliance'][0]['control_id'],'API1')
 def test_reports_include_r6_r7_and_r10_findings(self):
  asset=db._execute_sync("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status) VALUES('web','r15.example.test','R15 host','test','authorized')",())
  db._execute_sync("INSERT INTO r6_findings(project_id,asset_id,dedup_key,title,service,severity,status,technical_explanation,business_explanation,recommended_fix,retest_instructions) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(self.pid,asset,'r6-fp','CVE observation','https/443','high','Discovered','Technical detail','Business impact','Patch package','Retest version'))
  db._execute_sync("INSERT INTO r7_findings(project_id,asset_id,fingerprint,title,check_id,url,severity,confidence,status,reproduction,remediation) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(self.pid,asset,'r7-fp','Cookie flag issue','cookie_flags','https://r15.example.test','medium','high','Suspected','GET page and inspect cookie flags','Set Secure and HttpOnly'))
  db._execute_sync("INSERT INTO r10_identity_findings(project_id,asset_id,check_id,subject,title,severity,confidence,status,detail,remediation,verification) VALUES(?,?,?,?,?,?,?,?,?,?,?)",(self.pid,asset,'privilege_review','svc-account','Excessive privilege','high','medium','Suspected','Identity privilege evidence','Reduce privileges','Verify group membership'))
  report=self.client.post(f'/api/r15/projects/{self.pid}/reports',json={'title':'All module report','report_type':'technical'})
  self.assertEqual(report.status_code,200,report.text);sources={f['source'] for f in report.json()['report']['findings']}
  self.assertTrue({'R6 vulnerability intelligence','R7 web and API security','R10 identity and directory security'}.issubset(sources))

class R15MigrationTests(unittest.IsolatedAsyncioTestCase):
 async def test_schema15_upgrades_to_schema16(self):
  import tempfile
  old_path=db.DB_PATH;old_migrations=db.MIGRATIONS
  with tempfile.TemporaryDirectory() as td:
   db.DB_PATH=Path(td)/'upgrade15.db'
   try:
    db.MIGRATIONS=[m for m in old_migrations if m[0]<=15]
    await db.init_db();self.assertEqual((await db.integrity_check())['schema_version'],15)
    db.MIGRATIONS=old_migrations;await db.init_db();state=await db.integrity_check();self.assertEqual(state['schema_version'],23);self.assertTrue(state['ok'])
    names={x['name'] for x in await db.rows("SELECT name FROM sqlite_master WHERE type='table'")}
    self.assertIn('r15_external_compliance',names)
   finally:db.MIGRATIONS=old_migrations;db.DB_PATH=old_path

 async def test_r14_to_r15_additive_migration(self):
  import tempfile
  old_path=db.DB_PATH;old_migrations=db.MIGRATIONS
  with tempfile.TemporaryDirectory() as td:
   db.DB_PATH=Path(td)/'upgrade.db'
   try:
    db.MIGRATIONS=[m for m in old_migrations if m[0]<15]
    await db.init_db();self.assertEqual((await db.integrity_check())['schema_version'],14)
    db.MIGRATIONS=old_migrations;await db.init_db();state=await db.integrity_check();self.assertEqual(state['schema_version'],23);self.assertTrue(state['ok'])
    names={x['name'] for x in await db.rows("SELECT name FROM sqlite_master WHERE type='table'")}
    self.assertTrue({'r15_users','r15_findings','r15_reports','r15_client_tokens','r15_external_compliance'}.issubset(names))
   finally:db.MIGRATIONS=old_migrations;db.DB_PATH=old_path
