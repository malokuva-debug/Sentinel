import os,tempfile,datetime,unittest,time
from pathlib import Path
from fastapi.testclient import TestClient
from backend.app import db,main

class R16ApiTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.old_db=db.DB_PATH;self.old_main_db=main.DB_PATH;self.old_data=main.DATA_DIR;self.old_key=main.REVIEWER_KEY;main.REVIEWER_KEY='test-reviewer-key';self.old_test=os.environ.get('SENTINEL_TESTING')
  os.environ['SENTINEL_TESTING']='1';db.DB_PATH=Path(self.temp.name)/'sentinel.db';main.DB_PATH=db.DB_PATH;main.DATA_DIR=Path(self.temp.name)
  self.client=TestClient(main.app);self.client.__enter__()
  exp=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
  did=db._execute_sync('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('auth.pdf','/tmp/auth.pdf','a'*64,'r16.example.test','Client','ENG-16',exp,'Uploader','approved'))
  p=self.client.post('/api/r5/projects',json={'name':'R16 project','client':'Client','assessment_type':'inventory','authorization_document_id':did,'scope':['r16.example.test'],'status':'active'});self.assertEqual(p.status_code,200,p.text);self.pid=p.json()['id'];self.doc_id=did
  self.client.post('/api/r15/auth/bootstrap',headers={'X-Sentinel-Reviewer-Key':'test-reviewer-key'},json={'username':'admin','display_name':'Administrator','password':'StrongAdminPassword123!'})
  login=self.client.post('/api/r15/auth/login',json={'username':'admin','password':'StrongAdminPassword123!'});self.assertEqual(login.status_code,200,login.text);self.token=login.json()['access_token'];self.client.headers.update({'Authorization':'Bearer '+self.token})
  self.client.post(f'/api/r15/projects/{self.pid}/claim-owner')
 def tearDown(self):
  self.client.__exit__(None,None,None);db.DB_PATH=self.old_db;main.DB_PATH=self.old_main_db;main.DATA_DIR=self.old_data;main.REVIEWER_KEY=self.old_key
  if self.old_test is None:os.environ.pop('SENTINEL_TESTING',None)
  else:os.environ['SENTINEL_TESTING']=self.old_test
  self.temp.cleanup()
 def create_reviewer(self):
  self.client.post('/api/r15/users',json={'username':'workflow-reviewer','display_name':'Workflow Reviewer','password':'StrongReviewerPassword123!','role':'reviewer'})
  self.client.post(f'/api/r15/projects/{self.pid}/members',json={'username':'workflow-reviewer','role':'reviewer'})
  return self.client.post('/api/r15/auth/login',json={'username':'workflow-reviewer','password':'StrongReviewerPassword123!'}).json()['access_token']
 def approve_run(self,rid):
  run=self.client.get(f'/api/r16/runs/{rid}').json()['run']; job_id=run['execution_job_id']
  reviewer=self.create_reviewer()
  response=self.client.post(f'/api/r17.2/projects/{self.pid}/jobs/{job_id}/approve',headers={'Authorization':'Bearer '+reviewer},data={'notes':'Independent workflow execution approval.'})
  self.assertEqual(response.status_code,200,response.text)
  return job_id
 def create_workflow(self,types=('inventory','evidence_collection')):
  retryable={'discovery','inventory','vulnerability_assessment','web_assessment','infrastructure_assessment','evidence_collection','report_generation','reporting'}
  nodes=[{'id':f'n{i}','type':t,'timeout_seconds':30,'retries':1 if t in retryable else 0,'config':{}} for i,t in enumerate(types)]
  edges=[{'from':f'n{i}','to':f'n{i+1}'} for i in range(len(nodes)-1)]
  r=self.client.post(f'/api/r16/projects/{self.pid}/workflows',json={'name':'Test workflow','definition':{'nodes':nodes,'edges':edges}});self.assertEqual(r.status_code,200,r.text);wid=r.json()['workflow_id'];self.assertEqual(self.client.post(f'/api/r16/workflows/{wid}/enable').status_code,200);return wid
 def test_run_read_only_workflow_and_logs(self):
  wid=self.create_workflow();r=self.client.post(f'/api/r16/workflows/{wid}/run');self.assertEqual(r.status_code,200,r.text);rid=r.json()['run_id']
  self.assertEqual(r.json()['status'],'authorization_pending');self.approve_run(rid)
  for _ in range(100):
   state=self.client.get(f'/api/r16/runs/{rid}').json()['run']['status']
   if state in ('completed','failed','rejected','cancelled'):break
   time.sleep(.05)
  self.assertEqual(state,'completed');detail=self.client.get(f'/api/r16/runs/{rid}').json();self.assertEqual(len(detail['nodes']),2)
  self.assertEqual(detail['execution_job']['status'],'completed')
 def test_approval_checkpoint_cannot_self_approve(self):
  wid=self.create_workflow(('inventory','validation'));rid=self.client.post(f'/api/r16/workflows/{wid}/run').json()['run_id']
  self.approve_run(rid)
  for _ in range(100):
   state=self.client.get(f'/api/r16/runs/{rid}').json()['run']['status']
   if state in ('completed','failed','rejected'):break
   time.sleep(.05)
  self.assertEqual(state,'rejected')
  detail=self.client.get(f'/api/r16/runs/{rid}').json()
  self.assertEqual(detail['approvals'],[])
 def test_revoked_authorization_blocks_workflow_run(self):
  wid=self.create_workflow();db._execute_sync("UPDATE authorization_documents SET status='revoked' WHERE id=?",(self.doc_id,))
  denied=self.client.post(f'/api/r16/workflows/{wid}/run');self.assertEqual(denied.status_code,403)
 def test_legacy_worker_transport_is_retired_and_r178_registration_is_idempotent(self):
  self.assertEqual(self.client.post('/api/r16/workers/heartbeat',headers={'Authorization':'Bearer invalid'}).status_code,410)
  data={'worker_id':'worker-alpha','display_name':'Worker Alpha','capabilities':['r8.tcp_assessment']}
  r=self.client.post('/api/r17.8/workers/register',json=data);self.assertEqual(r.status_code,200,r.text)
  duplicate=self.client.post('/api/r17.8/workers/register',json=data);self.assertEqual(duplicate.status_code,409)
 def test_workflow_idempotency_and_cancellation(self):
  wid=self.create_workflow(('inventory',));headers={'Idempotency-Key':'workflow-run-0001'}
  first=self.client.post(f'/api/r16/workflows/{wid}/run',headers=headers).json()['run_id']
  duplicate=self.client.post(f'/api/r16/workflows/{wid}/run',headers=headers).json()['run_id']
  self.assertEqual(first,duplicate)
  cancelled=self.client.post(f'/api/r16/runs/{first}/cancel');self.assertEqual(cancelled.status_code,200,cancelled.text)
  self.assertEqual(self.client.get(f'/api/r16/runs/{first}').json()['run']['status'],'cancelled')
 def test_r5_asset_changes_are_discovered_and_propose_safe_workflow(self):
  self.create_workflow(('inventory',))
  snap=db._execute_sync("INSERT INTO discovery_snapshots(project_id,label,asset_ids_json) VALUES(?,?,?)",(self.pid,'test','[]'));db._execute_sync("INSERT INTO asset_changes(project_id,snapshot_id,change_type,asset_type,identifier,details) VALUES(?,?,'added','domain','r16.example.test','{}')",(self.pid,snap))
  import asyncio
  asyncio.run(main.r16_sync_asset_changes())
  events=db._rows_sync("SELECT event_type,payload_json FROM r16_events WHERE project_id=?",(self.pid,))
  self.assertTrue(any(x['event_type']=='asset.change' for x in events))
  self.assertTrue(any('asset_change_id' in x['payload_json'] for x in db._rows_sync("SELECT payload_json FROM r16_events WHERE event_type='asset.change'",())))
  before=len(events);asyncio.run(main.r16_sync_asset_changes());after=len(db._rows_sync("SELECT id FROM r16_events WHERE event_type='asset.change'",()));self.assertEqual(before,after)

 def test_plugin_bad_signature_is_rejected(self):
  import os,json,time
  old=os.environ.get('SENTINEL_PLUGIN_TRUST_KEY');os.environ['SENTINEL_PLUGIN_TRUST_KEY']='k'*32
  try:
   manifest={'id':'example.plugin','version':'1.0.0','api_version':'16','trusted_source':'organization_signed','permissions':['asset.read'],'capabilities':['inventory'],'signature':'bad'}
   response=self.client.post('/api/r16/plugins/register',json={'manifest':manifest});self.assertEqual(response.status_code,410)
  finally:
   if old is None:os.environ.pop('SENTINEL_PLUGIN_TRUST_KEY',None)
   else:os.environ['SENTINEL_PLUGIN_TRUST_KEY']=old

 def test_signed_webhook_ingestion_and_replay_rejection(self):
  import os,json,time
  from backend.app import automation_r16
  old=os.environ.get('SENTINEL_WEBHOOK_MASTER_KEY');os.environ['SENTINEL_WEBHOOK_MASTER_KEY']='w'*32
  try:
   created=self.client.post(f'/api/r16/projects/{self.pid}/webhooks',json={'events':['ci.security_check']});self.assertEqual(created.status_code,200,created.text)
   body=json.dumps({'event':'ci.security_check','event_id':'pipeline-123','payload':{'commit':'abc123'}},separators=(',',':')).encode();ts=str(int(time.time()));sig=automation_r16.webhook_signature(created.json()['secret'],ts,body)
   headers={'X-Sentinel-Timestamp':ts,'X-Sentinel-Signature':sig,'Content-Type':'application/json'}
   stored=db._rows_sync('SELECT secret_hash,secret_ciphertext FROM r16_webhooks WHERE id=?',(created.json()['webhook_id'],))[0];self.assertNotIn(created.json()['secret'],str(stored));accepted=self.client.post(created.json()['endpoint'],content=body,headers=headers);self.assertEqual(accepted.status_code,200,accepted.text)
   duplicate=self.client.post(created.json()['endpoint'],content=body,headers=headers);self.assertEqual(duplicate.status_code,200);self.assertTrue(duplicate.json()['duplicate'])
   replay=self.client.post(created.json()['endpoint'],content=body,headers={'X-Sentinel-Timestamp':str(int(ts)-400),'X-Sentinel-Signature':automation_r16.webhook_signature(created.json()['secret'],str(int(ts)-400),body),'Content-Type':'application/json'});self.assertEqual(replay.status_code,401)
  finally:
   if old is None:os.environ.pop('SENTINEL_WEBHOOK_MASTER_KEY',None)
   else:os.environ['SENTINEL_WEBHOOK_MASTER_KEY']=old

 def test_schedule_is_created_for_enabled_workflow(self):
  wid=self.create_workflow(('inventory',))
  response=self.client.post(f'/api/r16/workflows/{wid}/schedules',json={'interval_minutes':1440});self.assertEqual(response.status_code,200,response.text)
  listed=self.client.get(f'/api/r16/projects/{self.pid}/schedules').json()['schedules'];self.assertEqual(len(listed),1);self.assertEqual(listed[0]['interval_minutes'],1440)

 def test_retry_count_and_failure_state(self):
  from backend.app import unified_execution
  wid=self.create_workflow(('inventory',)); original=unified_execution.ADAPTERS['r5.asset_inventory']; calls={'n':0}
  async def fail_once(payload,row,ctx):
   calls['n']+=1
   if calls['n']==1: raise OSError('simulated transient adapter disconnect')
   return await original(payload,row,ctx)
  unified_execution.ADAPTERS['r5.asset_inventory']=fail_once
  try:
   rid=self.client.post(f'/api/r16/workflows/{wid}/run').json()['run_id'];self.approve_run(rid)
   for _ in range(100):
    state=self.client.get(f'/api/r16/runs/{rid}').json()['run']['status']
    if state in ('completed','failed','rejected'):break
    time.sleep(.05)
   self.assertEqual(state,'completed');self.assertEqual(calls['n'],2)
  finally: unified_execution.ADAPTERS['r5.asset_inventory']=original
 def test_worker_revocation_invalidates_identity(self):
  from cryptography import x509
  from cryptography.x509.oid import NameOID
  from cryptography.hazmat.primitives import hashes,serialization
  from cryptography.hazmat.primitives.asymmetric import ed25519
  from datetime import datetime,timezone,timedelta
  key=ed25519.Ed25519PrivateKey.generate(); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'worker-revoke')])
  cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(datetime.now(timezone.utc)-timedelta(minutes=1)).not_valid_after(datetime.now(timezone.utc)+timedelta(days=2)).sign(key,None)
  pem=cert.public_bytes(serialization.Encoding.PEM).decode()
  worker=self.client.post('/api/r17.8/workers/register',json={'worker_id':'worker-revoke','display_name':'Worker Revoke','capabilities':['r8.tcp_assessment']}).json()
  enrolled=self.client.post(f"/api/r17.8/workers/{worker['worker_record_id']}/enroll",json={'certificate_pem':pem,'ttl_hours':12});self.assertEqual(enrolled.status_code,200,enrolled.text)
  revoked=self.client.post(f"/api/r17.8/workers/{worker['worker_record_id']}/revoke");self.assertEqual(revoked.status_code,200,revoked.text)
  from unittest.mock import patch
  with patch.object(main.r178,'cert_fingerprint_from_asgi',return_value=enrolled.json()['certificate_sha256']):
   heartbeat=self.client.post('/api/r17.8/workers/heartbeat',headers={'Authorization':'Bearer '+enrolled.json()['bearer_token']})
  self.assertEqual(heartbeat.status_code,401)
 def test_webhook_disable_and_plugin_trust_lifecycle(self):
  import os,json,time
  from backend.app import automation_r16
  old_hook=os.environ.get('SENTINEL_WEBHOOK_MASTER_KEY');old_plugin=os.environ.get('SENTINEL_PLUGIN_TRUST_KEY')
  os.environ['SENTINEL_WEBHOOK_MASTER_KEY']='h'*32;os.environ['SENTINEL_PLUGIN_TRUST_KEY']='p'*32
  try:
   hook=self.client.post(f'/api/r16/projects/{self.pid}/webhooks',json={'events':['asset.change']}).json()
   self.assertEqual(self.client.post(f"/api/r16/webhooks/{hook['webhook_id']}/disable").status_code,200)
   body=json.dumps({'event':'asset.change','event_id':'asset-001','payload':{}},separators=(',',':')).encode();ts=str(int(time.time()));sig=automation_r16.webhook_signature(hook['secret'],ts,body)
   denied=self.client.post(hook['endpoint'],content=body,headers={'X-Sentinel-Timestamp':ts,'X-Sentinel-Signature':sig});self.assertEqual(denied.status_code,404)
   manifest={'id':'example.lifecycle','version':'1.0.0','api_version':'16','trusted_source':'organization_signed','permissions':['asset.read'],'capabilities':['inventory']};manifest['signature']=automation_r16.sign_plugin_manifest(manifest,'p'*32)
   registered=self.client.post('/api/r16/plugins/register',json={'manifest':manifest});self.assertEqual(registered.status_code,410,registered.text)
  finally:
   if old_hook is None:os.environ.pop('SENTINEL_WEBHOOK_MASTER_KEY',None)
   else:os.environ['SENTINEL_WEBHOOK_MASTER_KEY']=old_hook
   if old_plugin is None:os.environ.pop('SENTINEL_PLUGIN_TRUST_KEY',None)
   else:os.environ['SENTINEL_PLUGIN_TRUST_KEY']=old_plugin


 def test_r178_workflow_executes_all_eight_real_node_handlers(self):
  nodes=[
   {'id':'discovery','type':'discovery','retries':1,'config':{}},
   {'id':'inventory','type':'inventory','retries':1,'config':{}},
   {'id':'vuln','type':'vulnerability_assessment','retries':1,'config':{}},
   {'id':'web','type':'web_assessment','retries':1,'config':{}},
   {'id':'infra','type':'infrastructure_assessment','retries':1,'config':{}},
   {'id':'code','type':'code_analysis','retries':0,'config':{}},
   {'id':'evidence','type':'evidence_collection','retries':1,'config':{}},
   {'id':'report','type':'report_generation','retries':0,'config':{'title':'R17.8 workflow report','report_type':'combined'}}]
  edges=[{'from':nodes[i]['id'],'to':nodes[i+1]['id']} for i in range(len(nodes)-1)]
  saved=self.client.post(f'/api/r16/projects/{self.pid}/workflows',json={'name':'Eight stage workflow','definition':{'nodes':nodes,'edges':edges}});self.assertEqual(saved.status_code,200,saved.text)
  wid=saved.json()['workflow_id'];self.client.post(f'/api/r16/workflows/{wid}/enable')
  run=self.client.post(f'/api/r16/workflows/{wid}/run',json={'inputs':{'code':{'name':'demo','files':[{'path':'sample.py','content':'import os\nprint(os.getenv("TOKEN"))\n'}]}}})
  self.assertEqual(run.status_code,200,run.text);rid=run.json()['run_id'];self.approve_run(rid)
  for _ in range(150):
   detail=self.client.get(f'/api/r16/runs/{rid}').json()
   if detail['run']['status'] in ('completed','failed','rejected'):break
   time.sleep(.05)
  self.assertEqual(detail['run']['status'],'completed',detail)
  self.assertEqual(len(detail['nodes']),8)
  report=[x for x in detail['nodes'] if x['node_type']=='report_generation'][0]
  report_data=__import__('json').loads(report['result_json']);self.assertEqual(report_data['status'],'draft')
  self.assertTrue(self.client.get(f'/api/r15/projects/{self.pid}/reports').json()['reports'])

 def _r178_worker_certificate(self,common_name='worker-r178'):
  from cryptography import x509
  from cryptography.x509.oid import NameOID
  from cryptography.hazmat.primitives import hashes,serialization
  from cryptography.hazmat.primitives.asymmetric import ed25519
  from datetime import datetime,timezone,timedelta
  key=ed25519.Ed25519PrivateKey.generate();name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,common_name)])
  cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(datetime.now(timezone.utc)-timedelta(minutes=1)).not_valid_after(datetime.now(timezone.utc)+timedelta(days=2)).sign(key,None)
  from cryptography.hazmat.primitives import hashes
  return cert.public_bytes(serialization.Encoding.PEM).decode(),cert.fingerprint(hashes.SHA256()).hex()

 def test_r178_dead_letter_listing_and_replay_requires_new_approval(self):
  from unittest.mock import patch
  from backend.app import unified_execution
  original=unified_execution.ADAPTERS['r5.asset_inventory']
  async def fail(payload,row,ctx): raise RuntimeError('permanent adapter failure')
  unified_execution.ADAPTERS['r5.asset_inventory']=fail
  try:
   submitted=self.client.post(f'/api/r17.2/projects/{self.pid}/jobs',json={'job_type':'r5.asset_inventory','payload':{}});self.assertEqual(submitted.status_code,200,submitted.text);job_id=submitted.json()['id']
   reviewer=self.create_reviewer();approved=self.client.post(f'/api/r17.2/projects/{self.pid}/jobs/{job_id}/approve',headers={'Authorization':'Bearer '+reviewer},data={'notes':'Approve test job.'});self.assertEqual(approved.status_code,200)
   for _ in range(100):
    final=self.client.get(f'/api/r17.2/projects/{self.pid}/jobs/{job_id}').json()
    if final['status']=='failed':break
    time.sleep(.05)
   self.assertEqual(final['status'],'failed')
   listing=self.client.get(f'/api/r17.8/projects/{self.pid}/dead-letters');self.assertEqual(listing.status_code,200);self.assertTrue(listing.json()['dead_letters'])
   replay=self.client.post(f'/api/r17.8/projects/{self.pid}/dead-letters/{job_id}/replay');self.assertEqual(replay.status_code,200,replay.text)
   self.assertEqual(replay.json()['new_job']['status'],'authorization_pending')
  finally: unified_execution.ADAPTERS['r5.asset_inventory']=original

 def test_r178_worker_mtls_claim_heartbeat_complete_and_duplicate_prevention(self):
  from unittest.mock import patch
  pem,fingerprint=self._r178_worker_certificate()
  registered=self.client.post('/api/r17.8/workers/register',json={'worker_id':'worker-mtls-01','display_name':'mTLS Worker','capabilities':['r8.tcp_assessment']});self.assertEqual(registered.status_code,200,registered.text);wid=registered.json()['worker_record_id']
  enrolled=self.client.post(f'/api/r17.8/workers/{wid}/enroll',json={'certificate_pem':pem,'ttl_hours':12});self.assertEqual(enrolled.status_code,200,enrolled.text)
  self.assertEqual(enrolled.json()['certificate_sha256'],fingerprint)
  self.assertEqual(self.client.post(f'/api/r17.8/workers/{wid}/projects/{self.pid}/assign').status_code,200)
  asset=db._execute_sync("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('domain','r16.example.test','worker-test','authorized')",())
  db._execute_sync("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(self.pid,asset))
  job=self.client.post(f'/api/r17.2/projects/{self.pid}/jobs',json={'job_type':'r8.tcp_assessment','asset_id':asset,'payload':{'ports':[443]},'execution_mode':'worker'});self.assertEqual(job.status_code,200,job.text);job_id=job.json()['id']
  reviewer=self.create_reviewer();headers={'Authorization':'Bearer '+enrolled.json()['bearer_token']}
  old_started=main.unified_engine._started;main.unified_engine._started=False
  try:
   approved=self.client.post(f'/api/r17.2/projects/{self.pid}/jobs/{job_id}/approve',headers={'Authorization':'Bearer '+reviewer},data={'notes':'Approve assigned read-only inventory job.'});self.assertEqual(approved.status_code,200,approved.text)
   with patch.object(main.r178,'cert_fingerprint_from_asgi',return_value=fingerprint):
    claim=self.client.post('/api/r17.8/workers/claim',headers=headers);self.assertEqual(claim.status_code,200,claim.text);lease=claim.json();self.assertEqual(lease['job_id'],job_id)
    self.assertEqual(lease['asset']['identifier'],'r16.example.test')
    duplicate=self.client.post('/api/r17.8/workers/claim',headers=headers);self.assertEqual(duplicate.json(),{'job':None})
    db._execute_sync("UPDATE r178_worker_leases SET expires_at='2000-01-01 00:00:00' WHERE id=?",(lease['lease_id'],))
    reclaimed=self.client.post('/api/r17.8/workers/claim',headers=headers);self.assertEqual(reclaimed.status_code,200,reclaimed.text);new_lease=reclaimed.json();self.assertNotEqual(new_lease['lease_token'],lease['lease_token'])
    stale=self.client.post(f"/api/r17.8/workers/leases/{lease['lease_id']}/complete",headers={**headers,'X-Sentinel-Lease':lease['lease_token']},json={'result':{'summary':'stale'}});self.assertEqual(stale.status_code,410)
    beat=self.client.post(f"/api/r17.8/workers/leases/{new_lease['lease_id']}/heartbeat",headers={**headers,'X-Sentinel-Lease':new_lease['lease_token']});self.assertEqual(beat.status_code,200,beat.text)
    done=self.client.post(f"/api/r17.8/workers/leases/{new_lease['lease_id']}/complete",headers={**headers,'X-Sentinel-Lease':new_lease['lease_token']},json={'result':{'summary':'TCP metadata observed','items':[]}});self.assertEqual(done.status_code,200,done.text)
  finally: main.unified_engine._started=old_started
  final=self.client.get(f'/api/r17.2/projects/{self.pid}/jobs/{job_id}').json();self.assertEqual(final['status'],'completed');self.assertEqual(final['result']['verification'],'untrusted_remote_observation')

 def test_r178_worker_cannot_claim_an_unassigned_project(self):
  worker=self.client.post('/api/r17.8/workers/register',json={'worker_id':'worker-project-bound','display_name':'Project Bound Worker','capabilities':['r8.tcp_assessment']}).json()
  project2=db._execute_sync("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('Other project',?,?,'active')",(self.doc_id,'[\"r16.example.test\"]'))
  other_worker=self.client.post('/api/r17.8/workers/register',json={'worker_id':'worker-other-project','display_name':'Other Project Worker','capabilities':['r8.tcp_assessment']}).json()
  other_pem,_=self._r178_worker_certificate('worker-other-project')
  self.client.post(f"/api/r17.8/workers/{other_worker['worker_record_id']}/enroll",json={'certificate_pem':other_pem,'ttl_hours':12})
  self.client.post(f"/api/r17.8/workers/{other_worker['worker_record_id']}/projects/{project2}/assign")
  asset=db._execute_sync("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('domain','r16.example.test','worker-test','authorized')",())
  db._execute_sync("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(project2,asset))
  job=self.client.post(f'/api/r17.2/projects/{project2}/jobs',json={'job_type':'r8.tcp_assessment','asset_id':asset,'payload':{'ports':[443]},'execution_mode':'worker'});self.assertEqual(job.status_code,200,job.text)
  reviewer=self.create_reviewer();db._execute_sync("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,(SELECT id FROM r15_users WHERE username='workflow-reviewer'),'reviewer',?)",(project2,1))
  old_started=main.unified_engine._started;main.unified_engine._started=False
  try:
   approved=self.client.post(f"/api/r17.2/projects/{project2}/jobs/{job.json()['id']}/approve",headers={'Authorization':'Bearer '+reviewer},data={'notes':'Approve other project job.'});self.assertEqual(approved.status_code,200,approved.text)
   from backend.app import db as db_module
   import datetime
   expiry=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=3)).strftime('%Y-%m-%d %H:%M:%S')
   claimed=db_module._claim_r178_job_sync(worker['worker_record_id'],job.json()['id'],project2,'f'*64,expiry)
   self.assertIsNone(claimed)
  finally: main.unified_engine._started=old_started

 def test_r178_worker_result_rejected_after_authorization_revocation(self):
  from unittest.mock import patch
  pem,fingerprint=self._r178_worker_certificate('worker-revoked-auth')
  worker=self.client.post('/api/r17.8/workers/register',json={'worker_id':'worker-auth-revoked','display_name':'Auth Revoked Worker','capabilities':['r8.tcp_assessment']}).json();wid=worker['worker_record_id']
  enrolled=self.client.post(f'/api/r17.8/workers/{wid}/enroll',json={'certificate_pem':pem,'ttl_hours':12}).json();self.client.post(f'/api/r17.8/workers/{wid}/projects/{self.pid}/assign')
  asset=db._execute_sync("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('domain','r16.example.test','worker-test','authorized')",())
  db._execute_sync("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(self.pid,asset))
  job=self.client.post(f'/api/r17.2/projects/{self.pid}/jobs',json={'job_type':'r8.tcp_assessment','asset_id':asset,'payload':{'ports':[443]},'execution_mode':'worker'}).json()
  reviewer=self.create_reviewer();old_started=main.unified_engine._started;main.unified_engine._started=False
  try:
   approved=self.client.post(f"/api/r17.2/projects/{self.pid}/jobs/{job['id']}/approve",headers={'Authorization':'Bearer '+reviewer},data={'notes':'Approve before revocation test.'});self.assertEqual(approved.status_code,200)
   headers={'Authorization':'Bearer '+enrolled['bearer_token']}
   with patch.object(main.r178,'cert_fingerprint_from_asgi',return_value=fingerprint):
    lease=self.client.post('/api/r17.8/workers/claim',headers=headers).json()
    db._execute_sync("UPDATE authorization_documents SET status='revoked' WHERE id=?",(self.doc_id,))
    complete=self.client.post(f"/api/r17.8/workers/leases/{lease['lease_id']}/complete",headers={**headers,'X-Sentinel-Lease':lease['lease_token']},json={'result':{'summary':'should be rejected'}})
    self.assertEqual(complete.status_code,403)
  finally: main.unified_engine._started=old_started

 def test_r178_worker_missing_or_expired_mtls_credentials_fail_closed(self):
  from unittest.mock import patch
  pem,fingerprint=self._r178_worker_certificate('worker-expiry')
  worker=self.client.post('/api/r17.8/workers/register',json={'worker_id':'worker-expiry','display_name':'Expiry Worker','capabilities':['r8.tcp_assessment']}).json()
  enrolled=self.client.post(f"/api/r17.8/workers/{worker['worker_record_id']}/enroll",json={'certificate_pem':pem,'ttl_hours':1}).json()
  missing=self.client.post('/api/r17.8/workers/heartbeat',headers={'Authorization':'Bearer '+enrolled['bearer_token']});self.assertEqual(missing.status_code,401)
  import os,time
  old_proxy=os.environ.get('SENTINEL_WORKER_PROXY_SECRET');os.environ['SENTINEL_WORKER_PROXY_SECRET']='proxy-test-secret-'*3
  try:
   ts=int(time.time());path='/api/r17.8/workers/heartbeat';sig=main.r178.worker_proxy_signature(os.environ['SENTINEL_WORKER_PROXY_SECRET'],fingerprint,ts,path)
   proxy_headers={'Authorization':'Bearer '+enrolled['bearer_token'],'X-Sentinel-Verified-Client-Cert':fingerprint,'X-Sentinel-Proxy-Timestamp':str(ts),'X-Sentinel-Proxy-Signature':sig}
   with patch.object(main.r178,'cert_fingerprint_from_asgi',return_value=None):
    accepted=self.client.post(path,headers=proxy_headers);self.assertEqual(accepted.status_code,200,accepted.text)
    db._execute_sync("UPDATE r178_worker_credentials SET expires_at='2000-01-01 00:00:00' WHERE worker_id=?",(worker['worker_record_id'],))
    expired=self.client.post(path,headers=proxy_headers)
   self.assertEqual(expired.status_code,401)
  finally:
   if old_proxy is None:os.environ.pop('SENTINEL_WORKER_PROXY_SECRET',None)
   else:os.environ['SENTINEL_WORKER_PROXY_SECRET']=old_proxy

 def test_r178_plugin_ed25519_package_grant_and_sandbox_fail_closed(self):
  import base64,hashlib,io,zipfile
  from cryptography.hazmat.primitives.asymmetric import ed25519
  from cryptography.hazmat.primitives import serialization
  from unittest.mock import patch
  key=ed25519.Ed25519PrivateKey.generate();public=base64.b64encode(key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)).decode()
  trust=self.client.post('/api/r17.8/plugins/trust-keys',json={'key_id':'test-signing-key','public_key_b64':public});self.assertEqual(trust.status_code,200,trust.text)
  package=io.BytesIO()
  with zipfile.ZipFile(package,'w',zipfile.ZIP_DEFLATED) as z:z.writestr('main.py','#!/usr/bin/env python3\nimport json\nprint(json.dumps({"summary":"ok"}))\n')
  raw=package.getvalue();manifest={'id':'example.signedplugin','version':'1.0.0','api_version':'17.8','sdk_version':'1.0.0','key_id':'test-signing-key','package_sha256':hashlib.sha256(raw).hexdigest(),'entrypoint':'main.py','capabilities':['inventory'],'permissions':['asset.read'],'input_schema':{'type':'object','properties':{'target':{'type':'string','maxLength':200}},'required':['target'],'additionalProperties':False},'output_schema':{'type':'object','properties':{'summary':{'type':'string','maxLength':200}},'required':['summary'],'additionalProperties':False}}
  manifest['signature']='invalid-signature'
  invalid=self.client.post('/api/r17.8/plugins/register',json={'manifest':manifest});self.assertEqual(invalid.status_code,403)
  unsigned={k:v for k,v in manifest.items() if k!='signature'}
  manifest['signature']=base64.b64encode(key.sign(main.r178.canonical_json(unsigned))).decode()
  registered=self.client.post('/api/r17.8/plugins/register',json={'manifest':manifest});self.assertEqual(registered.status_code,200,registered.text)
  uploaded=self.client.post('/api/r17.8/plugins/example.signedplugin/package',files={'file':('plugin.zip',raw,'application/zip')});self.assertEqual(uploaded.status_code,200,uploaded.text)
  grant=self.client.post('/api/r17.8/plugins/example.signedplugin/grants',json={'project_id':self.pid,'capabilities':['inventory'],'permissions':['asset.read'],'ttl_hours':12});self.assertEqual(grant.status_code,200,grant.text)
  execution=self.client.post('/api/r17.8/plugins/example.signedplugin/execute',json={'project_id':self.pid,'capability':'inventory','input':{'target':'authorized inventory'}});self.assertEqual(execution.status_code,200,execution.text);job_id=execution.json()['job']['id']
  reviewer=self.create_reviewer();approved=self.client.post(f'/api/r17.2/projects/{self.pid}/jobs/{job_id}/approve',headers={'Authorization':'Bearer '+reviewer},data={'notes':'Approve isolated plugin test.'});self.assertEqual(approved.status_code,200,approved.text)
  with patch.object(main.r178,'run_plugin_sandbox',return_value={'status':'sandbox_unavailable','executed':False,'reason':'test fail closed'}):
   for _ in range(100):
    job=self.client.get(f'/api/r17.2/projects/{self.pid}/jobs/{job_id}').json()
    if job['status'] in ('completed','failed','permission_denied'):break
    time.sleep(.05)
  self.assertEqual(job['status'],'failed',job)
  audit=db._rows_sync("SELECT action FROM r178_plugin_audit WHERE plugin_id='example.signedplugin' ORDER BY id DESC LIMIT 1",())
  self.assertEqual(audit[0]['action'],'execution_sandbox_unavailable')
  revoked=self.client.post('/api/r17.8/plugins/example.signedplugin/revoke',data={'reason':'test revocation'});self.assertEqual(revoked.status_code,200,revoked.text)

 def test_r178_plugin_crash_is_contained_and_no_host_fallback(self):
  import tempfile,asyncio
  from pathlib import Path
  from unittest.mock import patch,AsyncMock
  with tempfile.TemporaryDirectory() as td:
   entry=Path(td)/'main.py';entry.write_text('#!/usr/bin/env python3\n')
   with patch.object(main.r178.shutil,'which',return_value='/usr/bin/bwrap'),patch.object(main.r178,'_async_subprocess',new=AsyncMock(return_value={'returncode':-9,'stdout':'','stderr':'killed'})):
    result=asyncio.run(main.r178.run_plugin_sandbox(td,'main.py',{'input':{}},timeout=3,memory_mb=128,cpu_seconds=5))
   self.assertEqual(result['status'],'crashed');self.assertTrue(result['executed'])

 def test_r178_ci_signature_replay_and_no_authorization_bypass(self):
  import os,json,hmac,hashlib
  old=os.environ.get('SENTINEL_WEBHOOK_MASTER_KEY');os.environ['SENTINEL_WEBHOOK_MASTER_KEY']='c'*40
  try:
   created=self.client.post(f'/api/r17.8/projects/{self.pid}/ci-integrations',json={'provider':'github_actions'});self.assertEqual(created.status_code,200,created.text)
   body=json.dumps({'repository':{'full_name':'org/repo'},'after':'abc123','ref':'refs/heads/main','checks':[]},separators=(',',':')).encode()
   sig='sha256='+hmac.new(created.json()['secret'].encode(),body,hashlib.sha256).hexdigest()
   headers={'X-Hub-Signature-256':sig,'X-GitHub-Delivery':'delivery-001','Content-Type':'application/json'}
   accepted=self.client.post(f"/api/r17.8/ci/{created.json()['integration_id']}/events",content=body,headers=headers);self.assertEqual(accepted.status_code,200,accepted.text);self.assertFalse(accepted.json()['assessment_triggered'])
   duplicate=self.client.post(f"/api/r17.8/ci/{created.json()['integration_id']}/events",content=body,headers=headers);self.assertEqual(duplicate.status_code,409)
   self.assertEqual(db._rows_sync('SELECT COUNT(*) n FROM r16_runs WHERE project_id=?',(self.pid,))[0]['n'],0)
  finally:
   if old is None:os.environ.pop('SENTINEL_WEBHOOK_MASTER_KEY',None)
   else:os.environ['SENTINEL_WEBHOOK_MASTER_KEY']=old

 def test_r178_generic_ci_hmac_timestamp_and_replay(self):
  import os,json,hmac,hashlib,time
  old=os.environ.get('SENTINEL_WEBHOOK_MASTER_KEY');os.environ['SENTINEL_WEBHOOK_MASTER_KEY']='z'*40
  try:
   created=self.client.post(f'/api/r17.8/projects/{self.pid}/ci-integrations',json={'provider':'generic'}).json()
   body=json.dumps({'repository':'org/repo','branch':'main','commit':'feed123','checks':[{'name':'lint','status':'success'}]}).encode();ts=str(int(time.time()));sig=main.r16.webhook_signature(created['secret'],ts,body)
   headers={'X-Sentinel-Timestamp':ts,'X-Sentinel-Event-ID':'generic-event-01','X-Sentinel-Signature':sig,'Content-Type':'application/json'}
   accepted=self.client.post(f"/api/r17.8/ci/{created['integration_id']}/events",content=body,headers=headers);self.assertEqual(accepted.status_code,200,accepted.text)
   replay=self.client.post(f"/api/r17.8/ci/{created['integration_id']}/events",content=body,headers=headers);self.assertEqual(replay.status_code,409)
  finally:
   if old is None:os.environ.pop('SENTINEL_WEBHOOK_MASTER_KEY',None)
   else:os.environ['SENTINEL_WEBHOOK_MASTER_KEY']=old

 def test_r178_gitlab_ci_token_validation_and_replay(self):
  import os,json
  old=os.environ.get('SENTINEL_WEBHOOK_MASTER_KEY');os.environ['SENTINEL_WEBHOOK_MASTER_KEY']='g'*40
  try:
   created=self.client.post(f'/api/r17.8/projects/{self.pid}/ci-integrations',json={'provider':'gitlab_ci'}).json()
   body=json.dumps({'project':{'path_with_namespace':'org/repo'},'ref':'refs/heads/main','after':'def456','status':'success'}).encode()
   headers={'X-Gitlab-Token':created['secret'],'X-Gitlab-Event-UUID':'gitlab-event-1','Content-Type':'application/json'}
   accepted=self.client.post(f"/api/r17.8/ci/{created['integration_id']}/events",content=body,headers=headers);self.assertEqual(accepted.status_code,200,accepted.text)
   replay=self.client.post(f"/api/r17.8/ci/{created['integration_id']}/events",content=body,headers=headers);self.assertEqual(replay.status_code,409)
  finally:
   if old is None:os.environ.pop('SENTINEL_WEBHOOK_MASTER_KEY',None)
   else:os.environ['SENTINEL_WEBHOOK_MASTER_KEY']=old

 def test_r178_outbound_webhook_signing_and_retry_dead_letter(self):
  import os,json,hashlib,asyncio
  from unittest.mock import patch
  old=os.environ.get('SENTINEL_WEBHOOK_MASTER_KEY');os.environ['SENTINEL_WEBHOOK_MASTER_KEY']='d'*40
  try:
   with patch.object(main.r178,'validate_webhook_destination',return_value=['93.184.216.34']):
    hook=self.client.post(f'/api/r17.8/projects/{self.pid}/webhooks',json={'url':'https://hooks.example.test/events','events':['job.completed']});self.assertEqual(hook.status_code,200,hook.text)
   payload={'job_id':'test-job','status':'completed'};blob=json.dumps(payload,separators=(',',':'));outbox_id=db._execute_sync('INSERT INTO r178_webhook_outbox(project_id,event_type,payload_json,payload_sha256) VALUES(?,?,?,?)',(self.pid,'job.completed',blob,hashlib.sha256(blob.encode()).hexdigest()))
   expiry=(datetime.datetime.now(datetime.timezone.utc)+datetime.timedelta(minutes=2)).strftime('%Y-%m-%d %H:%M:%S')
   self.assertTrue(db._claim_r178_outbox_sync(outbox_id,'outbox-lock-a',expiry));self.assertFalse(db._claim_r178_outbox_sync(outbox_id,'outbox-lock-b',expiry))
   db._execute_sync("UPDATE r178_webhook_outbox SET locked_until='2000-01-01 00:00:00' WHERE id=?",(outbox_id,))
   with patch.object(main.r178,'deliver_signed_https',return_value=204): asyncio.run(main.r178_deliver_pending_webhooks())
   status=db._rows_sync('SELECT status FROM r178_webhook_outbox ORDER BY id DESC LIMIT 1',())[0]['status'];self.assertEqual(status,'delivered')
   blob2=json.dumps({'job_id':'fail-job'},separators=(',',':'));db._execute_sync('INSERT INTO r178_webhook_outbox(project_id,event_type,payload_json,payload_sha256) VALUES(?,?,?,?)',(self.pid,'job.completed',blob2,hashlib.sha256(blob2.encode()).hexdigest()))
   with patch.object(main.r178,'deliver_signed_https',side_effect=OSError('network down')):
    for _ in range(5):
     db._execute_sync("UPDATE r178_webhook_outbox SET next_attempt_at='2000-01-01 00:00:00' WHERE payload_json=?",(blob2,));asyncio.run(main.r178_deliver_pending_webhooks())
   final=db._rows_sync('SELECT status,attempts FROM r178_webhook_outbox WHERE payload_json=?',(blob2,))[0];self.assertEqual(final['status'],'dead_letter');self.assertEqual(final['attempts'],5)
  finally:
   if old is None:os.environ.pop('SENTINEL_WEBHOOK_MASTER_KEY',None)
   else:os.environ['SENTINEL_WEBHOOK_MASTER_KEY']=old

if __name__=='__main__':unittest.main()
