import unittest, hashlib
from backend.app import purple_forensics_r13 as r
from backend.app import db

class R13ParsingTests(unittest.TestCase):
 def test_jsonl_normalizes_and_redacts_secret(self):
  x=r.parse_log('{"timestamp":"2026-11-26T12:00:00Z","event_type":"authentication_failure","password":"oops","message":"login failed token=abc"}')
  self.assertEqual(x['count'],1);self.assertNotIn('abc',x['events'][0]['message']);self.assertIn('[REDACTED]',x['events'][0]['message'])
 def test_syslog_extracts_host_user_and_ip(self):
  x=r.parse_log('Nov 26 12:00:00 server sshd: Failed password for admin from 192.0.2.10')
  e=x['events'][0];self.assertEqual(e['host'],'server');self.assertEqual(e['user'],'admin');self.assertEqual(e['src_ip'],'192.0.2.10')
 def test_windows_csv_export_parses_event_fields(self):
  x=r.parse_log('TimeCreated,Computer,EventID,TargetUserName,Provider\n2026-11-26T12:00:00Z,DC01,4625,alice,Microsoft-Windows-Security-Auditing','windows_csv')
  self.assertEqual(x['events'][0]['event_id'],'4625');self.assertEqual(x['events'][0]['user'],'alice')
 def test_windows_xml_export_parses_event(self):
  xml='<Event><System><Provider Name="Security"/><EventID>4625</EventID><TimeCreated SystemTime="2026-11-26T12:00:00Z"/><Computer>DC01</Computer></System><EventData><Data Name="TargetUserName">alice</Data></EventData></Event>'
  x=r.parse_log(xml,'windows_xml');self.assertEqual(x['events'][0]['event_id'],'4625');self.assertEqual(x['events'][0]['host'],'DC01')
 def test_oversize_rejected(self):
  with self.assertRaises(ValueError):r.parse_log('x'*(5_000_001))
 def test_attack_mapping_is_candidate_not_verified(self):
  x=r.map_attack([{'title':'Authentication failure detected','evidence':'event 4625'}]);self.assertEqual(x[0]['technique_id'],'T1110');self.assertFalse(x[0]['verified'])
 def test_no_match_for_unrelated(self):self.assertEqual(r.map_attack([{'title':'disk full'}]),[])
 def test_detection_rule_validation_sample_only(self):
  rule=r.make_rule('Failed logins','event_type','contains','authentication_failure')
  out=r.validate_rule(rule,[{'event_type':'authentication_failure','message':'failed login'}]);self.assertEqual(out['matched'],1);self.assertFalse(out['detection_confirmed'])
 def test_rule_rejects_unsupported_field(self):
  with self.assertRaises(ValueError):r.make_rule('bad','command','equals','x')
 def test_rule_rejects_invalid_condition(self):
  with self.assertRaises(ValueError):r.validate_rule({'condition':{'field':'x','operator':'regex','value':'a'}},[])
 def test_secret_redaction(self):self.assertEqual(r.redact('password=hunter2 api_key=secret'),'password=[REDACTED] api_key=[REDACTED]')
 def test_hash_deterministic(self):self.assertEqual(r.sha256(b'a'),hashlib.sha256(b'a').hexdigest())

class R13MigrationTests(unittest.IsolatedAsyncioTestCase):
 async def test_schema13_tables_created_and_integrity(self):
  import tempfile
  from pathlib import Path
  old=db.DB_PATH
  with tempfile.TemporaryDirectory() as td:
   db.DB_PATH=Path(td)/'r13-migration.db'
   try:
    await db.init_db(); state=await db.integrity_check();self.assertEqual(state['schema_version'],23);self.assertTrue(state['ok'])
    names={x['name'] for x in await db.rows("SELECT name FROM sqlite_master WHERE type='table'")}
    self.assertTrue({'r13_cases','r13_evidence','r13_custody','r13_events','r13_attack_mappings','r13_detection_rules','r13_remediation_links','r178_worker_leases'}.issubset(names))
   finally: db.DB_PATH=old

class R13ApiTests(unittest.TestCase):
 def setUp(self):
  import tempfile,datetime,asyncio
  from pathlib import Path
  from fastapi.testclient import TestClient
  from backend.app import db,main
  self.db=db;self.main=main;self.temp=tempfile.TemporaryDirectory();self.old_db=db.DB_PATH;self.old_main_db=main.DB_PATH;self.old_data=main.DATA_DIR
  db.DB_PATH=Path(self.temp.name)/'sentinel.db';main.DB_PATH=db.DB_PATH;main.DATA_DIR=Path(self.temp.name)
  self.client=TestClient(main.app);self.client.__enter__()
  expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
  did=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('a.pdf','/tmp/a.pdf','a'*64,'r13.example.test','Client','R13-1',expiry,'Uploader','approved')))
  p=self.client.post('/api/r5/projects',json={'name':'R13 case project','client':'Client','assessment_type':'forensics','authorization_document_id':did,'scope':['r13.example.test'],'status':'active'})
  self.assertEqual(p.status_code,200,p.text);self.pid=p.json()['id']
 def tearDown(self):
  self.client.__exit__(None,None,None);self.db.DB_PATH=self.old_db;self.main.DB_PATH=self.old_main_db;self.main.DATA_DIR=self.old_data;self.temp.cleanup()
 def post(self,path,body):return self.client.post(f'/api/r13/projects/{self.pid}'+path,json={'operator':'Forensic Analyst',**body})
 def test_log_ingest_redacts_and_timeline(self):
  x=self.post('/logs/ingest',{'text':'{"event_type":"authentication_failure","message":"password=bad failed login"}','source_type':'jsonl'})
  self.assertEqual(x.status_code,200,x.text);self.assertNotIn('bad',x.text)
  self.assertEqual(self.client.get(f'/api/r13/projects/{self.pid}/timeline').status_code,200)
 def test_case_and_evidence_copy_chain_and_export(self):
  c=self.post('/cases',{'title':'Incident 01'});self.assertEqual(c.status_code,200,c.text);cid=c.json()['case_id']
  import base64
  raw=b'forensic evidence original bytes'
  e=self.post(f'/cases/{cid}/evidence',{'name':'capture.bin','content_b64':base64.b64encode(raw).decode(),'source':'Disk image export'})
  self.assertEqual(e.status_code,200,e.text);eid=e.json()['evidence_id'];self.assertEqual(e.json()['original_sha256'],e.json()['working_sha256'])
  ex=self.client.get(f'/api/r13/projects/{self.pid}/evidence/{eid}/working-copy',params={'operator':'Analyst'});self.assertEqual(ex.status_code,200,ex.text)
  custody=self.client.get(f'/api/r13/projects/{self.pid}/evidence/{eid}/custody');self.assertEqual(len(custody.json()['custody']),2)
 def test_tampered_working_copy_detected_and_export_denied(self):
  import base64,asyncio
  c=self.post('/cases',{'title':'Integrity case'}).json()['case_id']
  e=self.post(f'/cases/{c}/evidence',{'name':'x.bin','content_b64':base64.b64encode(b'abc').decode()}).json()
  row=asyncio.run(self.db.rows('SELECT working_path FROM r13_evidence WHERE id=?',(e['evidence_id'],)))[0]
  from pathlib import Path
  Path(row['working_path']).write_bytes(b'tampered')
  verify=self.post(f'/evidence/{e["evidence_id"]}/verify',{});self.assertEqual(verify.status_code,200);self.assertFalse(verify.json()['valid'])
  ex=self.client.get(f'/api/r13/projects/{self.pid}/evidence/{e["evidence_id"]}/working-copy',params={'operator':'Analyst'});self.assertEqual(ex.status_code,409)
 def test_event_correlation_groups_shared_user_and_source(self):
  self.post('/logs/ingest',{'text':'{"user":"alice","src_ip":"192.0.2.8","event_type":"login"}\n{"user":"alice","src_ip":"192.0.2.8","event_type":"access"}'})
  x=self.client.get(f'/api/r13/projects/{self.pid}/correlations');self.assertEqual(x.status_code,200);self.assertTrue(any(c['entity_type']=='user' and c['entity']=='alice' for c in x.json()['correlations']))
 def test_attack_map_marks_unverified(self):
  x=self.post('/attack/map',{'events':[{'event_type':'authentication_failure','message':'failed login'}]})
  self.assertEqual(x.status_code,200);self.assertFalse(x.json()['mappings'][0]['verified'])
 def test_detection_rule_sample_validation_not_live_detection(self):
  x=self.post('/detection/validate',{'field':'event_type','operator_type':'contains','value':'auth','events':[{'event_type':'authentication_failure'}]})
  self.assertEqual(x.status_code,200);self.assertFalse(x.json()['detection_confirmed'])
 def test_siem_export_and_manual_edr_outcome(self):
  self.post('/logs/ingest',{'text':'{"event_type":"process_start","message":"powershell"}'})
  ex=self.client.get(f'/api/r13/projects/{self.pid}/siem/export?format=ecs-jsonl');self.assertEqual(ex.status_code,200);self.assertEqual(ex.json()['count'],1);self.assertFalse(ex.json()['live_connector'])
  edr=self.post('/edr/outcomes',{'provider':'Manual EDR review','outcome':'detected','test_reference':'purple-test-1'});self.assertEqual(edr.status_code,200);self.assertFalse(edr.json()['verified_by_live_connector'])
 def test_cross_project_and_missing_case_denied(self):
  self.assertEqual(self.post('/cases/999/evidence',{'name':'x','content_b64':'YQ=='}).status_code,404)
  self.assertEqual(self.post('/logs/ingest',{'case_id':999,'text':'test'}).status_code,404)
