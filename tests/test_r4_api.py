import os, tempfile, unittest, asyncio
from unittest.mock import patch
from pathlib import Path
os.environ['SENTINEL_TESTING']='1'
from fastapi.testclient import TestClient
from backend.app import db
from backend.app import main

class R4ApiTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory(); self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR
  db.DB_PATH=Path(self.temp.name)/'sentinel.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.temp.name)
  self.client=TestClient(main.app)
  self.client.__enter__()
 def tearDown(self):
  self.client.__exit__(None,None,None); db.DB_PATH=self.old_db; main.DB_PATH=self.old_main_db; main.DATA_DIR=self.old_data; self.temp.cleanup()
 def test_loopback_api_health_and_tool_registry(self):
  health=self.client.get('/api/system/health'); self.assertEqual(health.status_code,200)
  self.assertIn('repositories',health.json()['platform'])
  self.assertIn('load_average_1_5_15',health.json()['platform']['hardware'])
  self.assertIn('asset_count',health.json()); self.assertIn('evidence_count',health.json())
  catalog=self.client.get('/api/r4/tools'); self.assertEqual(catalog.status_code,200)
  self.assertTrue(catalog.json()['tools']); self.assertTrue(catalog.json()['profiles']); self.assertTrue(catalog.json()['intelligence_sources'])
  self.assertTrue(catalog.json()['verified_release_catalog']); self.assertEqual(len(catalog.json()['verified_release_catalog']),8)
  self.assertEqual(len(catalog.json()['candidate_release_catalog']),1)
  tool=next(x for x in catalog.json()['tools'] if x['id']=='nmap'); self.assertIn('safe_test',tool); self.assertIn('adapter_implementation_status',tool); self.assertIn('argument_schema',tool)
  self.assertTrue(all(x['status']=='not_tested' for x in catalog.json()['intelligence_sources']))
 def test_r1712_ai_offensive_catalog_endpoint(self):
  response=self.client.get('/api/r17.12/ai-offensive/catalog')
  self.assertEqual(response.status_code,200,response.text)
  data=response.json(); self.assertEqual(data['policy']['autonomous_exploitation'],'disabled')
  self.assertGreaterEqual(len(data['external_tools']),9)
  self.assertGreaterEqual(len(data['internal_agents']),10)
  self.assertTrue(any(x['id']=='shannon' for x in data['external_tools']))
  self.assertTrue(any(x['id']=='finding_validator' for x in data['internal_agents']))

 def test_verified_toolchain_release_endpoint(self):
  response=self.client.get('/api/r4/toolchain/releases')
  self.assertEqual(response.status_code,200,response.text)
  data=response.json(); self.assertEqual(data['reviewed_at'],'2026-11-30')
  self.assertEqual(len(data['release_catalog']),8)
  self.assertEqual(len(data['candidate_release_catalog']),1)
  by_id={item['tool_id']:item for item in data['release_catalog']}
  self.assertEqual(by_id['garak']['version'],'0.17.1')
  self.assertEqual(by_id['pyrit']['version'],'1.2.1')

 def test_profile_endpoint_rejects_unregistered_profile_and_confirmation(self):
  r=self.client.post('/api/r4/tools/install',json={'profile_id':'/bin/sh','confirmation':'INSTALL PROFILE /bin/sh'})
  self.assertEqual(r.status_code,400)
  r=self.client.post('/api/r4/repositories/refresh',json={'confirmation':'wrong'})
  self.assertEqual(r.status_code,400)
 def test_remote_peer_is_rejected(self):
  remote=TestClient(main.app,client=('203.0.113.10',12345))
  r=remote.get('/api/health')
  self.assertEqual(r.status_code,403)


 def test_api_startup_refuses_root_outside_test_mode(self):
  with patch.dict(os.environ,{'SENTINEL_TESTING':'0'}), patch('os.geteuid',return_value=0):
   with self.assertRaisesRegex(RuntimeError,'must run as an unprivileged user'):
    asyncio.run(main.startup())

 def test_backup_and_reviewer_gated_restore(self):
  original=main.REVIEWER_KEY; main.REVIEWER_KEY='unit-test-reviewer-key'
  try:
   self.client.post('/api/health')
   response=self.client.get('/api/system/database/backup'); self.assertEqual(response.status_code,200)
   result=self.client.post('/api/system/database/restore',headers={'X-Sentinel-Reviewer-Key':'unit-test-reviewer-key'},files={'file':('backup.db',response.content,'application/vnd.sqlite3')})
   self.assertEqual(result.status_code,200,result.text); self.assertEqual(result.json()['integrity'],'ok')
  finally: main.REVIEWER_KEY=original



 def test_approved_target_enters_asset_inventory_and_revoke_updates_scope(self):
  import hashlib, datetime
  original=main.REVIEWER_KEY; main.REVIEWER_KEY='unit-test-reviewer-key'
  try:
   expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
   import asyncio as aio
   did=aio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('approval.pdf','/tmp/approval.pdf','a'*64,'scope.test','Client','ENG-1',expiry,'Uploader','approved')))
   response=self.client.post('/api/targets',json={'name':'Approved target','url':'https://scope.test','authorization_document_id':did})
   self.assertEqual(response.status_code,200,response.text); self.assertGreater(response.json()['asset_id'],0)
   assets=self.client.get('/api/r4/assets').json()['assets']; self.assertTrue(any(x['scope_status']=='authorized' and x['asset_type']=='web' for x in assets))
   wireless=self.client.post('/api/wireless/assets/approve',headers={'X-Sentinel-Reviewer-Key':'unit-test-reviewer-key'},json={'document_id':did,'kind':'bluetooth','identifier':'AA:BB:CC:DD:EE:FF','operations':['inspect'],'reviewer':'Independent Reviewer'})
   self.assertEqual(wireless.status_code,200,wireless.text)
   assets=self.client.get('/api/r4/assets').json()['assets']; self.assertTrue(any(x['asset_type']=='bluetooth' and x['scope_status']=='authorized' for x in assets))
   wireless_revoke=self.client.post(f"/api/wireless/assets/{wireless.json()['id']}/revoke",headers={'X-Sentinel-Reviewer-Key':'unit-test-reviewer-key'},data={'reviewer':'Independent Reviewer','notes':'Device retired'})
   self.assertEqual(wireless_revoke.status_code,200,wireless_revoke.text)
   assets=self.client.get('/api/r4/assets').json()['assets']; self.assertTrue(any(x['asset_type']=='bluetooth' and x['scope_status']=='revoked' for x in assets))
   revoked=self.client.post(f'/api/authorizations/{did}/revoke',headers={'X-Sentinel-Reviewer-Key':'unit-test-reviewer-key'},data={'reviewer':'Independent Reviewer','notes':'Engagement closed'})
   self.assertEqual(revoked.status_code,200,revoked.text)
   assets=self.client.get('/api/r4/assets').json()['assets']; self.assertEqual(assets[0]['scope_status'],'revoked')
   content='Verified scanner evidence'; digest=hashlib.sha256(content.encode()).hexdigest()
   eid=aio.run(db.execute('INSERT INTO evidence(asset_id,evidence_type,source_tool,title,content,content_sha256) VALUES(?,?,?,?,?,?)',(response.json()['asset_id'],'manual_observation','test','Evidence test',content,digest)))
   verified=self.client.get(f'/api/r4/evidence/{eid}/verify')
   self.assertEqual(verified.status_code,200); self.assertTrue(verified.json()['valid'])
  finally: main.REVIEWER_KEY=original

 def test_tampered_backup_is_rejected(self):
  import sqlite3
  original=main.REVIEWER_KEY; main.REVIEWER_KEY='unit-test-reviewer-key'
  try:
   asyncio.run(db.audit('backup.test','tamper-check'))
   response=self.client.get('/api/system/database/backup'); self.assertEqual(response.status_code,200)
   tampered=Path(self.temp.name)/'tampered.db'; tampered.write_bytes(response.content)
   con=sqlite3.connect(tampered); con.execute('DROP TRIGGER IF EXISTS audit_no_update'); con.execute('DROP TRIGGER IF EXISTS audit_no_delete'); con.execute("UPDATE audit SET detail='changed' WHERE event='backup.test'"); con.commit(); con.close()
   result=self.client.post('/api/system/database/restore',headers={'X-Sentinel-Reviewer-Key':'unit-test-reviewer-key'},files={'file':('tampered.db',tampered.read_bytes(),'application/vnd.sqlite3')})
   self.assertEqual(result.status_code,400); self.assertIn('Audit chain invalid',result.text)
  finally: main.REVIEWER_KEY=original

 def test_r5_project_asset_dedup_relationship_snapshot_and_export(self):
  import datetime
  expiry=(datetime.date.today()+datetime.timedelta(days=45)).isoformat()
  did=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('r5.pdf','/tmp/r5.pdf','f'*64,'r5scope.test','Client','R5-01',expiry,'Operator','approved')))
  created=self.client.post('/api/r5/projects',json={'name':'R5 test','client':'Client','assessment_type':'inventory','authorization_document_id':did,'scope':['r5scope.test'],'status':'active'})
  self.assertEqual(created.status_code,200,created.text); pid=created.json()['id']
  asset=self.client.post(f'/api/r5/projects/{pid}/assets',json={'asset_type':'domain','identifier':'r5scope.test','display_name':'Test Domain','attributes':{'source':'test'}})
  self.assertEqual(asset.status_code,200,asset.text); aid=asset.json()['asset_id']
  duplicate=self.client.post(f'/api/r5/projects/{pid}/assets',json={'asset_type':'domain','identifier':'R5Scope.Test.','attributes':{}})
  self.assertEqual(duplicate.status_code,200); self.assertEqual(duplicate.json()['asset_id'],aid)
  outscope=self.client.post(f'/api/r5/projects/{pid}/assets',json={'asset_type':'domain','identifier':'out-of-scope.test'})
  self.assertEqual(outscope.status_code,403)
  otherasset=self.client.post(f'/api/r5/projects/{pid}/assets',json={'asset_type':'website','identifier':'r5scope.test','display_name':'Web application'})
  self.assertEqual(otherasset.status_code,200); oid=otherasset.json()['asset_id']; self.assertNotEqual(aid,oid)
  relation=self.client.post(f'/api/r5/projects/{pid}/relationships',json={'source_asset_id':aid,'target_asset_id':oid,'relation_type':'hosts'})
  self.assertEqual(relation.status_code,200,relation.text)
  snap1=self.client.post(f'/api/r5/projects/{pid}/snapshots',json={'label':'first'})
  self.assertEqual(snap1.status_code,200); self.assertEqual(len(snap1.json()['changes']),2)
  snap2=self.client.post(f'/api/r5/projects/{pid}/snapshots',json={'label':'second'})
  self.assertEqual(snap2.status_code,200); self.assertEqual(len(snap2.json()['changes']),0)
  other=self.client.post(f'/api/r5/projects/{pid}/assets',json={'asset_type':'ipv4','identifier':'192.0.2.5'})
  self.assertEqual(other.status_code,403) # project is exact domain scope
  graph=self.client.get(f'/api/r5/projects/{pid}/graph').json(); self.assertEqual(len(graph['edges']),1)
  export=self.client.get(f'/api/r5/projects/{pid}/export')
  self.assertEqual(export.status_code,200); self.assertIn('graph',export.json())


 def test_r6_finding_lifecycle_dashboard_dedup_and_scope(self):
  import datetime
  expiry=(datetime.date.today()+datetime.timedelta(days=45)).isoformat()
  did=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('r6.pdf','/tmp/r6.pdf','c'*64,'r6scope.test','Client','R6-01',expiry,'Operator','approved')))
  project=self.client.post('/api/r5/projects',json={'name':'R6 test','client':'Client','assessment_type':'vulnerability','authorization_document_id':did,'scope':['r6scope.test'],'status':'active'})
  self.assertEqual(project.status_code,200,project.text); pid=project.json()['id']
  asset=self.client.post(f'/api/r5/projects/{pid}/assets',json={'asset_type':'domain','identifier':'r6scope.test'})
  self.assertEqual(asset.status_code,200,asset.text); aid=asset.json()['asset_id']
  payload={'asset_id':aid,'cve':'CVE-2021-44228','title':'Log4Shell package advisory','severity':'critical','cvss':10,'epss':0.97,'kev':True,'exposure':'internet','asset_importance':'critical','business_impact':'critical','affected_software':['log4j-core'],'references':['https://nvd.nist.gov/vuln/detail/CVE-2021-44228'],'evidence':[{'source_tool':'osv','evidence_type':'package_advisory','verified_signal':True}]}
  first=self.client.post(f'/api/r6/projects/{pid}/findings',json=payload)
  self.assertEqual(first.status_code,200,first.text); self.assertGreaterEqual(first.json()['risk_score'],85)
  intel_row=asyncio.run(db.rows('SELECT cve,affected_software,references_json FROM r6_vulnerabilities WHERE cve=?',('CVE-2021-44228',)))[0]
  self.assertIn('log4j-core',intel_row['affected_software']); self.assertIn('nvd.nist.gov',intel_row['references_json'])
  second=self.client.post(f'/api/r6/projects/{pid}/findings',json={**payload,'title':'Different title same CVE'})
  self.assertEqual(second.status_code,200); self.assertTrue(second.json()['deduplicated']); self.assertEqual(first.json()['finding_id'],second.json()['finding_id'])
  fid=first.json()['finding_id']
  denied=self.client.post(f'/api/r6/findings/{fid}/status',json={'status':'Confirmed','note':'banner'})
  self.assertEqual(denied.status_code,400)
  confirmed=self.client.post(f'/api/r6/findings/{fid}/status',json={'status':'Confirmed','note':'Reproduced with independent package evidence','actor':'reviewer'})
  self.assertEqual(confirmed.status_code,200,confirmed.text)
  dashboard=self.client.get(f'/api/r6/projects/{pid}/dashboard')
  self.assertEqual(dashboard.status_code,200); self.assertEqual(dashboard.json()['total'],1); self.assertEqual(dashboard.json()['kev_findings'],1)
  outscope=self.client.post(f'/api/r6/projects/{pid}/findings',json={**payload,'asset_id':99999})
  self.assertEqual(outscope.status_code,403)
  adapters=self.client.get('/api/r6/adapters'); self.assertEqual(adapters.status_code,200); self.assertTrue(any(x['id']=='nuclei' for x in adapters.json()['adapters']))
  original=main.REVIEWER_KEY; main.REVIEWER_KEY='r6-reviewer-key'
  try:
   local=self.client.post(f'/api/r6/projects/{pid}/local-approvals',headers={'X-Sentinel-Reviewer-Key':'r6-reviewer-key'},json={'asset_id':aid,'local_path':'/tmp/not-in-workspace','reviewer':'Independent Reviewer'})
   self.assertEqual(local.status_code,403)
  finally: main.REVIEWER_KEY=original

 def test_r7_scoped_proxy_crawler_redaction_passive_findings_and_identity(self):
  import datetime, threading, json
  from http.server import BaseHTTPRequestHandler, HTTPServer
  class Handler(BaseHTTPRequestHandler):
   def do_GET(self):
    if self.path=='/':
     body=b'<html><a href="/profile">Profile</a><form action="/search"><input name="q"></form></html>'
     self.send_response(200); self.send_header('Content-Type','text/html'); self.send_header('Set-Cookie','sid=do-not-store; Path=/'); self.end_headers(); self.wfile.write(body)
    else:
     body=b'{"access_token":"secret-fixture-token","ok":true}'
     self.send_response(200); self.send_header('Content-Type','application/json'); self.end_headers(); self.wfile.write(body)
   def log_message(self,*args): pass
  server=HTTPServer(('127.0.0.1',0),Handler); thread=threading.Thread(target=server.serve_forever,daemon=True); thread.start()
  try:
   expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
   did=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('r7.pdf','/tmp/r7.pdf','a'*64,'127.0.0.1','Client','R7-01',expiry,'Uploader','approved')))
   project=self.client.post('/api/r5/projects',json={'name':'R7 test','client':'Client','assessment_type':'web','authorization_document_id':did,'scope':['127.0.0.1'],'status':'active'})
   self.assertEqual(project.status_code,200,project.text); pid=project.json()['id']
   asset=self.client.post(f'/api/r5/projects/{pid}/assets',json={'asset_type':'ipv4','identifier':'127.0.0.1'})
   self.assertEqual(asset.status_code,200,asset.text); aid=asset.json()['asset_id']
   base=f'http://127.0.0.1:{server.server_port}/'
   response=self.client.post(f'/api/r7/projects/{pid}/proxy/request',json={'asset_id':aid,'url':base,'method':'GET','headers':{'Authorization':'Bearer ephemeral-secret','Cookie':'sid=ephemeral-cookie'}})
   self.assertEqual(response.status_code,200,response.text)
   history=asyncio.run(db.rows('SELECT request_headers,response_body FROM r7_http_history WHERE project_id=?',(pid,)))[0]
   self.assertNotIn('ephemeral-secret',history['request_headers']); self.assertNotIn('ephemeral-cookie',history['request_headers'])
   self.assertNotIn('secret-fixture-token',history['response_body'])
   secret_url=base+'?access_token=url-secret-value'
   self.assertEqual(self.client.post(f'/api/r7/projects/{pid}/proxy/request',json={'asset_id':aid,'url':secret_url,'method':'GET'}).status_code,200)
   saved_url=asyncio.run(db.rows('SELECT url FROM r7_http_history WHERE project_id=? ORDER BY id DESC LIMIT 1',(pid,)))[0]['url']
   self.assertNotIn('url-secret-value',saved_url); self.assertIn('%5BREDACTED%5D',saved_url)
   crawl=self.client.post(f'/api/r7/projects/{pid}/crawl',json={'asset_id':aid,'base_url':base,'max_pages':10})
   self.assertEqual(crawl.status_code,200,crawl.text)
   routes=self.client.get(f'/api/r7/projects/{pid}/routes')
   self.assertEqual(routes.status_code,200); self.assertTrue(any(x['route_type']=='form' for x in routes.json()['routes']))
   passive=self.client.post(f'/api/r7/projects/{pid}/tests/passive',json={'asset_id':aid,'url':base,'method':'GET'})
   self.assertEqual(passive.status_code,200,passive.text); self.assertTrue(passive.json()['findings'])
   self.assertTrue(all(x['status']=='Suspected' for x in self.client.get(f'/api/r7/projects/{pid}/findings').json()['findings']))
   identity=self.client.post(f'/api/r7/projects/{pid}/identities',json={'label':'QA user','role_name':'viewer','subject_ref':'user-qa'})
   self.assertEqual(identity.status_code,200,identity.text)
   imported=self.client.post(f'/api/r7/projects/{pid}/api-documents/import',json={'asset_id':aid,'kind':'openapi','base_url':base,'document':{'openapi':'3.0.0','paths':{'/v1/users':{'get':{'summary':'List users'}}}}})
   self.assertEqual(imported.status_code,200,imported.text); self.assertEqual(imported.json()['endpoints_imported'],1)
   api_routes=self.client.get(f'/api/r7/projects/{pid}/routes').json()['routes']; route=next(x for x in api_routes if x['route_type']=='api')
   comparison=self.client.post(f'/api/r7/projects/{pid}/access-comparisons',json={'route_id':route['id'],'observations':[{'role_name':'viewer','status_code':403,'allowed':False},{'role_name':'viewer','status_code':403,'allowed':False}]})
   self.assertEqual(comparison.status_code,400) # duplicate role cannot simulate a role differential
   admin=self.client.post(f'/api/r7/projects/{pid}/identities',json={'label':'QA admin','role_name':'administrator','subject_ref':'user-admin'})
   self.assertEqual(admin.status_code,200)
   comparison=self.client.post(f'/api/r7/projects/{pid}/access-comparisons',json={'route_id':route['id'],'observations':[{'role_name':'viewer','status_code':403,'allowed':False},{'role_name':'administrator','status_code':200,'allowed':True}]})
   self.assertEqual(comparison.status_code,200,comparison.text)
   captured=self.client.post(f'/api/r7/projects/{pid}/proxy/capture',json={'asset_id':aid,'method':'POST','url':base,'request_headers':{'Authorization':'Bearer bridge-token'},'response_headers':{'Set-Cookie':'sid=bridge-cookie'},'response_body':'{"access_token":"bridge-secret"}','status_code':200})
   self.assertEqual(captured.status_code,200,captured.text)
   bridge_history=asyncio.run(db.rows("SELECT request_headers,response_headers,response_body FROM r7_http_history WHERE source='mitmproxy'"))[0]
   self.assertNotIn('bridge-token',bridge_history['request_headers']); self.assertNotIn('bridge-cookie',bridge_history['response_headers']); self.assertNotIn('bridge-secret',bridge_history['response_body'])
   blocked=self.client.post(f'/api/r7/projects/{pid}/identities',json={'label':'bad','role_name':'admin','notes':'password=secret'})
   self.assertEqual(blocked.status_code,400)
   blocked_ref=self.client.post(f'/api/r7/projects/{pid}/identities',json={'label':'bad ref','role_name':'qa','subject_ref':'Bearer token-secret'})
   self.assertEqual(blocked_ref.status_code,400)
   outside=self.client.post(f'/api/r7/projects/{pid}/proxy/request',json={'asset_id':aid,'url':'http://example.com/','method':'GET'})
   self.assertEqual(outside.status_code,403)
   unsafe=self.client.post(f'/api/r7/projects/{pid}/proxy/request',json={'asset_id':aid,'url':base,'method':'DELETE'})
   self.assertEqual(unsafe.status_code,400)
  finally:
   server.shutdown(); server.server_close(); thread.join(timeout=2)

if __name__=='__main__': unittest.main()

