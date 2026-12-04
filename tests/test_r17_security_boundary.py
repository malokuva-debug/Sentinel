import os, tempfile, unittest, asyncio, json, socket
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch, AsyncMock
from fastapi.testclient import TestClient
from backend.app import db, main

class R17SecurityBoundaryTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory(); self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR; self.old_key=main.REVIEWER_KEY; self.old_testing=os.environ.get('SENTINEL_TESTING')
  os.environ['SENTINEL_TESTING']='0'; db.DB_PATH=Path(self.tmp.name)/'sentinel.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.tmp.name); main.REVIEWER_KEY='r17-reviewer-key-test'
  self.uid_patch=patch('os.geteuid',return_value=1000); self.uid_patch.start()
  self.client=TestClient(main.app,client=('127.0.0.1',12345)); self.client.__enter__()
  self.assertEqual(self.client.post('/api/r15/auth/bootstrap',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'username':'admin','display_name':'Administrator','password':'StrongAdminPassword123!'}).status_code,200)
  login=self.client.post('/api/r15/auth/login',json={'username':'admin','password':'StrongAdminPassword123!'})
  self.login_response=login; self.token=login.json()['access_token']; self.headers={'Authorization':'Bearer '+self.token}
  for role in ('operator','reviewer','client'):
   self.client.post('/api/r15/users',headers=self.headers,json={'username':role,'display_name':role.title(),'password':'StrongUserPassword123!','role':role})
  self.operator=self.client.post('/api/r15/auth/login',json={'username':'operator','password':'StrongUserPassword123!'}).json()['access_token']
  self.reviewer=self.client.post('/api/r15/auth/login',json={'username':'reviewer','password':'StrongUserPassword123!'}).json()['access_token']
 def tearDown(self):
  self.client.__exit__(None,None,None); self.uid_patch.stop(); db.DB_PATH=self.old_db; main.DB_PATH=self.old_main_db; main.DATA_DIR=self.old_data; main.REVIEWER_KEY=self.old_key
  if self.old_testing is None: os.environ.pop('SENTINEL_TESTING',None)
  else: os.environ['SENTINEL_TESTING']=self.old_testing
  self.tmp.cleanup()
 def _project(self,valid_until=None,status='approved',member=None,role='operator'):
  valid_until=valid_until or (date.today()+timedelta(days=7)).isoformat()
  async def create():
   did=await db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('auth.pdf','/tmp/auth.pdf','a'*64,'example.test','issuer','eng-1',valid_until,'tester',status))
   pid=await db.execute('INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES(?,?,?,?)',('Test project',did,'["example.test"]','active'))
   if member:
    uid=(await db.rows('SELECT id FROM r15_users WHERE username=?',(member,)))[0]['id']
    await db.execute('INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?,?,1)',(pid,uid,role))
   return pid
  return asyncio.run(create())
 def test_legacy_api_requires_session(self):
  self.client.cookies.clear()
  self.assertEqual(self.client.get('/api/r4/tools').status_code,401)
  self.assertEqual(self.client.post('/api/targets',json={}).status_code,401)
  self.assertEqual(self.client.get('/api/r4/tools',headers=self.headers).status_code,200)
 def test_public_health_and_client_grant_routes_remain_available(self):
  self.assertEqual(self.client.get('/api/health').status_code,200)
  self.assertEqual(self.client.get('/api/system/capabilities').status_code,200)
  self.assertEqual(self.client.get('/api/r15/client/report').status_code,401)
 def test_logout_revokes_legacy_api_access(self):
  self.assertEqual(self.client.get('/api/r4/tools',headers=self.headers).status_code,200)
  self.assertEqual(self.client.post('/api/r15/auth/logout',headers=self.headers).status_code,200)
  self.assertEqual(self.client.get('/api/r4/tools',headers=self.headers).status_code,401)
 def test_websocket_rejects_missing_session(self):
  with self.assertRaises(Exception):
   with self.client.websocket_connect('/api/r4/jobs/not-a-job/events'): pass
 def test_login_rate_limit_after_five_failures(self):
  for _ in range(5):
   self.assertEqual(self.client.post('/api/r15/auth/login',json={'username':'missing','password':'bad'}).status_code,401)
  response=self.client.post('/api/r15/auth/login',json={'username':'missing','password':'bad'})
  self.assertEqual(response.status_code,429); self.assertEqual(response.headers.get('retry-after'),'300')
 def test_cookie_session_is_http_only_and_csrf_protected(self):
  cookie=self.client.cookies.get('sentinel_session'); csrf=self.client.cookies.get('sentinel_csrf')
  self.assertTrue(cookie and csrf)
  cookie_header=';'.join(self.login_response.headers.get_list('set-cookie'))
  self.assertIn('sentinel_session=',cookie_header); self.assertIn('HttpOnly',cookie_header); self.assertIn('SameSite=strict',cookie_header)
  set_cookie=';'.join(self.client.cookies.jar._cookies['testserver.local']['/'][name].value for name in ('sentinel_session','sentinel_csrf'))
  self.assertTrue(set_cookie)
  self.assertEqual(self.client.get('/api/r15/auth/me').status_code,200)
  self.assertEqual(self.client.post('/api/r15/auth/logout').status_code,403)
  response=self.client.post('/api/r15/auth/logout',headers={'Origin':'http://testserver','X-Sentinel-CSRF':csrf})
  self.assertEqual(response.status_code,200)
  self.assertEqual(self.client.get('/api/r15/auth/me').status_code,401)
 def test_cross_project_access_denied(self):
  pid=self._project(member='operator',role='owner')
  other=self._project()
  self.assertEqual(self.client.get(f'/api/r5/projects/{pid}',headers={'Authorization':'Bearer '+self.operator}).status_code,200)
  self.assertEqual(self.client.get(f'/api/r5/projects/{other}',headers={'Authorization':'Bearer '+self.operator}).status_code,403)
 def test_expired_and_revoked_authorization_denied(self):
  expired=self._project(valid_until=(date.today()-timedelta(days=1)).isoformat(),member='operator',role='owner')
  revoked=self._project(status='revoked',member='operator',role='owner')
  for pid in (expired,revoked):
   self.assertEqual(self.client.get(f'/api/r5/projects/{pid}',headers={'Authorization':'Bearer '+self.operator}).status_code,403)
 def test_reviewer_operator_boundary(self):
  pid=self._project(member='operator',role='owner')
  async def add_reviewer():
   uid=(await db.rows("SELECT id FROM r15_users WHERE username='reviewer'"))[0]['id']
   await db.execute('INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?,?,1)',(pid,uid,'reviewer'))
  asyncio.run(add_reviewer())
  self.assertEqual(self.client.post(f'/api/r6/projects/{pid}/local-approvals',headers={'Authorization':'Bearer '+self.operator},json={}).status_code,403)
  self.assertEqual(self.client.post(f'/api/r6/projects/{pid}/findings',headers={'Authorization':'Bearer '+self.reviewer},json={}).status_code,403)
  self.assertNotEqual(self.client.post(f'/api/r6/projects/{pid}/local-approvals',headers={'Authorization':'Bearer '+self.reviewer},json={}).status_code,403)
 def test_client_identity_cannot_access_internal_project_api(self):
  pid=self._project()
  client_token=self.client.post('/api/r15/auth/login',json={'username':'client','password':'StrongUserPassword123!'}).json()['access_token']
  self.assertEqual(self.client.get(f'/api/r5/projects/{pid}',headers={'Authorization':'Bearer '+client_token}).status_code,403)
 def test_ssrf_blocks_loopback_metadata_and_private_by_default(self):
  for ip in ('127.0.0.1','169.254.169.254','168.63.129.16','192.0.0.192','fd00:ec2::254','10.1.2.3','::1','fe80::1','::ffff:127.0.0.1'):
   with patch('socket.getaddrinfo',return_value=[(socket.AF_INET6 if ':' in ip else socket.AF_INET,socket.SOCK_STREAM,6,'',(ip,0))]):
    with self.assertRaises(Exception): main._r7_resolve_pinned_addresses('target.test')
 def test_ssrf_pins_dns_result_and_rejects_rebinding_target_set(self):
  with patch('socket.getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('8.8.8.8',0))]):
   pinned=main._r7_resolve_pinned_addresses('target.test')
  self.assertEqual(pinned,{'target.test':'8.8.8.8'})
  backend=main._R7PinnedNetworkBackend(pinned)
  backend._backend.connect_tcp=AsyncMock(return_value='connected')
  async def call():
   result=await backend.connect_tcp('target.test',443,timeout=1)
   self.assertEqual(result,'connected')
   backend._backend.connect_tcp.assert_awaited_once_with('8.8.8.8',443,1,None,None)
  asyncio.run(call())
 def test_sql_injection_login_is_not_interpreted(self):
  response=self.client.post('/api/r15/auth/login',json={'username':"admin' OR '1'='1",'password':'wrong'})
  self.assertEqual(response.status_code,401)
 def test_path_traversal_filename_is_confined_on_evidence_upload(self):
  pid=self._project(member='operator',role='owner')
  response=self.client.post(f'/api/r15/projects/{pid}/evidence',headers={'Authorization':'Bearer '+self.operator},files={'file':('../../../../etc/passwd','harmless-evidence','text/plain')})
  self.assertEqual(response.status_code,200)
  stored=list((Path(self.tmp.name)/'r15-evidence'/str(pid)).glob('*'))
  self.assertEqual(len(stored),1); self.assertEqual(stored[0].parent,(Path(self.tmp.name)/'r15-evidence'/str(pid)).resolve())

 def test_malformed_json_and_oversized_declared_body_rejected(self):
  malformed=self.client.post('/api/r15/auth/login',headers={'Content-Type':'application/json'},content='{broken')
  self.assertEqual(malformed.status_code,422)
  from backend.app.main import RequestBodyLimitMiddleware
  async def inner(scope,receive,send): self.fail('oversized body reached inner app')
  middleware=RequestBodyLimitMiddleware(inner,max_bytes=3); sent=[]
  async def receive(): return {'type':'http.request','body':b'1234','more_body':False}
  async def send(message): sent.append(message)
  async def invoke(): await middleware({'type':'http','headers':[(b'content-length',b'4')]},receive,send)
  asyncio.run(invoke()); self.assertEqual(sent[0]['status'],413)
  sent.clear()
  async def stream_receive(): return {'type':'http.request','body':b'1234','more_body':False}
  async def invoke_stream(): await middleware({'type':'http','headers':[]},stream_receive,send)
  asyncio.run(invoke_stream()); self.assertEqual(sent[0]['status'],413)
 def test_audit_and_ai_context_mask_secrets(self):
  from backend.app import analyst_r14
  secret='Bearer ghp_'+'A'*30+' password=hunter2'
  cleaned=analyst_r14.redact({'log':secret,'api_key':'raw-value'})
  self.assertNotIn('ghp_',cleaned['log']); self.assertNotIn('hunter2',cleaned['log']); self.assertNotIn('raw-value',str(cleaned))
  import logging
  record=logging.LogRecord('test',logging.INFO,'',0,'Bearer '+'L'*40+' password=hunter2',(),None)
  main._secret_log_filter.filter(record)
  self.assertNotIn('L'*40,record.getMessage()); self.assertNotIn('hunter2',record.getMessage())
  asyncio.run(db.audit('security.test','Authorization: Bearer '+'Z'*40+' password=hunter2'))
  records=asyncio.run(db.rows("SELECT detail FROM audit WHERE event='security.test'"))
  self.assertTrue(records); self.assertNotIn('Z'*40,records[0]['detail']); self.assertNotIn('hunter2',records[0]['detail'])
 def test_websocket_denies_nonmember_job_subscription(self):
  pid=self._project(); jid='ws-security-test'
  asyncio.run(db.execute("INSERT INTO jobs(id,kind,status,payload) VALUES(?,?,?,?)",(jid,'test','queued',json.dumps({'project_id':pid}))))
  with self.assertRaises(Exception):
   with self.client.websocket_connect(f'/api/r4/jobs/{jid}/events',headers={'Authorization':'Bearer '+self.operator}): pass
 def test_websocket_session_revalidation_detects_revocation(self):
  pid=self._project(member='operator',role='owner')
  user=asyncio.run(main._sentinel_session_from_token(self.operator)); user['_ws_token']=self.operator
  self.assertTrue(asyncio.run(main._websocket_revalidate(user)))
  self.assertTrue(asyncio.run(main._websocket_project_access(user,pid)))
  asyncio.run(db.execute('DELETE FROM r15_project_members WHERE project_id=? AND user_id=?',(pid,user['id'])))
  self.assertFalse(asyncio.run(main._websocket_project_access(user,pid)))
  asyncio.run(db.execute('DELETE FROM r15_sessions WHERE token_hash=?',(main.r15.token_hash(self.operator),)))
  self.assertFalse(asyncio.run(main._websocket_revalidate(user)))
 def test_firmware_archive_traversal_is_detected_without_extraction(self):
  import io,zipfile
  buf=io.BytesIO()
  with zipfile.ZipFile(buf,'w') as archive: archive.writestr('../../outside.txt','marker')
  result=main.code_security_r12.inspect_firmware(buf.getvalue(),'malicious.zip')
  self.assertFalse(result['extracted']); self.assertTrue(any(x.get('safe_path') is False for x in result['entries']))

 def test_project_and_asset_lists_are_membership_filtered(self):
  pid=self._project(member='operator',role='owner'); hidden=self._project()
  headers={'Authorization':'Bearer '+self.operator}
  project_ids={x['id'] for x in self.client.get('/api/r5/projects',headers=headers).json()['projects']}
  self.assertIn(pid,project_ids); self.assertNotIn(hidden,project_ids)
  self.assertEqual(self.client.get('/api/targets',headers=headers).status_code,403)
  self.assertEqual(self.client.get('/api/audit/integrity',headers=headers).status_code,403)
  self.assertEqual(self.client.get('/api/wireless/assets',headers=headers).status_code,403)

 def test_legacy_finding_object_routes_resolve_project_membership(self):
  pid=self._project(); other=self._project(member='operator',role='owner')
  async def seed():
   aid=await db.execute("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status) VALUES('web','example.test','Example','test','authorized')")
   await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(pid,aid))
   fid=await db.execute("INSERT INTO r6_findings(project_id,asset_id,dedup_key,title) VALUES(?,?,?,?)",(pid,aid,'d1','Finding'))
   return fid
  fid=asyncio.run(seed())
  headers={'Authorization':'Bearer '+self.operator}
  response=self.client.post(f'/api/r6/findings/{fid}/status',headers=headers,json={'status':'Confirmed','note':'Verified by human review','actor':'operator'})
  self.assertEqual(response.status_code,403)
  # The same resource route is permitted when the account is a member of its project.
  async def assign():
   uid=(await db.rows("SELECT id FROM r15_users WHERE username='operator'"))[0]['id']
   await db.execute('INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?,?,1)',(pid,uid,'operator'))
  asyncio.run(assign())
  response=self.client.post(f'/api/r6/findings/{fid}/status',headers=headers,json={'status':'Confirmed','note':'Verified by human review','actor':'operator'})
  self.assertEqual(response.status_code,200,response.text)

 def test_pinned_transport_connects_to_ip_but_preserves_origin_host(self):
  import httpx
  async def scenario():
   async def handler(reader,writer):
    request=await reader.read(4096)
    self.assertTrue(b'Host: example.test' in request,request[:300])
    writer.write(b'HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
    await writer.drain(); writer.close(); await writer.wait_closed()
   server=await asyncio.start_server(handler,'127.0.0.1',0); port=server.sockets[0].getsockname()[1]
   transport=await main._r7_pinned_transport({'example.test':'127.0.0.1'})
   async with httpx.AsyncClient(transport=transport,follow_redirects=False,trust_env=False,timeout=3) as client:
    response=await client.get(f'http://example.test:{port}/')
    self.assertEqual(response.status_code,302); self.assertIn('169.254.169.254',response.headers['location'])
   server.close(); await server.wait_closed()
  asyncio.run(scenario())

 def test_session_expiry_and_session_fixation_protection(self):
  second=self.client.post('/api/r15/auth/login',json={'username':'admin','password':'StrongAdminPassword123!'})
  self.assertEqual(second.status_code,200); self.assertNotEqual(second.json()['access_token'],self.token)
  expired=self.client.post('/api/r15/auth/login',json={'username':'operator','password':'StrongUserPassword123!'}).json()['access_token']
  asyncio.run(db.execute("UPDATE r15_sessions SET expires_at='2000-01-01T00:00:00+00:00' WHERE token_hash=?",(main.r15.token_hash(expired),)))
  self.assertEqual(self.client.get('/api/r4/tools',headers={'Authorization':'Bearer '+expired}).status_code,401)
 def test_ip_rate_limit_cannot_be_bypassed_with_new_usernames(self):
  for i in range(20):
   response=self.client.post('/api/r15/auth/login',json={'username':f'not-a-user-{i}','password':'wrong'})
   self.assertEqual(response.status_code,401)
  response=self.client.post('/api/r15/auth/login',json={'username':'another-user','password':'wrong'})
  self.assertEqual(response.status_code,429)

 def test_every_api_operation_has_an_authentication_boundary(self):
  self.client.cookies.clear()
  from fastapi.routing import APIRoute
  import re
  public_ok={'/api/health':200,'/api/system/capabilities':200}
  own_auth=('/api/r15/auth/bootstrap','/api/r15/auth/login')
  own_prefixes=('/api/r15/client/','/api/r15/client/export/','/api/r16/workers/','/api/r17.8/workers/','/api/r17.8/ci/')
  checked=0
  for route in main.app.routes:
   if not isinstance(route,APIRoute) or not route.path.startswith('/api/'): continue
   for method in sorted(route.methods or []):
    if method=='OPTIONS': continue
    path=re.sub(r'\{[^{}]+\}', '1', route.path)
    response=self.client.request(method,path)
    if path in public_ok: self.assertEqual(response.status_code,public_ok[path],(method,path,response.text))
    elif path in own_auth or path.startswith(own_prefixes) or (path.startswith('/api/r16/webhooks/') and path.endswith('/events')):
     self.assertIn(response.status_code,(401,403,404,410,422),(method,path,response.status_code,response.text))
    else: self.assertEqual(response.status_code,401,(method,path,response.status_code,response.text))
    checked+=1
  self.assertGreaterEqual(checked,255)

 def test_evidence_upload_rejects_malformed_mime_metadata(self):
  pid=self._project(member='operator',role='owner')
  response=self.client.post(f'/api/r15/projects/{pid}/evidence',headers={'Authorization':'Bearer '+self.operator},files={'file':('evidence.bin',b'content','not a valid mime')})
  self.assertEqual(response.status_code,400,response.text)

 def test_administrator_only_controls_reject_operator(self):
  headers={'Authorization':'Bearer '+self.operator}
  for method,path in (('POST','/api/r15/users'),('POST','/api/r4/tools/install'),('POST','/api/r4/repositories/refresh'),('POST','/api/r16/plugins/register'),('POST','/api/r16/workers/register'),('POST','/api/r16/workers/1/revoke'),('POST','/api/r16/workers/1/projects/1/assign')):
   response=self.client.request(method,path,headers=headers,json={})
   self.assertEqual(response.status_code,403,(path,response.text))

 def test_login_rate_limit_reservation_is_atomic_under_concurrency(self):
  async def reserve():
   now=1234567890.0
   return await asyncio.gather(*[db.consume_login_attempt('combo-key','ip-key',now,300,5,20) for _ in range(12)])
  results=asyncio.run(reserve())
  self.assertEqual(sum(results),5)

 def test_target_scope_rejects_related_and_out_of_scope_assets(self):
  pid=self._project(member='operator',role='owner')
  async def seed():
   related=await db.execute("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status) VALUES('host','related.example','Related','test','authorized')")
   await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'related')",(pid,related))
   out=await db.execute("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status) VALUES('host','out.example','Out','test','out_of_scope')")
   await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(pid,out))
   wrong_scope=await db.execute("INSERT INTO assets(asset_type,identifier,display_name,source,scope_status) VALUES('host','outside.example','Outside','test','authorized')")
   await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(pid,wrong_scope))
   return related,out,wrong_scope
  related,out,wrong_scope=asyncio.run(seed())
  for asset_id in (related,out,wrong_scope):
   with self.assertRaises(Exception): asyncio.run(main.r17_in_scope_asset(pid,asset_id))

 def test_admin_cannot_operate_under_expired_or_revoked_project_authorization(self):
  expired=self._project(valid_until=(date.today()-timedelta(days=1)).isoformat())
  revoked=self._project(status='revoked')
  admin={'id':1,'role':'admin'}
  for pid in (expired,revoked):
   with self.assertRaises(Exception): asyncio.run(main._project_policy(admin,pid,'POST',f'/api/r5/projects/{pid}/assets'))
   self.assertIsNone(asyncio.run(main._project_policy(admin,pid,'GET',f'/api/r5/projects/{pid}')))

 def test_websocket_cookie_origin_is_restricted(self):
  from types import SimpleNamespace
  token=self.operator
  bad=SimpleNamespace(headers={'origin':'https://attacker.example','authorization':''},cookies={'sentinel_session':token},scope={'subprotocols':[]},client=SimpleNamespace(host='127.0.0.1'),url=SimpleNamespace(path='/api/r4/jobs/1/events'))
  self.assertIsNone(asyncio.run(main._websocket_session(bad)))
  good=SimpleNamespace(headers={'origin':'http://127.0.0.1:5173','authorization':''},cookies={'sentinel_session':token},scope={'subprotocols':[]},client=SimpleNamespace(host='127.0.0.1'),url=SimpleNamespace(path='/api/r4/jobs/1/events'))
  self.assertEqual(asyncio.run(main._websocket_session(good))['id'],(asyncio.run(db.rows("SELECT id FROM r15_users WHERE username='operator'"))[0]['id']))

if __name__=='__main__': unittest.main()
