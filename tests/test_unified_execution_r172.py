import asyncio, tempfile, unittest, sqlite3
from unittest.mock import patch
from pathlib import Path
from datetime import date
from backend.app import db
from backend.app.unified_execution import UnifiedExecutionEngine, register, ADAPTERS

class UnifiedExecutionR172Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.old=db.DB_PATH; db.DB_PATH=Path(self.tmp.name)/'r172.db'; await db.init_db()
        self.doc=await db.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('auth.pdf','/tmp/auth','a'*64,'example.com','issuer','engagement',?,'operator','approved')",(date(date.today().year+1,1,1).isoformat(),))
        self.owner=await db.execute("INSERT INTO r15_users(username,display_name,password_hash,role,active) VALUES('owner','Owner','x','operator',1)")
        self.reviewer=await db.execute("INSERT INTO r15_users(username,display_name,password_hash,role,active) VALUES('reviewer','Reviewer','x','reviewer',1)")
        self.project=await db.execute("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('R172 test',?,'[\"example.com\"]','active')",(self.doc,))
        await db.execute("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?, 'owner',?)",(self.project,self.owner,self.owner))
        await db.execute("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?, 'reviewer',?)",(self.project,self.reviewer,self.owner))
        self.engine=UnifiedExecutionEngine(concurrency=2,project_concurrency=1)

    async def asyncTearDown(self):
        await self.engine.stop(); db.DB_PATH=self.old; self.tmp.cleanup()

    async def create(self, key=None, job_type='r5.asset_inventory', payload=None):
        return await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type=job_type,module=job_type.split('.')[0],payload=payload or {},idempotency_key=key,timeout_seconds=int((payload or {}).get('_timeout_seconds',900)))

    async def approve_and_run(self, job):
        await self.engine.approve(job['id'],self.reviewer); await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),3); return await self.engine.get(job['id'])

    async def test_approval_gates_execution_and_structured_result_links(self):
        job=await self.create(); self.assertEqual(job['status'],'authorization_pending')
        final=await self.approve_and_run(job)
        self.assertEqual(final['status'],'completed')
        self.assertEqual(final['result']['schema'],'sentinel.execution-result.v1')
        self.assertEqual(final['result']['links']['authorization_id'],self.doc)
        self.assertEqual(final['result']['links']['execution_id'],job['id'])
        chain=await db.verify_job_event_chain(job['id']); self.assertTrue(chain['valid'])
        with self.assertRaises(sqlite3.IntegrityError): await db.execute('DELETE FROM r17_job_events WHERE job_id=?',(job['id'],))

    async def test_engine_rejects_self_approval_and_reviewer_job_control(self):
        job=await self.create()
        with self.assertRaises(PermissionError): await self.engine.approve(job['id'],self.owner)
        with self.assertRaises(PermissionError): await self.engine.cancel(job['id'],self.reviewer)

    async def test_duplicate_submission_is_idempotent(self):
        a=await self.create('idem-key-0001'); b=await self.create('idem-key-0001')
        self.assertEqual(a['id'],b['id'])
        self.assertEqual(await db.rows('SELECT COUNT(*) n FROM r17_jobs'),[{'n':1}])

    async def test_revoked_authorization_blocks_before_execution(self):
        job=await self.create(); await self.engine.approve(job['id'],self.reviewer)
        await db.execute("UPDATE authorization_documents SET status='revoked' WHERE id=?",(self.doc,))
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),3)
        final=await self.engine.get(job['id']); self.assertEqual(final['status'],'permission_denied')

    async def test_revoked_approval_terminates_active_job(self):
        gate=asyncio.Event()
        @register('test.revocable')
        async def slow(payload,row,ctx):
            await ctx.checkpoint('waiting',10); gate.set(); await asyncio.sleep(5); return {'ok':True}
        job=await self.create(job_type='test.revocable'); await self.engine.approve(job['id'],self.reviewer); await self.engine.start()
        for _ in range(100):
            if gate.is_set(): break
            await asyncio.sleep(.01)
        self.assertTrue(gate.is_set())
        await self.engine.revoke_approval(job['id'],self.reviewer,'test revoke')
        await asyncio.wait_for(self.engine.queue.join(),3)
        self.assertEqual((await self.engine.get(job['id']))['status'],'permission_denied')

    async def test_timeout_is_persisted(self):
        @register('test.timeout')
        async def slow(payload,row,ctx): await asyncio.sleep(1.2); return {'ok':True}
        job=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='test.timeout',module='test',payload={},timeout_seconds=1)
        final=await self.approve_and_run(job); self.assertEqual(final['status'],'timed_out')

    async def test_cancel_running_job(self):
        started=asyncio.Event()
        @register('test.cancel')
        async def slow(payload,row,ctx): started.set(); await asyncio.sleep(5); return {'ok':True}
        job=await self.create(job_type='test.cancel'); await self.engine.approve(job['id'],self.reviewer); await self.engine.start()
        for _ in range(100):
            if started.is_set(): break
            await asyncio.sleep(.01)
        self.assertTrue(started.is_set()); await self.engine.cancel(job['id'],self.owner); await asyncio.wait_for(self.engine.queue.join(),3)
        self.assertEqual((await self.engine.get(job['id']))['status'],'cancelled')

    async def test_output_overflow_fails_job(self):
        @register('test.overflow')
        async def noisy(payload,row,ctx):
            for _ in range(60): await ctx.output('x'*20000)
            return {'ok':True}
        job=await self.create(job_type='test.overflow'); final=await self.approve_and_run(job)
        self.assertEqual(final['status'],'failed')
        self.assertIn('OverflowError',final['error']['code'])

    async def test_restart_recovers_committed_approval_before_queueing(self):
        job=await self.create()
        await db.execute("UPDATE r17_job_approvals SET status='approved',decision_by=?,decided_at=CURRENT_TIMESTAMP WHERE id=?",(self.reviewer,job['approval_id']))
        # Simulate a crash after the reviewer decision committed but before the job was queued.
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),3)
        final=await self.engine.get(job['id'])
        self.assertEqual(final['status'],'completed')

    async def test_restart_marks_running_job_failed_without_replay(self):
        job=await self.create()
        await db.execute("UPDATE r17_jobs SET status='running' WHERE id=?",(job['id'],))
        await self.engine.start()
        final=await self.engine.get(job['id'])
        self.assertEqual(final['status'],'failed')
        self.assertEqual(final['error']['code'],'worker_interrupted')

    async def test_asset_scope_is_rechecked(self):
        asset=await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('domain','example.com','test','authorized')")
        await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(self.project,asset))
        job=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r5.asset_inventory',module='r5',payload={},asset_id=asset)
        await db.execute("UPDATE assets SET identifier='outside.example' WHERE id=?",(asset,))
        await self.engine.approve(job['id'],self.reviewer); await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),3)
        self.assertEqual((await self.engine.get(job['id']))['status'],'permission_denied')


    async def test_dependency_queue_waits_for_prerequisite_then_releases(self):
        parent=await self.create(key='parent-job-0001')
        child=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r5.asset_inventory',module='r5',payload={},dependency_job_ids=[parent['id']])
        await self.engine.approve(child['id'],self.reviewer)
        await self.engine.approve(parent['id'],self.reviewer)
        self.assertEqual(await self.engine._dependency_state(child['id']),'waiting')
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),5)
        self.assertEqual((await self.engine.get(parent['id']))['status'],'completed')
        self.assertEqual((await self.engine.get(child['id']))['status'],'completed')

    async def test_dependency_failure_blocks_dependent_job(self):
        @register('test.dep_fail')
        async def broken(payload,row,ctx): raise RuntimeError('permanent failure')
        parent=await self.create(job_type='test.dep_fail')
        child=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r5.asset_inventory',module='r5',payload={},dependency_job_ids=[parent['id']])
        await self.engine.approve(parent['id'],self.reviewer); await self.engine.approve(child['id'],self.reviewer)
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),5)
        self.assertEqual((await self.engine.get(parent['id']))['status'],'failed')
        self.assertEqual((await self.engine.get(child['id']))['status'],'permission_denied')

    async def test_transient_retry_exhaustion_moves_job_to_dead_letter(self):
        calls={'n':0}; original=ADAPTERS['r5.asset_inventory']
        async def flaky(payload,row,ctx):
            calls['n']+=1
            raise OSError('simulated worker disconnect')
        ADAPTERS['r5.asset_inventory']=flaky
        try:
            job=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r5.asset_inventory',module='r5',payload={'_max_attempts':2,'_retry_safe':True})
            await self.engine.approve(job['id'],self.reviewer); await self.engine.start()
            for _ in range(100):
                final=await self.engine.get(job['id'])
                if final['status']=='failed': break
                await asyncio.sleep(.1)
            self.assertEqual(final['status'],'failed'); self.assertEqual(calls['n'],3)
            dead=await db.rows('SELECT attempts FROM r17_dead_letters WHERE job_id=?',(job['id'],))
            self.assertEqual(dead[0]['attempts'],3)
        finally: ADAPTERS['r5.asset_inventory']=original

    async def test_durable_retry_survives_engine_restart(self):
        from backend.app import unified_execution as ue
        old_retry_base=ue.RETRY_BASE_SECONDS; ue.RETRY_BASE_SECONDS=30
        calls={'n':0}; original=ADAPTERS['r5.asset_inventory']
        async def flaky(payload,row,ctx):
            calls['n']+=1
            if calls['n']==1: raise OSError('transient disconnect before restart')
            return await original(payload,row,ctx)
        ADAPTERS['r5.asset_inventory']=flaky
        try:
            job=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r5.asset_inventory',module='r5',payload={'_max_attempts':1,'_retry_safe':True})
            await self.engine.approve(job['id'],self.reviewer); await self.engine.start()
            for _ in range(100):
                row=(await db.rows('SELECT status,next_attempt_at,attempt_count FROM r17_jobs WHERE id=?',(job['id'],)))[0]
                if row['status']=='queued' and row['next_attempt_at']: break
                await asyncio.sleep(.05)
            self.assertEqual(row['status'],'queued'); self.assertEqual(row['attempt_count'],1)
            await self.engine.stop()
            await db.execute("UPDATE r17_jobs SET next_attempt_at='2000-01-01 00:00:00' WHERE id=?",(job['id'],))
            await self.engine.start()
            for _ in range(100):
                final=await self.engine.get(job['id'])
                if final['status'] in ('completed','failed'): break
                await asyncio.sleep(.05)
            self.assertEqual(final['status'],'completed'); self.assertEqual(calls['n'],2)
        finally:
            ADAPTERS['r5.asset_inventory']=original
            ue.RETRY_BASE_SECONDS=old_retry_base
            await self.engine.stop()

    async def test_schedule_lock_is_atomic_and_expires(self):
        workflow=await db.execute("INSERT INTO r16_workflows(project_id,name,definition_json,definition_sha256,created_by) VALUES(?,?,?,?,?)",(self.project,'lock test','{}','a'*64,self.owner))
        schedule=await db.execute("INSERT INTO r16_schedules(workflow_id,project_id,interval_minutes,next_run_at,created_by) VALUES(?,?,60,'2099-01-01 00:00:00',?)",(workflow,self.project,self.owner))
        await db.execute("INSERT INTO r178_schedule_locks(schedule_id,lock_token,locked_until) VALUES(?,?,'2099-01-01 00:00:00') ON CONFLICT(schedule_id) DO UPDATE SET lock_token=excluded.lock_token,locked_until=excluded.locked_until WHERE r178_schedule_locks.locked_until<=CURRENT_TIMESTAMP",(schedule,'scheduler-a'))
        await db.execute("INSERT INTO r178_schedule_locks(schedule_id,lock_token,locked_until) VALUES(?,?,'2099-01-01 00:00:00') ON CONFLICT(schedule_id) DO UPDATE SET lock_token=excluded.lock_token,locked_until=excluded.locked_until WHERE r178_schedule_locks.locked_until<=CURRENT_TIMESTAMP",(schedule,'scheduler-b'))
        lock=(await db.rows('SELECT lock_token FROM r178_schedule_locks WHERE schedule_id=?',(schedule,)))[0]
        self.assertEqual(lock['lock_token'],'scheduler-a')
        await db.execute("UPDATE r178_schedule_locks SET locked_until='2000-01-01 00:00:00' WHERE schedule_id=?",(schedule,))
        await db.execute("INSERT INTO r178_schedule_locks(schedule_id,lock_token,locked_until) VALUES(?,?,'2099-01-01 00:00:00') ON CONFLICT(schedule_id) DO UPDATE SET lock_token=excluded.lock_token,locked_until=excluded.locked_until WHERE r178_schedule_locks.locked_until<=CURRENT_TIMESTAMP",(schedule,'scheduler-b'))
        lock=(await db.rows('SELECT lock_token FROM r178_schedule_locks WHERE schedule_id=?',(schedule,)))[0]
        self.assertEqual(lock['lock_token'],'scheduler-b')

    async def test_all_registered_module_adapters_execute_against_real_schema(self):
        types=['r5.asset_inventory','r6.finding_inventory','r7.web_inventory','r8.service_inventory','r9.wireless_inventory','r10.identity_inventory','r11.validation_inventory','r12.source_analysis','r13.forensic_inventory','r13.log_ingestion','r14.knowledge_inventory','r16.workflow_inventory','r16.readonly_workflow']
        definition={'nodes':[{'id':'inventory-1','type':'inventory'}],'order':['inventory-1']}
        workflow_id=await db.execute('INSERT INTO r16_workflows(project_id,name,definition_json,definition_sha256,enabled,created_by) VALUES(?,?,?,?,1,?)',(self.project,'Read-only inventory workflow',__import__('json').dumps(definition),'b'*64,self.owner))
        jobs=[]
        for index,job_type in enumerate(types):
            payload=({'files':[{'path':'sample.py','content':'import os\n'}]} if job_type=='r12.source_analysis' else ({'operator':'Analyst','title':'R17.2 test log','text':'Nov 29 10:00:00 server sshd: Failed password for admin from 192.0.2.8'} if job_type=='r13.log_ingestion' else ({'workflow_id':workflow_id} if job_type=='r16.readonly_workflow' else {})))
            job=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type=job_type,module=job_type.split('.')[0],payload=payload,idempotency_key=f'module-{index:02d}')
            await self.engine.approve(job['id'],self.reviewer)
            jobs.append(job['id'])
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),10)
        statuses=[(await self.engine.get(jid))['status'] for jid in jobs]
        self.assertEqual(statuses,['completed']*len(types))

    async def test_project_concurrency_limit_is_enforced(self):
        active=0; maximum=0
        @register('test.concurrent')
        async def concurrent(payload,row,ctx):
            nonlocal active,maximum
            active+=1; maximum=max(maximum,active)
            await asyncio.sleep(.04)
            active-=1
            return {'ok':True}
        jobs=[]
        for i in range(3):
            job=await self.create(job_type='test.concurrent',payload={'n':i}); await self.engine.approve(job['id'],self.reviewer); jobs.append(job['id'])
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),5)
        self.assertEqual(maximum,1)
        states=[(await self.engine.get(j))['status'] for j in jobs]
        self.assertEqual(states,['completed']*len(jobs))

    async def test_retry_creates_new_approval_gated_job(self):
        @register('test.retry')
        async def broken(payload,row,ctx): raise RuntimeError('deliberate test failure')
        old=await self.create(job_type='test.retry'); final=await self.approve_and_run(old)
        self.assertEqual(final['status'],'failed')
        retried=await self.engine.retry(old['id'],self.owner)
        self.assertNotEqual(retried['id'],old['id'])
        self.assertEqual(retried['status'],'authorization_pending')

    async def test_database_failure_during_submission_leaves_no_orphan_approval(self):
        original=db.create_r17_job
        async def failing_create(*args,**kwargs):
            raise sqlite3.OperationalError('simulated database outage')
        with patch('backend.app.unified_execution.db.create_r17_job',side_effect=failing_create):
            with self.assertRaises(sqlite3.OperationalError): await self.create()
        self.assertEqual(await db.rows('SELECT COUNT(*) n FROM r17_jobs'),[{'n':0}])
        self.assertEqual(await db.rows('SELECT COUNT(*) n FROM r17_job_approvals'),[{'n':0}])

    async def test_arbitrary_command_adapter_is_not_registered(self):
        with self.assertRaises(ValueError):
            await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='shell.exec',module='shell',payload={'command':'id'})

    async def test_r8_tcp_adapter_pins_one_dns_result_set(self):
        import ssl
        from unittest.mock import AsyncMock
        asset=await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('host','example.com','test','authorized')")
        await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(self.project,asset))
        class Writer:
            def get_extra_info(self,key): return None
            def close(self): pass
            async def wait_closed(self): pass
        writer=Writer()
        async def open_conn(*args,**kwargs): return object(),writer
        from backend.app import infrastructure_r8
        with patch('backend.app.infrastructure_r8.safe_addresses',return_value=['203.0.113.8']) as resolver, patch('backend.app.unified_execution.asyncio.open_connection',new=AsyncMock(side_effect=open_conn)) as connector:
            job=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r8.tcp_assessment',module='r8',payload={'ports':[80]},asset_id=asset)
            final=await self.approve_and_run(job)
        self.assertEqual(final['status'],'completed',final)
        self.assertEqual(final['result']['data']['resolved_addresses_pinned'],['203.0.113.8'])
        self.assertEqual(resolver.call_count,1); self.assertEqual(connector.await_count,1)

    async def test_r8_cooperative_pause_and_resume(self):
        import asyncio
        from unittest.mock import AsyncMock
        asset=await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('host','example.com','test','authorized')")
        await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(self.project,asset))
        started=asyncio.Event()
        class Writer:
            def get_extra_info(self,key): return None
            def close(self): pass
            async def wait_closed(self): pass
        async def open_conn(*args,**kwargs):
            started.set(); await asyncio.sleep(.1); return object(),Writer()
        with patch('backend.app.infrastructure_r8.safe_addresses',return_value=['203.0.113.9']), patch('backend.app.unified_execution.asyncio.open_connection',new=AsyncMock(side_effect=open_conn)):
            job=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r8.tcp_assessment',module='r8',payload={'ports':[80]},asset_id=asset)
            await self.engine.approve(job['id'],self.reviewer); await self.engine.start()
            await asyncio.wait_for(started.wait(),2)
            paused=await self.engine.pause(job['id'],self.owner)
            self.assertEqual(paused['status'],'paused')
            resumed=await self.engine.resume(job['id'],self.owner)
            self.assertEqual(resumed['status'],'running')
            await asyncio.wait_for(self.engine.queue.join(),3)
        self.assertEqual((await self.engine.get(job['id']))['status'],'completed')

    async def test_r7_safe_http_adapter_uses_existing_pinned_fetcher(self):
        asset=await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('website','example.com','test','authorized')")
        await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(self.project,asset))
        result={'url':'https://example.com/','status_code':200,'headers':{},'body':'ok','duration_ms':4}
        with patch('backend.app.main.r7_http_fetch',new=__import__('unittest').mock.AsyncMock(return_value=result)) as fetcher:
            job=await self.engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r7.safe_http_request',module='r7',payload={'url':'https://example.com/','method':'GET'},asset_id=asset)
            final=await self.approve_and_run(job)
        self.assertEqual(final['status'],'completed',final); fetcher.assert_awaited_once()

    async def test_project_quota_and_concurrency_settings(self):
        engine=UnifiedExecutionEngine(concurrency=2,project_concurrency=1)
        self.assertEqual(engine.concurrency,2); self.assertEqual(engine.project_concurrency,1)
        jobs=[]
        for i in range(20): jobs.append(await engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r5.asset_inventory',module='r5',payload={},idempotency_key=f'quota-{i:03d}'))
        with self.assertRaises(ValueError): await engine.submit(project_id=self.project,owner_user_id=self.owner,authorization_id=self.doc,job_type='r5.asset_inventory',module='r5',payload={},idempotency_key='quota-overflow')
        await engine.stop()

if __name__=='__main__': unittest.main()

class UnifiedExecutionR172ApiTests(unittest.TestCase):
    def setUp(self):
        import os,datetime
        from fastapi.testclient import TestClient
        from backend.app import main
        self.temp=tempfile.TemporaryDirectory(); self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR; self.old_key=main.REVIEWER_KEY; self.old_test=os.environ.get('SENTINEL_TESTING')
        os.environ['SENTINEL_TESTING']='1'; db.DB_PATH=Path(self.temp.name)/'api.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.temp.name); main.REVIEWER_KEY='r172-test-reviewer'
        self.client=TestClient(main.app); self.client.__enter__()
        expiry=(datetime.date.today()+datetime.timedelta(days=30)).isoformat()
        self.doc=db._execute_sync("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('auth.pdf','/tmp/auth','a'*64,'example.com','client','R172',?,'uploader','approved')",(expiry,))
        project=self.client.post('/api/r5/projects',json={'name':'R172 API Project','client':'client','assessment_type':'security','authorization_document_id':self.doc,'scope':['example.com'],'status':'active'})
        self.assertEqual(project.status_code,200,project.text); self.project=project.json()['id']
        bootstrap=self.client.post('/api/r15/auth/bootstrap',headers={'X-Sentinel-Reviewer-Key':'r172-test-reviewer'},json={'username':'admin','display_name':'Administrator','password':'StrongAdminPassword123!'})
        self.assertEqual(bootstrap.status_code,200,bootstrap.text)
        self.admin=self.login('admin','StrongAdminPassword123!'); self.client.headers.update({'Authorization':'Bearer '+self.admin})
        self.client.post(f'/api/r15/projects/{self.project}/claim-owner')
        self.client.post('/api/r15/users',json={'username':'reviewer','display_name':'Independent Reviewer','password':'StrongReviewerPassword123!','role':'reviewer'})
        self.client.post(f'/api/r15/projects/{self.project}/members',json={'username':'reviewer','role':'reviewer'})
        self.reviewer=self.login('reviewer','StrongReviewerPassword123!')

    def tearDown(self):
        from backend.app import main
        self.client.__exit__(None,None,None); db.DB_PATH=self.old_db; main.DB_PATH=self.old_main_db; main.DATA_DIR=self.old_data; main.REVIEWER_KEY=self.old_key
        import os
        if self.old_test is None: os.environ.pop('SENTINEL_TESTING',None)
        else: os.environ['SENTINEL_TESTING']=self.old_test
        self.temp.cleanup()

    def login(self,username,password):
        response=self.client.post('/api/r15/auth/login',json={'username':username,'password':password})
        self.assertEqual(response.status_code,200,response.text); return response.json()['access_token']

    def test_submit_requires_reviewer_and_completes_through_unified_api(self):
        body={'job_type':'r5.asset_inventory','payload':{},'timeout_seconds':30}
        submitted=self.client.post(f'/api/r17.2/projects/{self.project}/jobs',json=body)
        self.assertEqual(submitted.status_code,200,submitted.text); job=submitted.json()
        self.assertEqual(job['status'],'authorization_pending'); self.assertNotIn('payload',job)
        denied=self.client.post(f"/api/r17.2/projects/{self.project}/jobs/{job['id']}/approve",data={'notes':'reviewed'})
        self.assertEqual(denied.status_code,403)
        self.client.headers.update({'Authorization':'Bearer '+self.reviewer})
        approved=self.client.post(f"/api/r17.2/projects/{self.project}/jobs/{job['id']}/approve",data={'notes':'Independent approval'})
        self.assertEqual(approved.status_code,200,approved.text)
        import time
        final=None
        for _ in range(100):
            final=self.client.get(f"/api/r17.2/projects/{self.project}/jobs/{job['id']}").json()
            if final['status'] in ('completed','failed','permission_denied','timed_out'): break
            time.sleep(.03)
        self.assertEqual(final['status'],'completed',final)
        verified=self.client.get(f"/api/r17.2/projects/{self.project}/jobs/{job['id']}/events/verify")
        self.assertEqual(verified.status_code,200,verified.text); self.assertTrue(verified.json()['valid'])
        with self.client.websocket_connect(f"/api/r17.2/projects/{self.project}/jobs/{job['id']}/stream",headers={'Authorization':'Bearer '+self.reviewer,'Origin':'http://127.0.0.1:5173'}) as socket:
            stream=[]
            for _ in range(50):
                event=socket.receive_json(); stream.append(event)
                if event.get('event_type')=='stream_closed': break
        self.assertTrue(any(event.get('event_type')=='stream_closed' for event in stream))
