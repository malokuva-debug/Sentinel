import asyncio, datetime, json, os, tempfile, unittest
from pathlib import Path
from backend.app import ai_orchestration_r1714 as ai

class AgentPlanTests(unittest.TestCase):
    def test_plan_is_bounded_and_requires_independent_review(self):
        plan=ai.build_plan(9,'Authorized test',4)
        self.assertEqual(plan['coordinator'],'coo')
        self.assertTrue(plan['approval']['required'])
        self.assertTrue(plan['approval']['independent_reviewer'])
        self.assertEqual(len(plan['tasks']),8)
        self.assertTrue(all(not x['requires_network'] and not x['requires_shell'] for x in plan['tasks']))
        self.assertEqual(plan['model_backend'],'deterministic_specialist_workers')

    def test_specialists_only_analyze_existing_evidence(self):
        findings=[{'id':1,'title':'Missing HTTP security header','summary':'Header absent','asset':'app.test','severity':'medium','status':'open'},
                  {'id':2,'title':'Hardcoded API key','summary':'Secret found in source','asset':'repo','severity':'high','status':'open'}]
        web=ai.execute_task('web_api_review',{'findings':findings})
        code=ai.execute_task('code_security_review',{'findings':findings})
        self.assertEqual(web['finding_count'],1)
        self.assertEqual(code['finding_count'],1)
        self.assertEqual(findings[0]['status'],'open')

    def test_unknown_tasks_and_unbounded_inputs_rejected(self):
        with self.assertRaises(ValueError): ai.execute_task('shell_exec',{})
        with self.assertRaises(ValueError): ai.execute_task('asset_inventory',{'assets':[{}]*2001})

    def test_report_explicitly_requires_human_review(self):
        out=ai.execute_task('report_synthesis',{'project_id':2,'findings':[],'assets':[],'prior_outputs':{}})
        self.assertEqual(out['report_status'],'draft_requires_independent_human_review')
        self.assertIn('No exploitation',out['limitations'])

class AgentApiTests(unittest.TestCase):
    def setUp(self):
        os.environ['SENTINEL_TESTING']='1'
        from fastapi.testclient import TestClient
        from backend.app import db, main
        self.db=db; self.main=main; self.tmp=tempfile.TemporaryDirectory()
        self.old_db=db.DB_PATH; self.old_main_db=main.DB_PATH; self.old_data=main.DATA_DIR; self.old_key=main.REVIEWER_KEY
        db.DB_PATH=Path(self.tmp.name)/'sentinel.db'; main.DB_PATH=db.DB_PATH; main.DATA_DIR=Path(self.tmp.name); main.REVIEWER_KEY='r1714-test-reviewer-key'
        self.client=TestClient(main.app); self.client.__enter__()
        boot=self.client.post('/api/r15/auth/bootstrap',headers={'X-Sentinel-Reviewer-Key':main.REVIEWER_KEY},json={'username':'admin','display_name':'Test Admin','password':'Strong-test-password-123'})
        assert boot.status_code==200,boot.text
        login=self.client.post('/api/r15/auth/login',json={'username':'admin','password':'Strong-test-password-123'})
        self.admin={'Authorization':'Bearer '+login.json()['access_token']}
        expiry=(datetime.date.today()+datetime.timedelta(days=10)).isoformat()
        self.auth_id=asyncio.run(db.execute('INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES(?,?,?,?,?,?,?,?,?)',('auth.pdf','/tmp/auth.pdf','a'*64,'owned.test','Owner','R1714',expiry,'Owner','approved')))
        self.project_id=asyncio.run(db.execute('INSERT INTO assessment_projects(name,client,assessment_type,status,authorization_document_id,scope) VALUES(?,?,?,?,?,?)',('R17.14 test','Owner','web','active',self.auth_id,'["owned.test"]')))
        asyncio.run(db.execute('INSERT INTO r15_findings(project_id,fingerprint,title,summary,asset,severity,confidence,created_by) VALUES(?,?,?,?,?,?,?,?)',(self.project_id,'f'*64,'Missing security header','HTTP header absent','owned.test','medium','medium',1)))

    def tearDown(self):
        self.client.__exit__(None,None,None)
        self.db.DB_PATH=self.old_db; self.main.DB_PATH=self.old_main_db; self.main.DATA_DIR=self.old_data; self.main.REVIEWER_KEY=self.old_key
        self.tmp.cleanup()

    def test_run_requires_independent_review_then_executes_specialists(self):
        base=f'/api/r17.14/projects/{self.project_id}/ai/agents/runs'
        created=self.client.post(base,headers=self.admin,json={'title':'Authorized evidence review'})
        self.assertEqual(created.status_code,200,created.text)
        run_id=created.json()['run_id']
        self.assertEqual(created.json()['status'],'pending_review')
        blocked=self.client.post(f'{base}/{run_id}/execute',headers=self.admin)
        self.assertEqual(blocked.status_code,409)
        self_review=self.client.post(f'{base}/{run_id}/review',headers=self.admin,json={'decision':'approved'})
        self.assertEqual(self_review.status_code,403)
        user=self.client.post('/api/r15/users',headers=self.admin,json={'username':'reviewer1','display_name':'Independent Reviewer','password':'Strong-review-password-456','role':'reviewer'})
        self.assertEqual(user.status_code,200,user.text)
        member=self.client.post(f'/api/r15/projects/{self.project_id}/members',headers=self.admin,json={'username':'reviewer1','role':'reviewer'})
        self.assertEqual(member.status_code,200,member.text)
        login=self.client.post('/api/r15/auth/login',json={'username':'reviewer1','password':'Strong-review-password-456'})
        reviewer={'Authorization':'Bearer '+login.json()['access_token']}
        approved=self.client.post(f'{base}/{run_id}/review',headers=reviewer,json={'decision':'approved','notes':'Scope and plan reviewed.'})
        self.assertEqual(approved.status_code,200,approved.text)
        self.assertEqual(approved.json()['status'],'approved')
        executed=self.client.post(f'{base}/{run_id}/execute',headers=self.admin)
        self.assertEqual(executed.status_code,200,executed.text)
        self.assertEqual(executed.json()['status'],'completed')
        self.assertEqual(executed.json()['summary']['completed_count'],8)
        self.assertIn('No targets were contacted',executed.json()['summary']['notice'])
        detail=self.client.get(f'{base}/{run_id}',headers=self.admin)
        self.assertEqual(detail.status_code,200,detail.text)
        self.assertEqual(len(detail.json()['events']),20)
        previous='0'*64
        for event in detail.json()['events']:
            payload_json=json.dumps(event['payload'],sort_keys=True,separators=(',',':'))
            expected=ai.event_digest(previous,run_id,event['sequence'],event['event_type'],payload_json)
            self.assertEqual(event['previous_hash'],previous)
            self.assertEqual(event['payload_sha256'],expected)
            previous=expected
        self.assertEqual(len(detail.json()['agent_memory']),8)
        memory=self.client.get(f'/api/r17.14/projects/{self.project_id}/ai/agents/memory',headers=self.admin)
        self.assertEqual(memory.status_code,200,memory.text)
        self.assertEqual(memory.json()['count'],8)
        triggers=asyncio.run(self.db.rows("SELECT name FROM sqlite_master WHERE type='trigger' AND name LIKE 'r1714_agent_%'"))
        trigger_names={x['name'] for x in triggers}
        self.assertTrue({'r1714_agent_events_no_update','r1714_agent_events_no_delete','r1714_agent_reviews_no_update','r1714_agent_reviews_no_delete','r1714_agent_memory_no_update','r1714_agent_memory_no_delete'} <= trigger_names)
        self.assertTrue(all(t['status']=='completed' for t in detail.json()['tasks']))
        backup=self.client.get('/api/system/database/backup')
        self.assertEqual(backup.status_code,200,backup.text)
        restored=self.client.post('/api/system/database/restore',headers={'X-Sentinel-Reviewer-Key':self.main.REVIEWER_KEY},files={'file':('sentinel-backup.db',backup.content,'application/vnd.sqlite3')})
        self.assertEqual(restored.status_code,200,restored.text)
        self.assertEqual(asyncio.run(self.db.integrity_check())['schema_version'],23)

    def test_r1715_runtime_api_exposes_honest_worker_boundary(self):
        response=self.client.get('/api/r17.15/agents/runtime',headers=self.admin)
        self.assertEqual(response.status_code,200,response.text)
        worker=response.json()['worker']
        self.assertEqual(worker['mode'],'one_shot_subprocess')
        self.assertFalse(worker['network_namespace_isolation'])
        self.assertFalse(worker['shell_access'])
        check=self.client.post('/api/r17.15/agents/provider/check',headers=self.admin)
        self.assertEqual(check.status_code,409)

    def test_rejected_plan_cannot_execute(self):
        base=f'/api/r17.14/projects/{self.project_id}/ai/agents/runs'
        created=self.client.post(base,headers=self.admin,json={'title':'Rejected plan test'})
        run_id=created.json()['run_id']
        self.client.post('/api/r15/users',headers=self.admin,json={'username':'reviewer2','display_name':'Reviewer Two','password':'Strong-review-password-789','role':'reviewer'})
        self.client.post(f'/api/r15/projects/{self.project_id}/members',headers=self.admin,json={'username':'reviewer2','role':'reviewer'})
        login=self.client.post('/api/r15/auth/login',json={'username':'reviewer2','password':'Strong-review-password-789'})
        reviewer={'Authorization':'Bearer '+login.json()['access_token']}
        rejected=self.client.post(f'{base}/{run_id}/review',headers=reviewer,json={'decision':'rejected','notes':'Insufficient scope detail.'})
        self.assertEqual(rejected.status_code,200)
        execute=self.client.post(f'{base}/{run_id}/execute',headers=self.admin)
        self.assertEqual(execute.status_code,409)

if __name__=='__main__': unittest.main()
