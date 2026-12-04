import asyncio, tempfile, unittest, json, hashlib
from pathlib import Path
from datetime import date
from backend.app import db
from backend.app.unified_execution import UnifiedExecutionEngine
import backend.app.unified_execution as unified_execution
import backend.app.config as app_config
from backend.app import assessment_orchestration_r174 as orch

class AssessmentOrchestrationR174Tests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.old=db.DB_PATH; db.DB_PATH=Path(self.tmp.name)/'r174.db'; self.old_exec_data=app_config.DATA_DIR; self.old_orch_data=orch.DATA_DIR; self.test_data=Path(self.tmp.name)/'data'; app_config.DATA_DIR=self.test_data; orch.DATA_DIR=self.test_data; await db.init_db()
        self.doc=await db.execute("INSERT INTO authorization_documents(filename,stored_path,sha256,scope_host,issuer,engagement_ref,valid_until,uploaded_by,status) VALUES('auth.pdf','/tmp/auth','x','example.com','issuer','local-lab',?,'owner','approved')",(date(date.today().year+1,1,1).isoformat(),))
        self.owner=await db.execute("INSERT INTO r15_users(username,display_name,password_hash,role,active) VALUES('owner','Owner','x','operator',1)")
        self.reviewer=await db.execute("INSERT INTO r15_users(username,display_name,password_hash,role,active) VALUES('reviewer','Reviewer','x','reviewer',1)")
        self.project=await db.execute("INSERT INTO assessment_projects(name,authorization_document_id,scope,status) VALUES('Local lab',?,'[\"example.com\"]','active')",(self.doc,))
        await db.execute("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?, 'owner',?)",(self.project,self.owner,self.owner))
        await db.execute("INSERT INTO r15_project_members(project_id,user_id,role,assigned_by) VALUES(?,?, 'reviewer',?)",(self.project,self.reviewer,self.owner))
        self.asset=await db.execute("INSERT INTO assets(asset_type,identifier,source,scope_status) VALUES('domain','example.com','test','authorized')")
        await db.execute("INSERT INTO project_assets(project_id,asset_id,relationship) VALUES(?,?,'in_scope')",(self.project,self.asset))
        self.engine=UnifiedExecutionEngine(concurrency=2,project_concurrency=1); orch.execution_engine=self.engine
        self.plan={'discovery':[{'key':'inventory','job_type':'r5.asset_inventory','payload':{}}],
                   'assessment':[{'key':'sast','job_type':'r12.source_analysis','payload':{'name':'lab.py','files':[{'path':'lab.py','content':'import subprocess\ndef run(x): return subprocess.run(x, shell=True)\n'}]}}],
                   'validation':[], 'validation_not_required_reason':'This local code-only lab excludes network and exploit validation; no validation action is claimed.'}

    async def asyncTearDown(self):
        await self.engine.stop(); db.DB_PATH=self.old; app_config.DATA_DIR=self.old_exec_data; orch.DATA_DIR=self.old_orch_data; self.tmp.cleanup()

    async def make(self,plan=None):
        return await orch.create(self.project,self.owner,'R17.4 local assessment',plan or self.plan)

    async def approve(self,a): return await orch.approve(a['id'],self.reviewer,'Scope and plan reviewed.')

    async def run_stage_jobs(self,a):
        result=await orch.advance(a['id'],self.owner)
        self.assertEqual(result['status'],'awaiting_job_approval')
        current=await orch.get_assessment(a['id']); links=await orch._stage_jobs(current,current['current_stage'])
        for j in links: await self.engine.approve(j['id'],self.reviewer,'Approved exact scoped operation.')
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),5)
        return await orch.advance(a['id'],self.owner)

    async def test_full_assessment_lifecycle_to_reviewer_approved_report_and_closure(self):
        plan_id=await db.execute("INSERT INTO r11_plans(project_id,asset_id,test_id,title,operator,parameters_json,status) VALUES(?,?,'evidence_consistency','Evidence consistency review','operator1',?,'approved')",(self.project,self.asset,json.dumps({'evidence':'Finding ID R12-1 VERIFIED: source review evidence fixture'})))
        approval_id=await db.execute("INSERT INTO r11_approvals(plan_id,project_id,asset_id,authorization_document_id,test_id,exact_target,operation,reviewer) VALUES(?,?,?,?,'evidence_consistency','example.com','evidence_consistency','Independent Reviewer')",(plan_id,self.project,self.asset,self.doc))
        plan={**self.plan,'validation':[{'key':'r11-evidence-review','job_type':'r11.approved_validation_plan','asset_id':self.asset,'payload':{'plan_id':plan_id,'approval_id':approval_id,'operator':'operator1','confirmation':'RUN EVIDENCE_CONSISTENCY ON example.com'}}]}
        a=await self.make(plan); self.assertEqual(a['current_stage'],'project')
        with self.assertRaises(PermissionError): await orch.approve(a['id'],self.owner)
        await self.approve(a)
        result=await self.run_stage_jobs(a); self.assertEqual(result['current_stage'],'assessment')
        result=await self.run_stage_jobs(await orch.get_assessment(a['id'])); self.assertEqual(result['current_stage'],'correlation')
        result=await orch.advance(a['id'],self.owner); self.assertEqual(result['current_stage'],'validation')
        result=await self.run_stage_jobs(await orch.get_assessment(a['id'])); self.assertEqual(result['current_stage'],'evidence')
        result=await orch.advance(a['id'],self.owner); self.assertEqual(result['current_stage'],'reporting')
        stored_after_evidence=await orch.get_assessment(a['id']); self.assertEqual(stored_after_evidence['evidence_check']['status'],'valid'); self.assertGreaterEqual(stored_after_evidence['evidence_check']['checked'],2)
        source_row=(await db.rows('SELECT id FROM r174_source_evidence WHERE assessment_id=?',(a['id'],)))[0]
        from backend.app.main import r174_download_source_evidence
        download=await r174_download_source_evidence(self.project,a['id'],source_row['id'],{'id':self.owner,'role':'operator'})
        self.assertTrue(Path(download.path).is_file())
        report=await orch.advance(a['id'],self.owner); self.assertEqual(report['status'],'draft')
        stored=await db.rows('SELECT * FROM r15_reports WHERE id=?',(report['report_id'],))
        report_json=json.loads(stored[0]['content_json'])
        self.assertIn('confirmed_findings',report_json); self.assertIn('unconfirmed_findings',report_json); self.assertTrue(report_json['limitations']); self.assertTrue(any(f['source']=='R12 static source analysis' for f in report_json['findings'])); self.assertTrue(report_json['execution_records']); self.assertGreaterEqual(sum(report_json['risk_counts'].values()),1); self.assertEqual(len(report['report_ids']),2); self.assertEqual(report_json['report_type'],'technical')
        from backend.app.main import r15_approve_report
        for rid in report['report_ids']: await r15_approve_report(rid,{'id':self.reviewer,'role':'reviewer'})
        result=await orch.advance(a['id'],self.owner); self.assertEqual(result['current_stage'],'closure')
        result=await orch.advance(a['id'],self.owner); self.assertEqual(result['status'],'closed')
        timeline=await orch.timeline(a['id']); self.assertEqual(timeline['assessment']['current_stage'],'closed')
        self.assertTrue(timeline['events']); self.assertTrue(any(j['job_type']=='r12.source_analysis' and j['status']=='completed' for j in timeline['jobs'])); self.assertTrue((await orch.verify_events(a['id']))['valid']); self.assertEqual(next(x['status'] for x in timeline['stages'] if x['id']=='validation'),'completed')
        with self.assertRaises(Exception): await db.execute('DELETE FROM r174_stage_events WHERE assessment_id=?',(a['id'],))

    async def test_assessment_revocation_cancels_active_job(self):
        from backend.app.unified_execution import register
        started=asyncio.Event()
        if 'test.assessment_revocation' not in orch.ADAPTERS:
            @register('test.assessment_revocation')
            async def slow(payload,row,ctx):
                await ctx.checkpoint('waiting on revocation test',10); started.set(); await asyncio.sleep(10); return {'ok':True}
        orch.OPERATIONS['discovery'].add('test.assessment_revocation')
        plan={'discovery':[{'key':'slow','job_type':'test.assessment_revocation','payload':{}}],'assessment':self.plan['assessment'],'validation':self.plan['validation'],'validation_not_required_reason':self.plan['validation_not_required_reason']}
        a=await self.make(plan); await self.approve(a); await orch.advance(a['id'],self.owner)
        link=(await orch._stage_jobs(await orch.get_assessment(a['id']),'discovery'))[0]
        await self.engine.approve(link['id'],self.reviewer); await self.engine.start()
        for _ in range(100):
            if started.is_set(): break
            await asyncio.sleep(.01)
        self.assertTrue(started.is_set())
        revoked=await orch.revoke(a['id'],self.reviewer,'Client withdrew authorization.')
        self.assertEqual(revoked['approval_status'],'revoked'); self.assertEqual(revoked['status'],'blocked')
        self.assertEqual((await self.engine.get(link['id']))['status'],'permission_denied')

    async def test_validation_skip_is_explicit_and_not_marked_completed(self):
        a=await self.make(); await self.approve(a)
        await self.run_stage_jobs(a)
        await self.run_stage_jobs(await orch.get_assessment(a['id']))
        await orch.advance(a['id'],self.owner)  # correlation
        result=await orch.advance(a['id'],self.owner)  # explicit skip
        self.assertEqual(result['current_stage'],'evidence'); self.assertFalse(result['validation_performed'])
        timeline=await orch.timeline(a['id'])
        self.assertEqual(next(x['status'] for x in timeline['stages'] if x['id']=='validation'),'skipped')

    async def test_expired_authorization_blocks_next_stage(self):
        a=await self.make(); await self.approve(a)
        await db.execute("UPDATE authorization_documents SET valid_until='2000-01-01' WHERE id=?",(self.doc,))
        with self.assertRaises(PermissionError): await orch.advance(a['id'],self.owner)
        self.assertEqual((await orch.get_assessment(a['id']))['status'],'blocked')

    async def test_scope_change_after_assessment_creation_blocks_job_submission(self):
        plan={'discovery':[{'key':'inventory','job_type':'r5.asset_inventory','asset_id':self.asset,'payload':{}}], 'assessment':self.plan['assessment'], 'validation':self.plan['validation'],'validation_not_required_reason':self.plan['validation_not_required_reason']}
        a=await self.make(plan); await self.approve(a)
        await db.execute("UPDATE project_assets SET relationship='out_of_scope' WHERE project_id=? AND asset_id=?",(self.project,self.asset))
        with self.assertRaises(PermissionError): await orch.advance(a['id'],self.owner)

    async def test_evidence_hash_mismatch_blocks_evidence_stage(self):
        a=await self.make(); await self.approve(a)
        import backend.app.assessment_orchestration_r174 as module
        old_data=module.DATA_DIR; module.DATA_DIR=Path(self.tmp.name)
        root=Path(self.tmp.name)/'r15-evidence'/str(self.project); root.mkdir(parents=True)
        evidence_path=root/'proof.txt'; evidence_path.write_text('tampered')
        await db.execute("INSERT INTO r15_evidence(project_id,name,media_type,size_bytes,stored_path,sha256,source_type,uploaded_by) VALUES(?,?,'text/plain',?,?,?,'operator_upload',?)",(self.project,'proof.txt',8,str(evidence_path),'0'*64,self.owner))
        try:
            with self.assertRaises(orch.AssessmentError): await orch._verify_evidence(await orch.get_assessment(a['id']))
            check=(await orch.get_assessment(a['id']))['evidence_check']
            self.assertEqual(check['status'],'failed'); self.assertEqual(len(check['failures']),1)
        finally: module.DATA_DIR=old_data

    async def test_openapi_exposes_orchestration_routes(self):
        from backend.app.main import app
        paths=app.openapi()['paths']
        self.assertIn('/api/r17.4/projects/{project_id}/assessments',paths)
        self.assertIn('/api/r17.4/projects/{project_id}/assessments/{assessment_id}/advance',paths)
        self.assertIn('/api/r17.4/projects/{project_id}/assessments/{assessment_id}/events/verify',paths); self.assertIn('/api/r17.4/projects/{project_id}/assessments/{assessment_id}/source-evidence/{evidence_id}',paths)

    async def test_missing_adapter_is_rejected_not_reported_as_skipped_success(self):
        plan={'discovery':[{'job_type':'definitely.missing','payload':{}}]}
        with self.assertRaises(orch.AssessmentError): await self.make(plan)

    async def test_duplicate_findings_are_correlated_without_deleting_records(self):
        a=await self.make(); await self.approve(a)
        await db.execute("INSERT INTO r6_findings(project_id,asset_id,dedup_key,title,service,severity) VALUES(?,?,?,'Duplicate A','web','high')",(self.project,self.asset,'same-fingerprint'))
        await db.execute("INSERT INTO r7_findings(project_id,asset_id,fingerprint,title,check_id,url,severity,confidence) VALUES(?,?,?,'Duplicate B','TEST','https://example.com','high','high')",(self.project,self.asset,'same-fingerprint'))
        await orch.advance(a['id'],self.owner)
        links=await orch._stage_jobs(await orch.get_assessment(a['id']),'discovery')
        for j in links: await self.engine.approve(j['id'],self.reviewer)
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),5)
        moved=await orch.advance(a['id'],self.owner); self.assertEqual(moved['current_stage'],'assessment')
        await orch.advance(a['id'],self.owner)  # submit assessment jobs
        links=await orch._stage_jobs(await orch.get_assessment(a['id']),'assessment')
        for j in links: await self.engine.approve(j['id'],self.reviewer)
        await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),5)
        moved=await orch.advance(a['id'],self.owner); self.assertEqual(moved['current_stage'],'correlation')
        result=await orch.advance(a['id'],self.owner)
        self.assertEqual(result['current_stage'],'validation')
        stored=await orch.get_assessment(a['id']); self.assertTrue(stored['correlation']['duplicate_candidates'])
        self.assertEqual((await db.rows('SELECT COUNT(*) n FROM r6_findings WHERE project_id=?',(self.project,)))[0]['n'],1)

    async def test_failed_job_is_visible_and_retry_creates_new_approval_gated_attempt(self):
        bad={'discovery':[{'key':'bad-http','job_type':'r7.safe_http_request','asset_id':self.asset,'payload':{'url':'https://example.com/','method':'TRACE'}}],'assessment':self.plan['assessment'],'validation':self.plan['validation'],'validation_not_required_reason':self.plan['validation_not_required_reason']}
        a=await self.make(bad); await self.approve(a)
        await orch.advance(a['id'],self.owner)
        links=await orch._stage_jobs(await orch.get_assessment(a['id']),'discovery')
        await self.engine.approve(links[0]['id'],self.reviewer); await self.engine.start(); await asyncio.wait_for(self.engine.queue.join(),5)
        failed=await orch.advance(a['id'],self.owner); self.assertEqual(failed['status'],'failed')
        retried=await orch.advance(a['id'],self.owner,retry=True)
        self.assertEqual(retried['status'],'awaiting_job_approval')
        newlinks=await orch._stage_jobs(await orch.get_assessment(a['id']),'discovery')
        self.assertEqual(len(newlinks),2); self.assertEqual({x['attempt'] for x in newlinks},{1,2})
        self.assertTrue(any(x['status']=='authorization_pending' for x in newlinks))

if __name__=='__main__': unittest.main()
