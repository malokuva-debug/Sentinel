"""R17.2 persisted, approval-gated execution engine.

Only explicitly registered Python adapters may execute. Arbitrary shell commands,
plugin code and untrusted executable paths are never accepted by this engine.
"""
from __future__ import annotations
import asyncio, hashlib, json, time, uuid
from datetime import datetime, timedelta, timezone
from typing import Awaitable, Callable
from . import db

STATUSES = {'queued','authorization_pending','approved','running','paused','cancelling','cancelled','completed','failed','timed_out','permission_denied'}
TERMINAL = {'cancelled','completed','failed','timed_out','permission_denied'}
MAX_PAYLOAD = 2 * 1024 * 1024
MAX_RESULT = 4 * 1024 * 1024
MAX_EVENT_OUTPUT = 256 * 1024
MAX_OUTPUT_TOTAL = 1024 * 1024
GLOBAL_CONCURRENCY = 4
PROJECT_CONCURRENCY = 2
PROJECT_ACTIVE_QUOTA = 20
DEFAULT_TIMEOUT = 900
RETRY_BASE_SECONDS = 1

Adapter = Callable[[dict, dict, 'ExecutionContext'], Awaitable[dict]]
ADAPTERS: dict[str, Adapter] = {}

def register(job_type: str):
    if not job_type or len(job_type) > 80:
        raise ValueError('Invalid job type.')
    def wrap(fn: Adapter):
        if job_type in ADAPTERS:
            raise RuntimeError(f'Duplicate execution adapter: {job_type}')
        ADAPTERS[job_type] = fn
        return fn
    return wrap

class ExecutionContext:
    def __init__(self, engine: 'UnifiedExecutionEngine', job_id: str):
        self.engine, self.job_id = engine, job_id
    async def checkpoint(self, operation: str, progress: float | None = None):
        await self.engine.revalidate(self.job_id)
        await self.engine._wait_if_paused(self.job_id)
        if self.job_id in self.engine.cancelled:
            raise asyncio.CancelledError()
        await self.engine.update_progress(self.job_id, operation, progress)
    async def output(self, text: str):
        if not isinstance(text, str): return
        raw = db._redact_audit_detail(text).encode('utf-8', errors='replace')[:MAX_EVENT_OUTPUT]
        await self.engine.append_event(self.job_id, 'output', {'text': raw.decode('utf-8', errors='replace')}, output_bytes=len(raw))

class UnifiedExecutionEngine:
    def __init__(self, concurrency: int = GLOBAL_CONCURRENCY, project_concurrency: int = PROJECT_CONCURRENCY):
        self.concurrency = max(1, min(int(concurrency), 16))
        self.project_concurrency = max(1, min(int(project_concurrency), self.concurrency))
        self.queue: asyncio.Queue[str] = asyncio.Queue(maxsize=256)
        self.workers: list[asyncio.Task] = []
        self.feeder: asyncio.Task | None = None
        self.queued_ids: set[str] = set()
        self.running: dict[str, asyncio.Task] = {}
        self.cancelled: set[str] = set()
        self.pause_events: dict[str, asyncio.Event] = {}
        self.project_semaphores: dict[int, asyncio.Semaphore] = {}
        self._submit_lock = asyncio.Lock()
        self._started = False

    async def start(self):
        if self._started and self.workers and all(not w.done() for w in self.workers): return
        # Recreate loop-bound primitives after a clean shutdown or TestClient event-loop change.
        self.queue=asyncio.Queue(maxsize=256)
        self.queued_ids=set()
        self.project_semaphores={}
        self.pause_events={}
        self.running={}
        self._started = True
        # Persisted QUEUED rows are the source of truth; stale in-memory entries are discarded.
        # Jobs lost while RUNNING are not replayed: their side effects may be partial.
        interrupted = await db.rows("SELECT id FROM r17_jobs WHERE status IN ('running','cancelling','paused')")
        for row in interrupted:
            await self._set_status(row['id'], 'failed', error={'code':'worker_interrupted','message':'Application restarted while job was active; explicit retry is required.'}, finished=True)
            await self.append_event(row['id'], 'worker_interrupted', {'recovery':'failed_no_automatic_replay'})
            await db.audit('r17.2.job.worker_interrupted',json.dumps({'job_id':row['id'],'recovery':'failed_no_automatic_replay'}))
        # Recover a reviewer decision committed immediately before a crash but not yet queued.
        approved=await db.rows("SELECT j.id,a.id AS approval_id,a.decision_by,a.expires_at FROM r17_jobs j JOIN r17_job_approvals a ON a.id=j.approval_id WHERE j.status IN ('authorization_pending','approved') AND a.status='approved'")
        for row in approved:
            try: expired=datetime.fromisoformat(row['expires_at']) < datetime.now(timezone.utc)
            except Exception: expired=True
            if expired:
                await db.execute("UPDATE r17_job_approvals SET status='expired' WHERE id=? AND status='approved'",(row['approval_id'],))
                await self._set_status(row['id'],'permission_denied',error={'code':'approval_expired','message':'Reviewer approval expired during application restart.'},finished=True)
            else:
                await self._set_status(row['id'],'queued')
                await self.append_event(row['id'],'approval_recovered',{'reviewer_id':row['decision_by']})
                await db.audit('r17.2.job.approval_recovered',json.dumps({'job_id':row['id'],'reviewer_id':row['decision_by']}))
        queued = await db.rows("SELECT id FROM r17_jobs WHERE status='queued' AND execution_mode='local' AND (next_attempt_at IS NULL OR next_attempt_at<=CURRENT_TIMESTAMP) ORDER BY created_at,id")
        for row in queued:
            state=await self._dependency_state(row['id'])
            if state=='blocked':
                await self._set_status(row['id'],'permission_denied',error={'code':'dependency_failed','message':'A prerequisite job did not complete.'},finished=True)
                continue
            if state=='ready':
                try: self.queue.put_nowait(row['id']); self.queued_ids.add(row['id'])
                except asyncio.QueueFull: break
        self.workers = [asyncio.create_task(self._worker(i), name=f'sentinel-r17-worker-{i}') for i in range(self.concurrency)]
        self.feeder=asyncio.create_task(self._queue_feeder(),name='sentinel-r17-queue-feeder')

    async def stop(self):
        active=[]; durable=[]
        for job_id,task in list(self.running.items()):
            state=await db.rows('SELECT status FROM r17_jobs WHERE id=?',(job_id,))
            if state and state[0]['status']=='queued': durable.append(task)
            elif not task.done(): active.append(task)
        for task in active: task.cancel()
        if active: await asyncio.gather(*active, return_exceptions=True)
        if durable: await asyncio.gather(*durable,return_exceptions=True)
        if self.feeder: self.feeder.cancel(); await asyncio.gather(self.feeder,return_exceptions=True)
        self.feeder=None
        for task in self.workers: task.cancel()
        if self.workers: await asyncio.gather(*self.workers, return_exceptions=True)
        self.workers=[]; self.queued_ids=set(); self._started=False

    async def _require_project_operator(self, project_id: int, user_id: int):
        users=await db.rows('SELECT id,role,active FROM r15_users WHERE id=?',(user_id,))
        if not users or not users[0]['active']:
            raise PermissionError('Active project operator account is required.')
        if users[0]['role']=='admin': return users[0]
        membership=await db.rows("SELECT role FROM r15_project_members WHERE project_id=? AND user_id=?",(project_id,user_id))
        if users[0]['role']!='operator' or not membership or membership[0]['role'] not in ('owner','operator'):
            raise PermissionError('Global operator role and project owner/operator membership are required.')
        return users[0]

    async def _require_job_controller(self, job: dict, actor_user_id: int):
        actor=await self._require_project_operator(job['project_id'],actor_user_id)
        if actor['role']!='admin' and job['owner_user_id']!=actor_user_id:
            raise PermissionError('Only the job owner or administrator may control this job.')
        return actor

    async def _require_reviewer(self, project_id: int, reviewer_id: int, requester_id: int):
        users=await db.rows('SELECT id,role,active FROM r15_users WHERE id=?',(reviewer_id,))
        if not users or not users[0]['active']:
            raise PermissionError('Active reviewer account is required.')
        if reviewer_id==requester_id:
            raise PermissionError('The job requester cannot approve or revoke their own execution approval.')
        if users[0]['role']=='admin': return users[0]
        membership=await db.rows("SELECT role FROM r15_project_members WHERE project_id=? AND user_id=?",(project_id,reviewer_id))
        if users[0]['role']!='reviewer' or not membership or membership[0]['role']!='reviewer':
            raise PermissionError('Independent project reviewer membership is required.')
        return users[0]

    async def _validate_submitter(self, project_id: int, owner_user_id: int, authorization_id: int,
                                 asset_id: int | None, finding_id: int | None, evidence_id: int | None):
        await self._require_project_operator(project_id,owner_user_id)
        projects=await db.rows('SELECT status,authorization_document_id,scope FROM assessment_projects WHERE id=?',(project_id,))
        if not projects or projects[0]['status'] not in ('active','planned') or projects[0]['authorization_document_id']!=authorization_id:
            raise PermissionError('Project is inactive or authorization reference is not current.')
        docs=await db.rows('SELECT status,valid_until FROM authorization_documents WHERE id=?',(authorization_id,))
        if not docs or docs[0]['status']!='approved':
            raise PermissionError('Current project authorization is missing or revoked.')
        try:
            from datetime import date
            if date.fromisoformat(docs[0]['valid_until'])<date.today():
                raise PermissionError('Project authorization has expired.')
        except PermissionError: raise
        except Exception: raise PermissionError('Project authorization expiry is invalid.')
        if asset_id is not None:
            assets=await db.rows("SELECT a.*,pa.relationship FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? AND pa.asset_id=?",(project_id,asset_id))
            if not assets or assets[0]['relationship']!='in_scope' or assets[0]['scope_status']!='authorized':
                raise PermissionError('Asset is not currently authorized and in-scope for this project.')
            asset=assets[0]; identifier,asset_type=asset['identifier'],asset['asset_type']
            if asset_type=='service':
                try: parent_id=int(json.loads(asset['attributes'] or '{}').get('parent_asset_id',0))
                except Exception: parent_id=0
                parent=await db.rows("SELECT a.asset_type,a.identifier FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? AND pa.asset_id=? AND pa.relationship='in_scope' AND a.scope_status='authorized'",(project_id,parent_id)) if parent_id else []
                if not parent: raise PermissionError('Derived service target has no authorized in-scope parent.')
                identifier,asset_type=parent[0]['identifier'],parent[0]['asset_type']
            from .recon_r5 import project_scope_allows
            try: project_scope_allows(json.loads(projects[0]['scope']),identifier,asset_type)
            except Exception: raise PermissionError('Asset does not match exact approved project scope.')
        if finding_id is not None and not await db.rows('SELECT id FROM r6_findings WHERE id=? AND project_id=?',(finding_id,project_id)):
            raise PermissionError('Finding reference is outside the job project.')
        if evidence_id is not None and not await db.rows('SELECT id FROM r15_evidence WHERE id=? AND project_id=?',(evidence_id,project_id)):
            raise PermissionError('Evidence reference is outside the job project.')

    async def submit(self, *, project_id: int, owner_user_id: int, authorization_id: int, job_type: str,
                     module: str, payload: dict, asset_id: int | None = None, assessment_id: str | None = None, finding_id: int | None = None, evidence_id: int | None = None,
                     idempotency_key: str | None = None, timeout_seconds: int = DEFAULT_TIMEOUT,
                     dependency_job_ids: list[str] | None = None, execution_mode: str='local') -> dict:
        if job_type not in ADAPTERS: raise ValueError('Unsupported execution adapter.')
        if not isinstance(payload, dict) or len(json.dumps(payload, ensure_ascii=True).encode()) > MAX_PAYLOAD:
            raise ValueError('Job payload must be a JSON object no larger than 2 MiB.')
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600:
            raise ValueError('Timeout must be an integer between 1 and 3600 seconds.')
        if execution_mode not in ('local','worker'): raise ValueError('Execution mode must be local or worker.')
        await self._validate_submitter(project_id,owner_user_id,authorization_id,asset_id,finding_id,evidence_id)
        payload=dict(payload); payload['_timeout_seconds']=timeout_seconds
        if idempotency_key is not None and (not isinstance(idempotency_key,str) or not 8 <= len(idempotency_key) <= 128 or any(ord(c)<33 or ord(c)>126 for c in idempotency_key)):
            raise ValueError('Invalid idempotency key.')
        deps=dependency_job_ids or []
        if not isinstance(deps,list) or len(deps)>20 or any(not isinstance(x,str) or len(x)>64 for x in deps) or len(set(deps))!=len(deps):
            raise ValueError('Invalid job dependency list.')
        for dep in deps:
            parent=await db.rows('SELECT project_id,status FROM r17_jobs WHERE id=?',(dep,))
            if not parent or parent[0]['project_id']!=project_id:
                raise PermissionError('Dependency job is missing or belongs to another project.')
            if parent[0]['status'] in ('failed','timed_out','cancelled','permission_denied'):
                raise ValueError('A dependency has already failed.')
        async with self._submit_lock:
            if idempotency_key:
                old = await db.rows('SELECT * FROM r17_jobs WHERE project_id=? AND owner_user_id=? AND idempotency_key=?',(project_id,owner_user_id,idempotency_key))
                if old: return self.public_job(old[0])
            jid=str(uuid.uuid4())
            created,inserted=await db.create_r17_job({'id':jid,'project_id':project_id,'assessment_id':assessment_id,'asset_id':asset_id,'finding_id':finding_id,'evidence_id':evidence_id,'owner_user_id':owner_user_id,'authorization_id':authorization_id,'job_type':job_type,'module':module,'idempotency_key':idempotency_key,'payload':payload,'execution_mode':execution_mode},(datetime.now(timezone.utc)+timedelta(hours=24)).isoformat(),PROJECT_ACTIVE_QUOTA)
            if not inserted: return self.public_job(created)
            jid=created['id']
            await db.execute('UPDATE r17_jobs SET max_attempts=? WHERE id=?',(max(0,min(int(payload.get('_max_attempts',0)),3)),jid))
            for dep in deps:
                await db.execute('INSERT INTO r17_job_dependencies(job_id,depends_on_job_id) VALUES(?,?)',(jid,dep))
            await db.audit('r17.2.job.submitted',json.dumps({'job_id':jid,'project_id':project_id,'owner':owner_user_id,'module':module,'job_type':job_type,'execution_mode':execution_mode}))
            refreshed=await db.rows('SELECT * FROM r17_jobs WHERE id=?',(jid,))
            return self.public_job(refreshed[0] if refreshed else created)

    async def _dependency_state(self, job_id: str) -> str:
        deps=await db.rows('SELECT p.status FROM r17_job_dependencies d JOIN r17_jobs p ON p.id=d.depends_on_job_id WHERE d.job_id=?',(job_id,))
        if any(x['status'] in ('failed','timed_out','cancelled','permission_denied') for x in deps): return 'blocked'
        return 'ready' if all(x['status']=='completed' for x in deps) else ('ready' if not deps else 'waiting')

    async def _enqueue_ready_dependents(self, job_id: str):
        children=await db.rows("SELECT j.id,j.status,j.execution_mode FROM r17_jobs j JOIN r17_job_dependencies d ON d.job_id=j.id WHERE d.depends_on_job_id=? AND j.status IN ('authorization_pending','approved','queued')",(job_id,))
        for child in children:
            state=await self._dependency_state(child['id'])
            if state=='ready' and child['status']=='queued' and child['execution_mode']=='local' and self._started and child['id'] not in self.queued_ids:
                try: self.queue.put_nowait(child['id']); self.queued_ids.add(child['id'])
                except asyncio.QueueFull: pass
            elif state=='blocked': await self._set_status(child['id'],'permission_denied',error={'code':'dependency_failed','message':'A prerequisite job did not complete.'},finished=True)

    @staticmethod
    def public_job(row: dict) -> dict:
        out={k:row.get(k) for k in ('id','project_id','assessment_id','asset_id','finding_id','evidence_id','owner_user_id','authorization_id','approval_id','job_type','module','execution_mode','attempt_count','max_attempts','status','progress','current_operation','created_at','started_at','finished_at','updated_at')}
        for key in ('result_json','error_json'):
            try: out[key[:-5] if key.endswith('_json') else key]=json.loads(row[key]) if row.get(key) else None
            except Exception: out[key]=None
        return out

    async def approve(self, job_id: str, reviewer_id: int, notes: str = '') -> dict:
        job=await self.get(job_id)
        await self._require_reviewer(job['project_id'],reviewer_id,job['owner_user_id'])
        if job['status']!='authorization_pending': raise ValueError('Job is not awaiting authorization approval.')
        approval=await db.rows("SELECT * FROM r17_job_approvals WHERE id=? AND job_id=? AND status='pending'",(job['approval_id'],job_id))
        if not approval: raise PermissionError('Pending approval record is unavailable or revoked.')
        if approval[0]['requested_by']==reviewer_id: raise PermissionError('The job requester cannot approve their own execution.')
        await db.execute("UPDATE r17_job_approvals SET status='approved',decision_by=?,notes=?,decided_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'",(reviewer_id,notes[:2000],job['approval_id']))
        await self._set_status(job_id,'approved')
        await self.append_event(job_id,'approved',{'reviewer_id':reviewer_id})
        await db.audit('r17.2.job.approved',json.dumps({'job_id':job_id,'reviewer_id':reviewer_id}))
        await self._set_status(job_id,'queued')
        dependency_state=await self._dependency_state(job_id)
        if dependency_state=='blocked':
            await self._set_status(job_id,'permission_denied',error={'code':'dependency_failed','message':'A prerequisite job did not complete.'},finished=True)
            raise PermissionError('A prerequisite job did not complete.')
        if self._started and dependency_state=='ready' and job.get('execution_mode','local')=='local':
            try: self.queue.put_nowait(job_id); self.queued_ids.add(job_id)
            except asyncio.QueueFull: pass
        return await self.get(job_id)

    async def revoke_approval(self, job_id: str, reviewer_id: int, notes: str=''):
        job=await self.get(job_id)
        await self._require_reviewer(job['project_id'],reviewer_id,job['owner_user_id'])
        if job['status'] in TERMINAL: raise ValueError('A terminal job cannot have its execution approval revoked retroactively.')
        await db.execute("UPDATE r17_job_approvals SET status='revoked',decision_by=?,notes=?,revoked_at=CURRENT_TIMESTAMP WHERE id=? AND status IN ('pending','approved')",(reviewer_id,notes[:2000],job['approval_id']))
        self.cancelled.add(job_id)
        task=self.running.get(job_id)
        if task and not task.done():
            task.cancel()
            await asyncio.gather(task,return_exceptions=True)
        await db.execute("UPDATE r178_worker_leases SET status='revoked' WHERE job_id=? AND status='leased'",(job_id,))
        await self._set_status(job_id,'permission_denied',error={'code':'approval_revoked','message':'Reviewer approval was revoked.'},finished=True)
        await self.append_event(job_id,'permission_denied',{'reason':'approval_revoked'})
        await db.audit('r17.2.job.approval_revoked',json.dumps({'job_id':job_id,'reviewer_id':reviewer_id}))

    async def reject_approval(self, job_id: str, reviewer_id: int, notes: str=''):
        job=await self.get(job_id)
        await self._require_reviewer(job['project_id'],reviewer_id,job['owner_user_id'])
        if job['status']!='authorization_pending': raise ValueError('Job is not awaiting approval.')
        approval=await db.rows("SELECT * FROM r17_job_approvals WHERE id=? AND job_id=? AND status='pending'",(job['approval_id'],job_id))
        if not approval: raise PermissionError('Pending approval record is unavailable or revoked.')
        await db.execute("UPDATE r17_job_approvals SET status='rejected',decision_by=?,notes=?,decided_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'",(reviewer_id,notes[:2000],job['approval_id']))
        await self._set_status(job_id,'permission_denied',error={'code':'reviewer_rejected','message':'Independent reviewer rejected execution.'},finished=True)
        await db.audit('r17.8.job.approval_rejected',json.dumps({'job_id':job_id,'reviewer_id':reviewer_id}))
        await self._enqueue_ready_dependents(job_id)
        return await self.get(job_id)

    async def get(self, job_id: str) -> dict:
        rows=await db.rows('SELECT * FROM r17_jobs WHERE id=?',(job_id,))
        if not rows: raise KeyError('Job not found.')
        return self.public_job(rows[0])

    async def list_project(self, project_id: int, limit: int=100):
        found=await db.rows('SELECT * FROM r17_jobs WHERE project_id=? ORDER BY created_at DESC LIMIT ?',(project_id,max(1,min(limit,200))))
        return [self.public_job(x) for x in found]

    async def cancel(self, job_id: str, actor_user_id: int):
        job=await self.get(job_id)
        await self._require_job_controller(job,actor_user_id)
        if job['status'] in TERMINAL: return job
        self.cancelled.add(job_id)
        await self._set_status(job_id,'cancelling')
        await self.append_event(job_id,'cancelling',{})
        task=self.running.get(job_id)
        if task and not task.done():
            task.cancel()
            await asyncio.gather(task,return_exceptions=True)
        else:
            await db.execute("UPDATE r178_worker_leases SET status='revoked' WHERE job_id=? AND status='leased'",(job_id,))
            await self._set_status(job_id,'cancelled',finished=True)
            await self.append_event(job_id,'cancelled',{'before_start':True})
        await db.audit('r17.2.job.cancel_requested',json.dumps({'job_id':job_id}))
        return await self.get(job_id)

    async def pause(self, job_id: str, actor_user_id: int):
        job=await self.get(job_id)
        await self._require_job_controller(job,actor_user_id)
        if job['job_type'] not in {'r8.tcp_assessment','r12.source_analysis','r16.readonly_workflow'}:
            raise ValueError('This adapter does not support safe cooperative pause.')
        if job['status']!='running': raise ValueError('Only a running adapter that checks pause checkpoints can be paused.')
        event=self.pause_events.setdefault(job_id,asyncio.Event()); event.clear()
        await self._set_status(job_id,'paused'); await self.append_event(job_id,'paused',{})
        await db.audit('r17.2.job.paused',json.dumps({'job_id':job_id}))
        return await self.get(job_id)

    async def resume(self, job_id: str, actor_user_id: int):
        job=await self.get(job_id)
        await self._require_job_controller(job,actor_user_id)
        if job['status']!='paused': raise ValueError('Job is not paused.')
        await self.revalidate(job_id)
        self.pause_events.setdefault(job_id,asyncio.Event()).set()
        await self._set_status(job_id,'running'); await self.append_event(job_id,'resumed',{})
        await db.audit('r17.2.job.resumed',json.dumps({'job_id':job_id}))
        return await self.get(job_id)

    async def retry(self, job_id: str, owner_user_id: int, idempotency_key: str | None=None):
        old=await self.get(job_id)
        await self._require_job_controller(old,owner_user_id)
        if old['status'] not in ('failed','timed_out','cancelled','permission_denied'): raise ValueError('Only a terminal unsuccessful job can be retried.')
        row=(await db.rows('SELECT * FROM r17_jobs WHERE id=?',(job_id,)))[0]
        retried=await self.submit(project_id=row['project_id'],owner_user_id=owner_user_id,authorization_id=row['authorization_id'],job_type=row['job_type'],module=row['module'],payload=json.loads(row['payload_json']),asset_id=row['asset_id'],assessment_id=row['assessment_id'],finding_id=row['finding_id'],evidence_id=row['evidence_id'],idempotency_key=idempotency_key,timeout_seconds=int(json.loads(row['payload_json']).get('_timeout_seconds',DEFAULT_TIMEOUT)),execution_mode=row.get('execution_mode','local'))
        await db.audit('r17.2.job.retried',json.dumps({'previous_job_id':job_id,'new_job_id':retried['id'],'owner_user_id':owner_user_id}))
        return retried

    async def revalidate(self, job_id: str):
        rows=await db.rows('''SELECT j.*,p.status AS project_status,p.authorization_document_id,d.status AS auth_status,d.valid_until,
          u.active AS owner_active,u.role AS owner_role,m.role AS member_role,a.scope_status,pa.relationship,a.asset_type,a.identifier,a.attributes
          FROM r17_jobs j JOIN assessment_projects p ON p.id=j.project_id
          JOIN authorization_documents d ON d.id=j.authorization_id JOIN r15_users u ON u.id=j.owner_user_id
          LEFT JOIN r15_project_members m ON m.project_id=j.project_id AND m.user_id=j.owner_user_id
          LEFT JOIN project_assets pa ON pa.project_id=j.project_id AND pa.asset_id=j.asset_id
          LEFT JOIN assets a ON a.id=j.asset_id WHERE j.id=?''',(job_id,))
        if not rows: raise PermissionError('Job or project no longer exists.')
        r=rows[0]
        def deny(reason):
            raise PermissionError(reason)
        if not r['owner_active']: deny('Job owner account is inactive.')
        if r['owner_role']!='admin' and (r['owner_role']!='operator' or r['member_role'] not in ('owner','operator')): deny('Job owner no longer has global operator role and project owner/operator membership.')
        if r['project_status'] not in ('active','planned'): deny('Project is not active.')
        if r.get('assessment_id'):
            assessment=await db.rows('SELECT project_id,approval_status,status FROM r174_assessments WHERE id=?',(r['assessment_id'],))
            if not assessment or assessment[0]['project_id']!=r['project_id'] or assessment[0]['approval_status']!='approved' or assessment[0]['status'] in ('blocked','closed'):
                deny('Linked assessment approval was revoked, rejected or closed.')
        if r['authorization_document_id'] != r['authorization_id'] or r['auth_status']!='approved': deny('Project authorization is revoked or no longer current.')
        try:
            from datetime import date
            if date.fromisoformat(r['valid_until']) < date.today(): deny('Project authorization has expired.')
        except PermissionError: raise
        except Exception: deny('Project authorization expiry is invalid.')
        approval=await db.rows('SELECT status,expires_at FROM r17_job_approvals WHERE id=? AND job_id=?',(r['approval_id'],job_id))
        if not approval or approval[0]['status']!='approved': deny('Reviewer approval is missing or revoked.')
        try:
            if datetime.fromisoformat(approval[0]['expires_at']) < datetime.now(timezone.utc):
                await db.execute("UPDATE r17_job_approvals SET status='expired' WHERE id=? AND status='approved'",(r['approval_id'],))
                deny('Reviewer approval has expired.')
        except PermissionError: raise
        except Exception: deny('Reviewer approval expiry is invalid.')
        if r['asset_id'] is not None:
            if r['relationship']!='in_scope' or r['scope_status']!='authorized': deny('Target asset is no longer linked as authorized in-scope.')
            from .recon_r5 import project_scope_allows
            project=await db.rows('SELECT scope FROM assessment_projects WHERE id=?',(r['project_id'],))
            identifier, asset_type = r['identifier'], r['asset_type']
            if asset_type=='service':
                try: parent_id=int(json.loads(r['attributes'] or '{}').get('parent_asset_id',0))
                except Exception: parent_id=0
                parent=await db.rows("SELECT a.asset_type,a.identifier FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? AND pa.asset_id=? AND pa.relationship='in_scope' AND a.scope_status='authorized'",(r['project_id'],parent_id)) if parent_id else []
                if not parent: deny('Derived service target has no authorized in-scope parent.')
                identifier,asset_type=parent[0]['identifier'],parent[0]['asset_type']
            try: project_scope_allows(json.loads(project[0]['scope']),identifier,asset_type)
            except Exception: deny('Target asset no longer matches exact approved scope.')
        if r['finding_id'] is not None:
            f=await db.rows('SELECT id FROM r6_findings WHERE id=? AND project_id=?',(r['finding_id'],r['project_id']))
            if not f: deny('Linked finding is outside the job project.')
        if r['evidence_id'] is not None:
            e=await db.rows('SELECT id FROM r15_evidence WHERE id=? AND project_id=?',(r['evidence_id'],r['project_id']))
            if not e: deny('Linked evidence is outside the job project.')
        return r

    async def update_progress(self, job_id: str, operation: str, progress: float | None):
        if not isinstance(operation,str) or len(operation)>300: operation='Working'
        if progress is not None: progress=max(0,min(99.9,float(progress)))
        await db.execute('UPDATE r17_jobs SET current_operation=?,progress=COALESCE(?,progress),updated_at=CURRENT_TIMESTAMP WHERE id=?',(operation,progress,job_id))
        await self.append_event(job_id,'progress',{'operation':operation,'progress':progress})

    async def append_event(self, job_id: str, event_type: str, payload: dict, output_bytes: int=0):
        clean=json.loads(json.dumps(payload,default=str))
        raw=db._redact_audit_detail(json.dumps(clean,ensure_ascii=True))
        encoded=raw.encode()[:MAX_EVENT_OUTPUT+2048]
        total=None
        if output_bytes:
            row=await db.rows('SELECT output_bytes FROM r17_jobs WHERE id=?',(job_id,))
            total=(row[0]['output_bytes'] if row else 0)+output_bytes
            if total>MAX_OUTPUT_TOTAL:
                raise OverflowError('Job output limit exceeded.')
        # Sequence allocation and hash chaining are serialized in a single SQLite transaction.
        await db.append_job_event(job_id,event_type,encoded.decode('utf-8',errors='replace'))
        if total is not None:
            await db.execute('UPDATE r17_jobs SET output_bytes=? WHERE id=?',(total,job_id))

    async def events(self, job_id: str, after: int=0):
        return await db.rows('SELECT sequence,event_type,payload_json,payload_sha256,created_at FROM r17_job_events WHERE job_id=? AND sequence>? ORDER BY sequence LIMIT 500',(job_id,after))

    async def _set_status(self, job_id: str, status: str, error: dict | None=None, result: dict | None=None, finished: bool=False):
        if status not in STATUSES: raise ValueError('Invalid job state.')
        await db.execute('UPDATE r17_jobs SET status=?,error_json=COALESCE(?,error_json),result_json=COALESCE(?,result_json),finished_at=CASE WHEN ? THEN CURRENT_TIMESTAMP ELSE finished_at END,updated_at=CURRENT_TIMESTAMP WHERE id=?',(status,json.dumps(error) if error else None,json.dumps(result) if result is not None else None,int(finished),job_id))
        linked=await db.rows("SELECT job_type,payload_json FROM r17_jobs WHERE id=?",(job_id,))
        if linked and linked[0]['job_type']=='r16.workflow_execute':
            try: run_id=json.loads(linked[0]['payload_json']).get('run_id')
            except Exception: run_id=None
            mapped={'permission_denied':'rejected','failed':'failed','timed_out':'failed','cancelled':'cancelled'}
            if run_id and status in mapped:
                await db.execute("UPDATE r16_runs SET status=?,error=COALESCE(?,error),finished_at=COALESCE(finished_at,CURRENT_TIMESTAMP) WHERE id=? AND status NOT IN ('completed','cancelled')",(mapped[status],(error or {}).get('message') if error else status,run_id))
        await self.append_event(job_id,'state',{'status':status,'error':error})

    async def _wait_if_paused(self, job_id: str):
        event=self.pause_events.get(job_id)
        if event is not None and not event.is_set(): await event.wait()

    async def _queue_feeder(self):
        while self._started:
            try:
                due=await db.rows("SELECT id FROM r17_jobs WHERE status='queued' AND execution_mode='local' AND (next_attempt_at IS NULL OR next_attempt_at<=CURRENT_TIMESTAMP) ORDER BY created_at,id LIMIT 100")
                for item in due:
                    if item['id'] in self.queued_ids: continue
                    state=await self._dependency_state(item['id'])
                    if state=='blocked':
                        await self._set_status(item['id'],'permission_denied',error={'code':'dependency_failed','message':'A prerequisite job did not complete.'},finished=True)
                        continue
                    if state!='ready': continue
                    try: self.queue.put_nowait(item['id']); self.queued_ids.add(item['id'])
                    except asyncio.QueueFull: break
            except asyncio.CancelledError: raise
            except Exception: pass
            await asyncio.sleep(.5)

    async def _worker(self, worker_id: int):
        while True:
            job_id=await self.queue.get()
            self.queued_ids.discard(job_id)
            try:
                row=await db.rows('SELECT * FROM r17_jobs WHERE id=?',(job_id,))
                if not row or row[0]['status']!='queued' or row[0].get('execution_mode','local')!='local': continue
                dependency_state=await self._dependency_state(job_id)
                if dependency_state=='waiting':
                    await asyncio.sleep(.1)
                    try: self.queue.put_nowait(job_id); self.queued_ids.add(job_id)
                    except asyncio.QueueFull: pass
                    continue
                if dependency_state=='blocked':
                    await self._set_status(job_id,'permission_denied',error={'code':'dependency_failed','message':'A prerequisite job did not complete.'},finished=True)
                    continue
                project_id=row[0]['project_id']
                sem=self.project_semaphores.setdefault(project_id,asyncio.Semaphore(self.project_concurrency))
                async with sem:
                    # Atomic active-count guard protects project concurrency in this process.
                    active=await db.rows("SELECT COUNT(*) AS n FROM r17_jobs WHERE project_id=? AND status='running'",(project_id,))
                    if active[0]['n'] >= self.project_concurrency:
                        await asyncio.sleep(.1)
                        try: self.queue.put_nowait(job_id); self.queued_ids.add(job_id)
                        except asyncio.QueueFull: pass
                        continue
                    if not await db.claim_local_job(job_id): continue
                    task=asyncio.create_task(self._execute(job_id),name=f'sentinel-job-{job_id}')
                    self.running[job_id]=task
                    try: await task
                    except asyncio.CancelledError: pass
                    except Exception: pass  # DB outages may prevent terminal-state persistence; startup recovery handles stale RUNNING rows.
                    finally: self.running.pop(job_id,None)
            finally: self.queue.task_done()

    async def _execute(self, job_id: str):
        try:
            row=(await db.rows('SELECT * FROM r17_jobs WHERE id=?',(job_id,)))[0]
            await self.revalidate(job_id)
            await self._set_status(job_id,'running')
            await db.execute('UPDATE r17_jobs SET started_at=COALESCE(started_at,CURRENT_TIMESTAMP),next_attempt_at=NULL WHERE id=?',(job_id,))
            await self.append_event(job_id,'started',{'worker':'local','progress':0})
            context=ExecutionContext(self,job_id)
            payload=json.loads(row['payload_json'])
            max_attempts=max(0,min(int(row.get('max_attempts',payload.get('_max_attempts',0))),3))
            retry_safe=bool(payload.get('_retry_safe')) and row['job_type'] in {'r5.asset_inventory','r6.finding_inventory','r7.web_inventory','r8.service_inventory','r9.wireless_inventory','r10.identity_inventory','r11.validation_inventory','r16.workflow_execute'}
            attempt=int(row.get('attempt_count',0))
            while True:
                attempt+=1
                await db.execute('UPDATE r17_jobs SET attempt_count=? WHERE id=?',(attempt,job_id))
                try:
                    await self.revalidate(job_id)
                    result=await asyncio.wait_for(ADAPTERS[row['job_type']](payload,row,context),timeout=int(payload.get('_timeout_seconds',DEFAULT_TIMEOUT)))
                    break
                except (PermissionError,asyncio.CancelledError): raise
                except Exception as attempt_error:
                    transient=isinstance(attempt_error,(asyncio.TimeoutError,TimeoutError,OSError,ConnectionError))
                    if not retry_safe or not transient or attempt>max_attempts: raise
                    delay=min(30,RETRY_BASE_SECONDS*2**(attempt-1))
                    await db.execute("UPDATE r17_jobs SET status='queued',next_attempt_at=datetime('now',?),current_operation='Durable retry scheduled',max_attempts=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='running'",(f'+{delay} seconds',max_attempts,job_id))
                    await self.append_event(job_id,'retry_scheduled',{'status':'queued','attempt':attempt,'next_attempt':attempt+1,'delay_seconds':delay,'error_class':type(attempt_error).__name__})
                    return
            if not isinstance(result,dict): raise TypeError('Execution adapter must return a structured object.')
            encoded=json.dumps(result,ensure_ascii=True,separators=(',',':'))
            if len(encoded.encode())>MAX_RESULT: raise OverflowError('Structured result exceeds 4 MiB.')
            await self.revalidate(job_id)
            links={'project_id':row['project_id'],'asset_id':row['asset_id'],'finding_id':row['finding_id'],'evidence_id':row['evidence_id'],'execution_id':job_id,'authorization_id':row['authorization_id']}
            result={'schema':'sentinel.execution-result.v1','links':links,'module':row['module'],'job_type':row['job_type'],'data':result}
            await self._set_status(job_id,'completed',result=result,finished=True)
            await db.execute('UPDATE r17_jobs SET progress=100,current_operation=? WHERE id=?',('Completed',job_id))
            await db.audit('r17.2.job.completed',json.dumps({'job_id':job_id,'module':row['module']}))
            event_payload={'job_id':job_id,'job_type':row['job_type'],'status':'completed'}
            event_blob=json.dumps(event_payload,separators=(',',':'))
            await db.execute('INSERT INTO r178_webhook_outbox(project_id,event_type,payload_json,payload_sha256) VALUES(?,?,?,?)',(row['project_id'],'job.completed',event_blob,hashlib.sha256(event_blob.encode()).hexdigest()))
            await self._enqueue_ready_dependents(job_id)
        except asyncio.TimeoutError:
            error={'code':'timeout','message':'Job exceeded its configured timeout.'}
            attempt_rows=await db.rows('SELECT attempt_count FROM r17_jobs WHERE id=?',(job_id,)); attempts=attempt_rows[0]['attempt_count'] if attempt_rows else 0
            # Persist the dead-letter record before publishing the terminal state so
            # observers never see timed_out while the corresponding record is absent.
            await db.execute('INSERT OR IGNORE INTO r17_dead_letters(job_id,final_error_json,attempts) VALUES(?,?,?)',(job_id,json.dumps(error),attempts))
            await db.execute('UPDATE r17_jobs SET dead_lettered_at=CURRENT_TIMESTAMP WHERE id=?',(job_id,))
            await self._set_status(job_id,'timed_out',error=error,finished=True)
            await db.audit('r17.2.job.timed_out_dead_lettered',json.dumps({'job_id':job_id,'attempts':attempts}))
            await self._enqueue_ready_dependents(job_id)
        except asyncio.CancelledError:
            current=asyncio.current_task()
            if current is not None:
                while current.cancelling(): current.uncancel()
            status_rows=await db.rows("SELECT status FROM r17_jobs WHERE id=?",(job_id,))
            state='permission_denied' if status_rows and status_rows[0]['status']=='permission_denied' else 'cancelled'
            await asyncio.shield(self._set_status(job_id,state,error={'code':'cancelled','message':'Execution was cancelled or approval revoked.'},finished=True))
            await asyncio.shield(self._enqueue_ready_dependents(job_id))
            raise
        except PermissionError as exc:
            await self._set_status(job_id,'permission_denied',error={'code':'authorization_denied','message':str(exc)[:500]},finished=True)
            await db.audit('r17.2.job.permission_denied',json.dumps({'job_id':job_id,'reason':str(exc)[:200]}))
        except Exception as exc:
            error={'code':type(exc).__name__,'message':str(exc)[:1000]}
            attempt_rows=await db.rows('SELECT attempt_count FROM r17_jobs WHERE id=?',(job_id,))
            attempts=attempt_rows[0]['attempt_count'] if attempt_rows else 0
            # Persist the dead-letter record before publishing the terminal state.
            await db.execute('INSERT OR IGNORE INTO r17_dead_letters(job_id,final_error_json,attempts) VALUES(?,?,?)',(job_id,json.dumps(error),attempts))
            await db.execute('UPDATE r17_jobs SET dead_lettered_at=CURRENT_TIMESTAMP WHERE id=?',(job_id,))
            await self._set_status(job_id,'failed',error=error,finished=True)
            await db.audit('r17.2.job.failed_dead_lettered',json.dumps({'job_id':job_id,'error':type(exc).__name__,'attempts':attempts}))
            failed_payload={'job_id':job_id,'job_type':row['job_type'],'status':'failed','error_class':type(exc).__name__}
            failed_blob=json.dumps(failed_payload,separators=(',',':'))
            await db.execute('INSERT INTO r178_webhook_outbox(project_id,event_type,payload_json,payload_sha256) VALUES(?,?,?,?)',(row['project_id'],'job.failed',failed_blob,hashlib.sha256(failed_blob.encode()).hexdigest()))
            await self._enqueue_ready_dependents(job_id)
        finally:
            self.cancelled.discard(job_id)
            self.pause_events.pop(job_id,None)

engine = UnifiedExecutionEngine()

# Read-only, evidence-backed adapters. They return current persisted observations;
# no adapter claims to have performed an active scan unless it actually does so.
@register('r5.asset_inventory')
async def r5_asset_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading project asset inventory',20)
    items=await db.rows('SELECT a.id,a.asset_type,a.identifier,a.display_name,a.scope_status,pa.relationship,a.last_seen FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? ORDER BY a.id LIMIT 2000',(row['project_id'],))
    await ctx.checkpoint('Asset inventory snapshot ready',95)
    return {'assets':items,'count':len(items),'source':'persisted_project_inventory','active_discovery_performed':False}

@register('r6.finding_inventory')
async def r6_finding_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading vulnerability findings',25)
    items=await db.rows('SELECT id,asset_id,title,severity,status,risk_score,first_seen,last_seen FROM r6_findings WHERE project_id=? ORDER BY id DESC LIMIT 2000',(row['project_id'],))
    await ctx.checkpoint('Vulnerability finding snapshot ready',95)
    return {'findings':items,'count':len(items),'source':'persisted_vulnerability_findings','active_scanner_invoked':False}

@register('r7.web_inventory')
async def r7_web_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading web assessment inventory',30)
    sites=await db.rows('SELECT id,asset_id,base_url,created_at FROM r7_sites WHERE project_id=? ORDER BY id DESC LIMIT 1000',(row['project_id'],))
    routes=await db.rows('SELECT id,asset_id,url,method,route_type,discovered_at FROM r7_routes WHERE project_id=? ORDER BY id DESC LIMIT 2000',(row['project_id'],))
    findings=await db.rows('SELECT id,asset_id,title,severity,status,check_id FROM r7_findings WHERE project_id=? ORDER BY id DESC LIMIT 1000',(row['project_id'],))
    await ctx.checkpoint('Web assessment snapshot ready',95)
    return {'sites':sites,'routes':routes,'findings':findings,'source':'persisted_web_assessment_records','requests_sent':0}

@register('r8.service_inventory')
async def r8_service_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading infrastructure observations',35)
    services=await db.rows('SELECT id,asset_id,port,protocol,service_name,category,state,observed_at FROM r8_services WHERE project_id=? ORDER BY id DESC LIMIT 2000',(row['project_id'],))
    observations=await db.rows('SELECT id,asset_id,domain,check_id,severity,status,title,created_at FROM r8_observations WHERE project_id=? ORDER BY id DESC LIMIT 1000',(row['project_id'],))
    await ctx.checkpoint('Infrastructure snapshot ready',95)
    return {'services':services,'observations':observations,'source':'persisted_infrastructure_observations','network_probes_sent':0}

@register('r9.wireless_inventory')
async def r9_wireless_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading authorized wireless inventory',30)
    items=await db.rows('SELECT id,asset_id,category,identifier,details_json,source,verification,observed_at FROM r9_inventory WHERE project_id=? ORDER BY id DESC LIMIT 1000',(row['project_id'],))
    permissions=await db.rows("SELECT id,asset_id,device_kind,exact_identifier,operation,reviewer,status,created_at FROM r9_device_permissions WHERE project_id=? ORDER BY id DESC LIMIT 1000",(row['project_id'],))
    await ctx.checkpoint('Wireless inventory snapshot ready',95)
    return {'inventory':items,'permissions':permissions,'count':len(items),'live_radio_operations':False}

@register('r10.identity_inventory')
async def r10_identity_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading identity assessment records',30)
    items=await db.rows('SELECT id,asset_id,provider,kind,external_id,name,enabled,privileged,observed_at FROM r10_identity_principals WHERE project_id=? ORDER BY id DESC LIMIT 2000',(row['project_id'],))
    await ctx.checkpoint('Identity inventory snapshot ready',95)
    return {'identity_principals':items,'count':len(items),'provider_queries_sent':False}

@register('r17.18.database_evidence_snapshot')
async def r1718_database_evidence_snapshot(payload,row,ctx):
    asset_id=row.get('asset_id')
    if not isinstance(asset_id,int): raise ValueError('Database evidence snapshot requires one exact registered asset.')
    await ctx.checkpoint('Correlating exact database asset metadata and observations',30)
    asset=await db.rows('SELECT id,asset_type,identifier,attributes FROM assets WHERE id=?',(asset_id,))
    if not asset or asset[0]['asset_type']!='database': raise ValueError('Exact job asset is not a database asset.')
    try: attrs=json.loads(asset[0].get('attributes') or '{}')
    except Exception: attrs={}
    parent_id=attrs.get('parent_asset_id') if isinstance(attrs,dict) else None
    profiles=await db.rows('SELECT id,asset_id,engine,port,database_name,authentication_mode,notes,created_at FROM r8_database_profiles WHERE project_id=? AND (asset_id=? OR (? IS NOT NULL AND asset_id=?)) ORDER BY id DESC LIMIT 100',(row['project_id'],asset_id,parent_id,parent_id))
    services=await db.rows('SELECT id,port,protocol,service_name,category,state,observed_at FROM r8_services WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 100',(row['project_id'],asset_id))
    observations=await db.rows('SELECT id,domain,check_id,severity,status,title,created_at FROM r8_observations WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 200',(row['project_id'],asset_id))
    findings=await db.rows('SELECT id,title,severity,status,service,risk_score FROM r6_findings WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 200',(row['project_id'],asset_id))
    await ctx.checkpoint('Database evidence correlation complete; no database login attempted',95)
    return {'asset_id':asset_id,'database_profiles':profiles,'service_observations':services,'infrastructure_observations':observations,'findings':findings,'database_login_attempted':False,'configuration_changed':False,'source':'existing SENTINEL R8/R6 records'}

@register('r17.18.identity_evidence_snapshot')
async def r1718_identity_evidence_snapshot(payload,row,ctx):
    asset_id=row.get('asset_id')
    if not isinstance(asset_id,int): raise ValueError('Identity evidence snapshot requires one exact registered asset.')
    await ctx.checkpoint('Correlating exact identity asset evidence',30)
    asset=await db.rows('SELECT id,asset_type,identifier FROM assets WHERE id=?',(asset_id,))
    if not asset or asset[0]['asset_type'] not in {'identity_domain','cloud_tenant','cloud_account','cloud_project','windows_host'}: raise ValueError('Exact job asset is not a supported identity asset.')
    principals=await db.rows('SELECT id,provider,kind,external_id,name,enabled,privileged,observed_at FROM r10_identity_principals WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 2000',(row['project_id'],asset_id))
    groups=await db.rows('SELECT id,provider,external_id,name,observed_at FROM r10_identity_groups WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 2000',(row['project_id'],asset_id))
    resources=await db.rows('SELECT id,provider,external_id,name,kind,observed_at FROM r10_identity_resources WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 2000',(row['project_id'],asset_id))
    edges=await db.rows('SELECT id,provider,source_type,source_id,target_type,target_id,relation,evidence_json,observed_at FROM r10_identity_edges WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 4000',(row['project_id'],asset_id))
    findings=await db.rows('SELECT id,title,severity,status,check_id,subject,confidence,created_at FROM r10_identity_findings WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 1000',(row['project_id'],asset_id))
    await ctx.checkpoint('Identity evidence correlation complete; no provider query initiated',95)
    return {'asset_id':asset_id,'identity_principals':principals,'identity_groups':groups,'identity_resources':resources,'identity_edges':edges,'identity_findings':findings,'provider_queries_sent':False,'source':'existing R10 identity records'}

@register('r11.validation_inventory')
async def r11_validation_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading controlled validation records',30)
    plans=await db.rows('SELECT id,title,status,created_at FROM r11_plans WHERE project_id=? ORDER BY id DESC LIMIT 500',(row['project_id'],))
    runs=await db.rows('SELECT id,plan_id,status,started_at,finished_at FROM r11_runs WHERE project_id=? ORDER BY id DESC LIMIT 500',(row['project_id'],))
    await ctx.checkpoint('Validation record snapshot ready',95)
    return {'plans':plans,'runs':runs,'validation_actions_executed':False}

@register('r12.source_analysis')
async def r12_source_analysis(payload,row,ctx):
    await ctx.checkpoint('Validating source input',5)
    files=payload.get('files')
    if not isinstance(files,list) or not files or len(files)>500: raise ValueError('Provide 1–500 source file records.')
    from .code_security_r12 import analyze_source
    await ctx.checkpoint('Running static source analysis',20)
    result=await asyncio.to_thread(analyze_source,files)
    blob=json.dumps(result,separators=(',',':'))
    if len(blob.encode())>MAX_RESULT: raise OverflowError('Analysis result exceeds storage limit.')
    digest=hashlib.sha256(''.join(x['sha256'] for x in result.get('inventory',[])).encode()).hexdigest()
    analysis_id=await db.execute('INSERT INTO r12_analyses(project_id,analysis_type,operator,input_name,input_sha256,result_json) VALUES(?,?,?,?,?,?)',(row['project_id'],'r17.2_sast_secret_scan',str(payload.get('operator','operator'))[:120],str(payload.get('name','source-upload'))[:180],digest,blob))
    source_evidence_id=None; source_evidence_sha256=None
    if row.get('assessment_id'):
        import os
        from pathlib import Path
        from .config import DATA_DIR
        assessment=await db.rows("SELECT id FROM r174_assessments WHERE id=? AND project_id=? AND approval_status='approved'",(row['assessment_id'],row['project_id']))
        if not assessment: raise PermissionError('R12 source evidence requires an approved assessment linked to this project.')
        bundle=json.dumps({'files':files,'analysis_id':analysis_id,'project_id':row['project_id']},ensure_ascii=False,separators=(',',':')).encode('utf-8')
        root=(DATA_DIR/'r174-source-evidence'/str(row['project_id'])).resolve(); root.mkdir(parents=True,exist_ok=True,mode=0o700); os.chmod(root,0o700)
        path=root/f'analysis-{analysis_id}.json'; temp=root/f'.analysis-{analysis_id}.tmp'
        temp.write_bytes(bundle); os.chmod(temp,0o600); os.replace(temp,path); source_evidence_sha256=hashlib.sha256(bundle).hexdigest()
        try:
            source_evidence_id=await db.execute('INSERT INTO r174_source_evidence(assessment_id,project_id,job_id,analysis_id,name,stored_path,sha256,size_bytes) VALUES(?,?,?,?,?,?,?,?)',(row['assessment_id'],row['project_id'],row['id'],analysis_id,str(payload.get('name','source-upload'))[:180],str(path),source_evidence_sha256,len(bundle)))
        except Exception:
            path.unlink(missing_ok=True); raise
    await ctx.checkpoint('Persisting static analysis result and protected source evidence',90)
    return {'analysis_id':analysis_id,'input_sha256':digest,'source_evidence_id':source_evidence_id,'source_evidence_sha256':source_evidence_sha256,**result,'execution_performed':'static_source_analysis'}

@register('r13.forensic_inventory')
async def r13_forensic_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading forensic case records',30)
    cases=await db.rows('SELECT id,title,status,created_at FROM r13_cases WHERE project_id=? ORDER BY id DESC LIMIT 500',(row['project_id'],))
    events=await db.rows('SELECT id,case_id,source_type,operator,created_at FROM r13_events WHERE project_id=? ORDER BY id DESC LIMIT 2000',(row['project_id'],))
    await ctx.checkpoint('Forensic record snapshot ready',95)
    return {'cases':cases,'events':events,'forensic_ingestion_performed':False}

@register('r14.knowledge_inventory')
async def r14_knowledge_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading AI analyst knowledge records',30)
    items=await db.rows('SELECT id,name,source,content_sha256,created_at FROM r14_knowledge_docs WHERE project_id=? ORDER BY id DESC LIMIT 500',(row['project_id'],))
    await ctx.checkpoint('AI knowledge snapshot ready',95)
    return {'knowledge_items':items,'count':len(items),'model_inference_performed':False}

@register('r16.workflow_inventory')
async def r16_workflow_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading automation workflow state',30)
    workflows=await db.rows('SELECT id,name,enabled,definition_sha256,updated_at FROM r16_workflows WHERE project_id=? ORDER BY id DESC LIMIT 500',(row['project_id'],))
    runs=await db.rows('SELECT id,workflow_id,status,trigger_type,started_at,finished_at FROM r16_runs WHERE project_id=? ORDER BY created_at DESC LIMIT 500',(row['project_id'],))
    await ctx.checkpoint('Workflow state snapshot ready',95)
    return {'workflows':workflows,'runs':runs,'workflow_nodes_executed':False,'source':'persisted_workflow_state'}

@register('r6.local_dependency_scan')
async def r6_local_dependency_scan(payload,row,ctx):
    import pathlib
    if row.get('asset_id') is None: raise ValueError('R6 local dependency scans require the exact approved local asset record.')
    adapter_id=payload.get('adapter_id')
    if adapter_id not in ('osv_scanner','trivy'):
        raise ValueError('Unified R6 local scan allowlists osv_scanner and trivy only.')
    approvals=await db.rows("SELECT local_path FROM r6_local_scan_approvals WHERE project_id=? AND asset_id=? AND authorization_document_id=? AND status='approved' ORDER BY id DESC LIMIT 1",(row['project_id'],row['asset_id'],row['authorization_id']))
    if not approvals: raise PermissionError('R6 local scanner requires a separate current reviewer approval.')
    from .config import DATA_DIR
    root=(DATA_DIR/'assessment-workspace').resolve()
    target=pathlib.Path(approvals[0]['local_path']).expanduser().resolve()
    try: target.relative_to(root)
    except ValueError: raise PermissionError('Approved local scan path escaped the assessment workspace.')
    from . import vulnerability_adapters as va
    from .tool_registry import require_verified_tool
    require_verified_tool(adapter_id)
    argv=va.build_command(adapter_id,str(target))
    await ctx.checkpoint(f'Launching allowlisted local {adapter_id} dependency scan',5)
    from .process_runner import run_bounded
    result=await run_bounded(argv,timeout=180,max_output_bytes=2*1024*1024)
    await ctx.output(result.output[:MAX_EVENT_OUTPUT])
    await ctx.checkpoint('Parsing bounded local scanner output',85)
    parsed=va.parse_adapter_output(adapter_id,result.output)[:500]
    ingested=[]
    from .main import R6FindingIn,r6_create_finding
    for item in parsed:
        await ctx.checkpoint('Persisting package observation',90)
        evidence=[{'source_tool':adapter_id,'evidence_type':item.get('evidence_type','package_advisory'),'verified_signal':False,'detail':item.get('detail',''),'service':item.get('service','')}]
        finding=R6FindingIn(asset_id=row['asset_id'],cve=item.get('cve'),title=item.get('title') or adapter_id,severity=item.get('severity','unknown'),service=item.get('service',''),evidence=evidence,source_tool=adapter_id)
        try: ingested.append(await r6_create_finding(row['project_id'],finding))
        except Exception: continue
    return {'adapter':adapter_id,'approved_local_path':str(target),'returncode':result.returncode,'output':result.output[:180000],'output_bytes':result.output_bytes,'parsed_observations':len(parsed),'ingested_findings':ingested,'argv':list(result.argv),'interpretation':'Local package observations are evidence only and remain unconfirmed.'}

@register('r7.safe_http_request')
async def r7_safe_http_request(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('R7 requests require one exact authorized web asset.')
    method=str(payload.get('method','GET')).upper()
    if method not in ('GET','HEAD','OPTIONS'): raise ValueError('Only GET, HEAD and OPTIONS are supported.')
    url=payload.get('url')
    if not isinstance(url,str) or not 8<=len(url)<=2048: raise ValueError('Provide one HTTP(S) URL for the authorized asset.')
    headers=payload.get('headers') or {}
    if not isinstance(headers,dict) or len(headers)>40: raise ValueError('Headers must be an object with at most 40 entries.')
    asset=(await db.rows('SELECT * FROM assets WHERE id=?',(row['asset_id'],)))
    if not asset: raise PermissionError('Authorized web asset no longer exists.')
    await ctx.checkpoint('Sending scoped safe-method HTTP request',10)
    from .main import r7_http_fetch
    result=await r7_http_fetch(row['project_id'],asset[0],url,method,headers,'',allow_loopback_test=False)
    await ctx.checkpoint('Persisted redacted HTTP response',95)
    return {'request':{'method':method,'url':result['url']},'response':result,'active_payload_testing':False}

@register('r8.tcp_assessment')
async def r8_tcp_assessment(payload,row,ctx):
    import asyncio, ssl
    from datetime import datetime, timezone
    if row.get('asset_id') is None: raise ValueError('R8 TCP assessment requires one exact authorized asset.')
    asset=(await db.rows('SELECT asset_type,identifier FROM assets WHERE id=?',(row['asset_id'],)))
    if not asset or asset[0]['asset_type'] not in ('ipv4','ipv6','host','domain','subdomain','network_device','cloud_resource'):
        raise ValueError('Select an in-scope host, domain, IP or network-device asset.')
    from . import infrastructure_r8 as infra
    ports=infra.validate_ports(payload.get('ports',[]))
    host=asset[0]['identifier'].strip().strip('[]')
    # Resolve once, validate every returned address, and pin all port connects to this set.
    addresses=infra.safe_addresses(host)
    results=[]
    for index,port in enumerate(ports):
        await ctx.checkpoint(f'Pinned TCP observation {port}/tcp',5+(index/len(ports))*85)
        observation=None; last_error=None
        for ip in addresses:
            writer=None
            try:
                tls_context=ssl.create_default_context() if port in infra.TLS_PORTS else None
                reader,writer=await asyncio.wait_for(asyncio.open_connection(ip,port,ssl=tls_context,server_hostname=host if tls_context else None),timeout=1.25)
                tls=None
                if writer.get_extra_info('ssl_object'):
                    obj=writer.get_extra_info('ssl_object'); cert=obj.getpeercert()
                    tls={'version':obj.version(),'cipher':obj.cipher()[0] if obj.cipher() else None,'subject':cert.get('subject',[]),'issuer':cert.get('issuer',[]),'not_after':cert.get('notAfter')}
                observation={'host':host,'port':port,'state':'open','resolved_address':ip,'tls':tls,'observed_at':datetime.now(timezone.utc).isoformat(),'method':'Pinned TCP connect only; no application payload sent'}
                break
            except ssl.SSLError as exc:
                observation={'host':host,'port':port,'state':'open_tls_error','resolved_address':ip,'error_class':type(exc).__name__,'observed_at':datetime.now(timezone.utc).isoformat(),'method':'Pinned TCP/TLS handshake observation; no application payload sent'}
                break
            except (OSError,asyncio.TimeoutError) as exc: last_error=type(exc).__name__
            finally:
                if writer:
                    writer.close()
                    try: await writer.wait_closed()
                    except Exception: pass
        if observation is None: observation={'host':host,'port':port,'state':'closed_or_filtered','error_class':last_error,'observed_at':datetime.now(timezone.utc).isoformat(),'method':'Pinned TCP connect only; no application payload sent'}
        meta=infra.classify_port(port)
        await db.execute('INSERT INTO r8_services(project_id,asset_id,port,protocol,service_name,category,state,tls_json,evidence_json,observed_at) VALUES(?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(project_id,asset_id,port,protocol) DO UPDATE SET service_name=excluded.service_name,category=excluded.category,state=excluded.state,tls_json=excluded.tls_json,evidence_json=excluded.evidence_json,observed_at=CURRENT_TIMESTAMP',(row['project_id'],row['asset_id'],port,'tcp',meta['service_name'],meta['category'],observation['state'],json.dumps(observation.get('tls') or {}),json.dumps(observation)))
        results.append({**meta,**observation})
    await ctx.checkpoint('Persisted pinned TCP observations',95)
    return {'asset_id':row['asset_id'],'target':host,'resolved_addresses_pinned':addresses,'ports_checked':len(results),'observations':results,'protocol':'TCP connect only; no authentication, exploit payload or configuration change'}

@register('r8.dns_assessment')
async def r8_dns_assessment(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('R8 DNS assessment requires one exact authorized asset.')
    asset=await db.rows('SELECT asset_type,identifier FROM assets WHERE id=?',(row['asset_id'],))
    if not asset or asset[0]['asset_type'] not in ('domain','subdomain','host','ipv4','ipv6'):
        raise ValueError('DNS assessment requires an exact in-scope host/domain/IP asset.')
    from .infrastructure_r175 import resolve_dns
    await ctx.checkpoint('Resolving exact registered DNS asset',20)
    result=await asyncio.to_thread(resolve_dns,asset[0]['identifier'])
    await db.execute("INSERT INTO r8_observations(project_id,asset_id,domain,check_id,severity,status,title,evidence_json,source) VALUES(?,?,?,'dns_resolution','info',?,?,?,'SENTINEL R17.5')",(row['project_id'],row['asset_id'],'dns',result['status'], 'DNS resolution inventory',json.dumps(result)))
    await ctx.checkpoint('DNS evidence persisted',95)
    return result

@register('r8.udp_assessment')
async def r8_udp_assessment(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('R8 UDP assessment requires one exact authorized asset.')
    asset=await db.rows('SELECT asset_type,identifier FROM assets WHERE id=?',(row['asset_id'],))
    if not asset or asset[0]['asset_type'] not in ('ipv4','ipv6','host','domain','subdomain','network_device'):
        raise ValueError('Select an exact in-scope network asset.')
    ports=payload.get('ports',[])
    if not isinstance(ports,list) or not 1<=len(ports)<=8 or any(type(x) is not int for x in ports) or len(set(ports))!=len(ports):
        raise ValueError('Select 1–8 unique approved UDP ports.')
    from .infrastructure_r175 import udp_check
    results=[]
    for i,port in enumerate(ports):
        await ctx.checkpoint(f'Bounded UDP observation {port}/udp',10+i*80/len(ports))
        result=await udp_check(asset[0]['identifier'],port,1.0); results.append(result)
        await db.execute("INSERT INTO r8_observations(project_id,asset_id,domain,check_id,severity,status,title,evidence_json,source) VALUES(?,?,? ,?,'info',?,?,?,'SENTINEL R17.5')",(row['project_id'],row['asset_id'],'network',f'udp_{port}',result.get('state','unknown'),f'UDP {port} bounded check',json.dumps(result)))
    return {'target':asset[0]['identifier'],'results':results,'interpretation':'No response is inconclusive; UDP services may silently drop empty datagrams.'}

@register('r8.tls_assessment')
async def r8_tls_assessment(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('R8 TLS assessment requires one exact authorized asset.')
    asset=await db.rows('SELECT asset_type,identifier FROM assets WHERE id=?',(row['asset_id'],))
    if not asset or asset[0]['asset_type'] not in ('ipv4','ipv6','host','domain','subdomain','network_device'):
        raise ValueError('Select an exact in-scope TLS host asset.')
    from .infrastructure_r175 import tls_assess
    port=payload.get('port',443)
    await ctx.checkpoint(f'Verifying TLS chain on {port}',20)
    result=await tls_assess(asset[0]['identifier'],port)
    await db.execute("INSERT INTO r8_observations(project_id,asset_id,domain,check_id,severity,status,title,evidence_json,source) VALUES(?,?,?,'tls_chain_verification','info',?,?,?,'SENTINEL R17.5')",(row['project_id'],row['asset_id'],'tls',result['status'],'TLS certificate-chain verification',json.dumps(result)))
    if result.get('status')=='verification_failed':
        dedup=f'r175:tls_chain:{row["asset_id"]}:{port}'
        await db.execute("INSERT OR IGNORE INTO r6_findings(project_id,asset_id,dedup_key,title,service,severity,status,exposure,asset_importance,business_impact,risk_score,technical_explanation,business_explanation,recommended_fix,retest_instructions) VALUES(?,?,?,?,?,'high','Suspected','unknown','medium','high',75,?,?,?,?)",(row['project_id'],row['asset_id'],dedup,f'TLS certificate verification failed on {asset[0]["identifier"]}:{port}','tls',f"The platform TLS client could not verify the certificate chain and hostname for the exact registered asset. Failure class: {result.get('error_class')}.",'Clients may be unable to authenticate the service endpoint reliably; a certificate issue can enable interception if users bypass warnings.','Install a valid certificate chain for the registered hostname, renew expired certificates and correct SAN/hostname mismatches.','Repeat the same approved TLS chain and hostname verification after certificate renewal.'))
        await db.execute("INSERT OR IGNORE INTO r6_finding_evidence(finding_id,source_tool,evidence_type,content,content_sha256,verified_signal) SELECT id,'SENTINEL R17.5','tls_verification',?, ?,0 FROM r6_findings WHERE project_id=? AND asset_id=? AND dedup_key=?",(json.dumps(result),hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest(),row['project_id'],row['asset_id'],dedup))
    await ctx.checkpoint('TLS evidence and any suspected risk finding persisted',95)
    return result

@register('r8.container_inventory')
async def r8_container_inventory(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('Container inventory requires an exact authorized host asset.')
    asset=await db.rows('SELECT asset_type,identifier FROM assets WHERE id=?',(row['asset_id'],))
    if not asset or asset[0]['asset_type']!='host':
        raise ValueError('Local container runtime inventory requires an exact in-scope host asset.')
    import socket, os
    if asset[0]['identifier'].casefold() not in {socket.gethostname().casefold(),socket.getfqdn().casefold()}:
        raise PermissionError('Container CLI inventory is local-only; the registered host must match this exact machine.')
    runtime=payload.get('runtime','docker')
    if runtime=='docker':
        from .infrastructure_r175 import bounded_command
        context=await asyncio.to_thread(bounded_command,['docker','context','show'],10,64*1024)
        if context.get('status')!='ok' or context.get('stdout','').strip()!='default':
            raise PermissionError('Docker remote/custom contexts are refused; select the local default context for the exact registered host.')
        endpoint=await asyncio.to_thread(bounded_command,['docker','context','inspect','default','--format','{{json .Endpoints.docker.Host}}'],10,64*1024)
        endpoint_value=endpoint.get('stdout','').strip().strip('"')
        if endpoint.get('status')!='ok' or not endpoint_value.startswith('unix://') and not endpoint_value.startswith('npipe://'):
            raise PermissionError('Docker default context does not resolve to a local Unix/named-pipe socket; remote endpoints are refused.')
    if runtime=='podman':
        if os.environ.get('CONTAINER_HOST') or os.environ.get('CONTAINER_CONNECTION'):
            raise PermissionError('Remote Podman connections are refused by the local-host inventory adapter.')
        from .infrastructure_r175 import bounded_command
        connections=await asyncio.to_thread(bounded_command,['podman','system','connection','list','--format','json'],10,256*1024)
        if connections.get('status')=='ok':
            try:
                defaults=[x for x in json.loads(connections.get('stdout') or '[]') if x.get('Default') or x.get('default')]
                if defaults and not str(defaults[0].get('URI') or defaults[0].get('uri') or '').startswith('unix://'):
                    raise PermissionError('Default Podman connection is remote; remote connections are refused.')
            except json.JSONDecodeError: raise PermissionError('Podman connection inventory is not valid JSON; refusing an unverified target.')
    from .infrastructure_r175 import container_inventory
    await ctx.checkpoint(f'Reading local {runtime} runtime inventory',15)
    result=await asyncio.to_thread(container_inventory,runtime)
    if result.get('status')=='ok':
        await db.execute("INSERT INTO r8_observations(project_id,asset_id,domain,check_id,severity,status,title,evidence_json,source) VALUES(?,?,?,'container_runtime_inventory','info','observed',?,?, 'SENTINEL R17.5')",(row['project_id'],row['asset_id'],'container',f'{runtime} inventory',json.dumps(result)[:1000000]))
        for c in result.get('containers',[]):
            checks=[]
            if c.get('privileged'): checks.append(('privileged_container','Privileged container configured','high'))
            if c.get('host_pid'): checks.append(('container_host_pid','Container shares host PID namespace','high'))
            if c.get('host_network'): checks.append(('container_host_network','Container shares host network namespace','medium'))
            for m in c.get('mounts',[]):
                src=str(m.get('source') or '')
                if m.get('rw') and (src in ('/','/etc','/var/run/docker.sock','/run/podman/podman.sock') or src.startswith('/etc/')):
                    checks.append(('container_sensitive_host_mount','Writable sensitive host path mounted into container','high')); break
            for check,title,severity in checks:
                dedup=f'r175:{check}:{row["asset_id"]}:{c.get("id","unknown")}'
                await db.execute("INSERT OR IGNORE INTO r6_findings(project_id,asset_id,dedup_key,title,service,severity,status,exposure,asset_importance,business_impact,risk_score,technical_explanation,business_explanation,recommended_fix,retest_instructions) VALUES(?,?,?,?,? ,?,'Suspected','unknown','medium','high',?,?,?,?)",(row['project_id'],row['asset_id'],dedup,title,runtime,severity,75 if severity=='high' else 55,f"Read-only {runtime} inspect metadata reports container {c.get('id')} with condition {check}.",'Container isolation or host boundary may be reduced; this is a configuration risk indicator, not proof of compromise.','Remove unnecessary privilege, host namespaces and sensitive writable mounts; apply least privilege and runtime hardening.','Repeat the approved read-only runtime inventory and verify the setting is absent.'))
                await db.execute("INSERT OR IGNORE INTO r6_finding_evidence(finding_id,source_tool,evidence_type,content,content_sha256,verified_signal) SELECT id,'SENTINEL R17.5','container_configuration',?, ?,0 FROM r6_findings WHERE project_id=? AND asset_id=? AND dedup_key=?",(json.dumps(c)[:20000],hashlib.sha256(json.dumps(c,sort_keys=True).encode()).hexdigest(),row['project_id'],row['asset_id'],dedup))
    await ctx.checkpoint('Container inventory correlated to R5 asset and R6 suspected risks',95)
    return result

@register('r8.kubernetes_inventory')
async def r8_kubernetes_inventory(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('Kubernetes inventory requires an exact authorized cluster asset.')
    asset=await db.rows('SELECT asset_type,identifier FROM assets WHERE id=?',(row['asset_id'],))
    if not asset or asset[0]['asset_type'] not in ('cloud_resource','host','domain'):
        raise ValueError('Kubernetes inventory requires an in-scope cluster/host asset.')
    context=payload.get('context') or asset[0]['identifier']
    if context.casefold()!=asset[0]['identifier'].casefold():
        raise PermissionError('Kubernetes context must exactly match the registered cluster asset identifier.')
    from .infrastructure_r175 import kubernetes_inventory
    await ctx.checkpoint('Querying exact registered Kubernetes context read-only',15)
    result=await asyncio.to_thread(kubernetes_inventory,25,context)
    if result.get('status')=='ok':
        await db.execute("INSERT INTO r8_observations(project_id,asset_id,domain,check_id,severity,status,title,evidence_json,source) VALUES(?,?,?,'kubernetes_inventory','info','observed',?,?, 'SENTINEL R17.5')",(row['project_id'],row['asset_id'],'container','Kubernetes RBAC and workload inventory',json.dumps(result)[:1000000]))
        inv=result.get('inventory',{})
        risks=[]
        for pod in inv.get('pods',[]):
            spec=pod.get('spec') or {}; meta=pod.get('metadata') or {}; ns=meta.get('namespace','default'); name=meta.get('name','pod')
            if spec.get('hostNetwork') or spec.get('hostPID') or spec.get('hostIPC'):
                risks.append(('k8s_host_namespace','Kubernetes workload uses host namespace','high',pod))
            for vol in spec.get('volumes',[]):
                if 'hostPath' in vol: risks.append(('k8s_hostpath_volume','Kubernetes workload mounts hostPath','high',pod)); break
            for container in spec.get('containers',[]):
                if (container.get('securityContext') or {}).get('privileged'):
                    risks.append(('k8s_privileged_container','Kubernetes workload has privileged container','critical',pod)); break
        for role in inv.get('rbac_roles',[]):
            for rule in role.get('rules',[]):
                if '*' in (rule.get('verbs') or []) and '*' in (rule.get('resources') or []):
                    risks.append(('k8s_wildcard_rbac','Kubernetes RBAC rule grants wildcard verbs/resources','high',role)); break
        for check,title,severity,obj in risks:
            meta=obj.get('metadata') or {}; subject=f"{meta.get('namespace','cluster')}/{meta.get('name','unknown')}"
            dedup=f'r175:{check}:{row["asset_id"]}:{subject}'
            await db.execute("INSERT OR IGNORE INTO r6_findings(project_id,asset_id,dedup_key,title,service,severity,status,exposure,asset_importance,business_impact,risk_score,technical_explanation,business_explanation,recommended_fix,retest_instructions) VALUES(?,?,?,?,? ,?,'Suspected','unknown','medium','high',?,?,?,?)",(row['project_id'],row['asset_id'],dedup,title,'kubernetes',severity,85 if severity=='critical' else 70,'Read-only Kubernetes API metadata contains a configuration indicator requiring reviewer validation.','A permissive workload or RBAC rule can expand cluster or node compromise impact.','Apply Pod Security Standards, remove unnecessary host access and replace wildcard RBAC rules with least-privilege verbs/resources.','Repeat the same approved Kubernetes read-only inventory and verify the indicator is absent.'))
            await db.execute("INSERT OR IGNORE INTO r6_finding_evidence(finding_id,source_tool,evidence_type,content,content_sha256,verified_signal) SELECT id,'SENTINEL R17.5','kubernetes_configuration',?, ?,0 FROM r6_findings WHERE project_id=? AND asset_id=? AND dedup_key=?",(json.dumps(obj)[:20000],hashlib.sha256(json.dumps(obj,sort_keys=True).encode()).hexdigest(),row['project_id'],row['asset_id'],dedup))
    await ctx.checkpoint('Kubernetes inventory correlated to R5 asset and R6 suspected risks',95)
    return result

@register('r8.cloud_inventory')
async def r8_cloud_inventory(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('Cloud inventory requires an exact authorized cloud asset.')
    asset=await db.rows('SELECT asset_type,identifier FROM assets WHERE id=?',(row['asset_id'],))
    if not asset or asset[0]['asset_type']!='cloud_resource': raise ValueError('Cloud inventory requires an in-scope cloud_resource asset.')
    provider=payload.get('provider'); scope=payload.get('scope') or asset[0]['identifier']
    from .infrastructure_r175 import cloud_inventory
    await ctx.checkpoint(f'Reading {provider} cloud inventory using existing CLI identity',15)
    result=await asyncio.to_thread(cloud_inventory,provider,scope)
    if result.get('status')=='ok':
        await db.execute("INSERT INTO r8_observations(project_id,asset_id,domain,check_id,severity,status,title,evidence_json,source) VALUES(?,?,?,'cloud_resource_inventory','info','observed',?,?, 'SENTINEL R17.5')",(row['project_id'],row['asset_id'],'cloud',f'{provider} resource inventory',json.dumps(result)[:1000000]))
    await ctx.checkpoint('Cloud inventory complete',95)
    return result

@register('r9.local_hardware_inventory')
async def r9_local_hardware_inventory(payload,row,ctx):
    await ctx.checkpoint('Inspecting local wireless hardware inventory',10)
    from .wireless_r9 import hardware_inventory
    result=await asyncio.to_thread(hardware_inventory)
    await ctx.checkpoint('Local hardware inventory complete',95)
    return result

@register('r9.cached_wifi_inventory')
async def r9_cached_wifi_inventory(payload,row,ctx):
    await ctx.checkpoint('Reading cached Wi-Fi observations without rescan',10)
    from .wireless_r9 import wifi_inventory
    result=await asyncio.to_thread(wifi_inventory)
    await ctx.checkpoint('Cached Wi-Fi inventory complete',95)
    return result

@register('r10.connector_read')
async def r10_connector_read(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('R10 live identity connector requires one exact authorized identity asset.')
    provider=payload.get('provider')
    if provider not in {'active_directory','entra_id','aws_iam','gcp_iam','windows_local'}:
        raise ValueError('Unsupported R10 live identity provider.')
    await ctx.checkpoint(f'Revalidating R10 exact provider permission for {provider}',10)
    from .main import R9DeviceActionIn,r10_connector_read as run_connector
    data=R9DeviceActionIn(asset_id=row['asset_id'],operation='connector_read',operator=payload.get('operator',''),confirmation=payload.get('confirmation',''))
    result=await run_connector(row['project_id'],data,provider)
    await ctx.checkpoint('Read-only identity inventory and risk evidence persisted',95)
    return result

@register('r10.inventory_import')
async def r10_inventory_import(payload,row,ctx):
    if row.get('asset_id') is None: raise ValueError('R10 inventory import requires an exact identity asset.')
    await ctx.checkpoint('Validating separate R10 provider permission',10)
    from .main import R10ImportIn,r10_import_inventory
    data=R10ImportIn(asset_id=row['asset_id'],provider=payload.get('provider',''),source=payload.get('source','manual_read_only_export'),operator=payload.get('operator',''),confirmation=payload.get('confirmation',''),payload=payload.get('inventory',{}))
    result=await r10_import_inventory(row['project_id'],data)
    await ctx.checkpoint('Identity inventory and findings persisted',95)
    return result

@register('r11.approved_validation_plan')
async def r11_approved_validation_plan(payload,row,ctx):
    plan_id=payload.get('plan_id'); approval_id=payload.get('approval_id')
    if not isinstance(plan_id,int) or not isinstance(approval_id,int): raise ValueError('R11 plan_id and independent approval_id are required.')
    plan=await db.rows('SELECT asset_id FROM r11_plans WHERE id=? AND project_id=?',(plan_id,row['project_id']))
    if not plan or plan[0]['asset_id']!=row.get('asset_id'): raise PermissionError('R11 plan is not bound to this exact job asset and project.')
    await ctx.checkpoint('Revalidating R11 plan approval',10)
    from .main import R11RunIn,r11_run_plan
    data=R11RunIn(operator=payload.get('operator',''),confirmation=payload.get('confirmation',''),approval_id=approval_id,parameters=payload.get('parameters') or {})
    result=await r11_run_plan(row['project_id'],plan_id,data)
    await ctx.checkpoint('Controlled validation result and evidence persisted',95)
    return result

@register('r13.log_ingestion')
async def r13_log_ingestion(payload,row,ctx):
    await ctx.checkpoint('Parsing and redacting supplied forensic logs',10)
    from .main import R13In,r13_ingest_logs
    data=R13In(operator=payload.get('operator',''),title=payload.get('title','Incident case'),description=payload.get('description',''),source_type=payload.get('source_type','auto'),text=payload.get('text',''),case_id=payload.get('case_id'))
    result=await r13_ingest_logs(row['project_id'],data)
    await ctx.checkpoint('Normalized forensic events persisted',95)
    return result

@register('r14.local_ai_analysis')
async def r14_local_ai_analysis(payload,row,ctx):
    question=payload.get('question'); operator=payload.get('operator')
    if not isinstance(question,str) or not 2<=len(question)<=8000: raise ValueError('R14 question must contain 2–8000 characters.')
    await ctx.checkpoint('Preparing redacted project evidence context for local AI',10)
    from .main import R14ChatIn,r14_chat
    result=await r14_chat(row['project_id'],R14ChatIn(operator=operator or 'SENTINEL operator',question=question,conversation_id=payload.get('conversation_id')))
    await ctx.checkpoint('Local AI response and citations persisted',95)
    return result

class WorkflowNodeRetryExhausted(RuntimeError):
    pass

@register('r16.workflow_execute')
async def r16_workflow_execute(payload,row,ctx):
    """Execute R16 nodes inside the R17.2 authorization/approval/job lifecycle."""
    workflow_id=payload.get('workflow_id'); run_id=payload.get('run_id')
    if type(workflow_id) is not int or not isinstance(run_id,str): raise ValueError('Workflow and run references are required.')
    wf=await db.rows('SELECT * FROM r16_workflows WHERE id=? AND project_id=? AND enabled=1',(workflow_id,row['project_id']))
    if not wf: raise PermissionError('Enabled workflow is missing or belongs to another project.')
    definition=json.loads(wf[0]['definition_json']); nodes={n['id']:n for n in definition['nodes']}; prior={}
    await db.execute("UPDATE r16_runs SET status='running',started_at=COALESCE(started_at,CURRENT_TIMESTAMP),execution_job_id=? WHERE id=?",(ctx.job_id,run_id))
    from .automation_r16 import canonical_json
    from .main import r15_report_data
    for index,node_id in enumerate(definition['order']):
        await ctx.checkpoint(f'Workflow node {node_id}: authorization revalidated',5+index/max(1,len(definition['order']))*85)
        node=nodes[node_id]; kind=node['type']; config=node.get('config') or {}
        existing=await db.rows('SELECT status,result_json,attempt FROM r16_node_runs WHERE run_id=? AND node_id=?',(run_id,node_id))
        if existing and existing[0]['status']=='completed':
            prior[node_id]=json.loads(existing[0]['result_json']); continue
        condition=node.get('condition')
        if condition and prior.get(condition['node'],{}).get(condition['field'])!=condition.get('equals'):
            result={'status':'skipped','reason':'condition_not_met','changed':False}
            await db.execute("INSERT OR REPLACE INTO r16_node_runs(run_id,node_id,node_type,status,attempt,result_json,finished_at) VALUES(?,?,?,'skipped',0,?,CURRENT_TIMESTAMP)",(run_id,node_id,kind,canonical_json(result)))
            prior[node_id]=result; continue
        previous_attempt=existing[0].get('attempt',0) if existing else 0
        await db.execute("INSERT OR REPLACE INTO r16_node_runs(run_id,node_id,node_type,status,attempt,started_at) VALUES(?,?,?,'running',?,CURRENT_TIMESTAMP)",(run_id,node_id,kind,previous_attempt+1))
        try:
            async with asyncio.timeout(int(node.get('timeout_seconds',300))):
                from .unified_execution import ADAPTERS
                if kind in ('discovery','inventory'):
                    result=await ADAPTERS['r5.asset_inventory']({},row,ctx)
                    if kind=='discovery' and row.get('asset_id') is not None and isinstance(config.get('ports'),list) and config.get('ports'):
                        tcp=await ADAPTERS['r8.tcp_assessment']({'ports':config['ports']},row,ctx)
                        result['pinned_tcp_discovery']=tcp
                    ids=[x['id'] for x in result.get('assets',[]) if isinstance(x,dict) and isinstance(x.get('id'),int)]
                    snapshot_label=f"R17.8 workflow {run_id}/{node_id}"
                    prior_snapshot=await db.rows('SELECT id FROM discovery_snapshots WHERE project_id=? AND label=?',(row['project_id'],snapshot_label))
                    sid=prior_snapshot[0]['id'] if prior_snapshot else await db.execute('INSERT INTO discovery_snapshots(project_id,label,asset_ids_json) VALUES(?,?,?)',(row['project_id'],snapshot_label,json.dumps(ids)))
                    result.update({'snapshot_id':sid,'discovery_mode':'approved_asset_scoped_connect_only' if result.get('pinned_tcp_discovery') else 'persisted_inventory_snapshot','changed':False})
                elif kind=='vulnerability_assessment':
                    result=await ADAPTERS['r6.finding_inventory']({},row,ctx)
                    if config.get('adapter_id'):
                        if row.get('asset_id') is None: raise PermissionError('Local vulnerability scanning requires the exact approved asset bound to this workflow job.')
                        result['local_scan']=await ADAPTERS['r6.local_dependency_scan']({'adapter_id':config['adapter_id']},row,ctx)
                        result['active_scanner_invoked']=True
                    else: result['active_scanner_invoked']=False
                    result['assessment_mode']='existing_findings_plus_separately_approved_local_scan' if config.get('adapter_id') else 'existing_findings_snapshot'
                elif kind=='web_assessment':
                    result=await ADAPTERS['r7.web_inventory']({},row,ctx)
                    if config.get('url'):
                        if row.get('asset_id') is None: raise PermissionError('Safe web request requires the workflow job to be bound to an authorized web asset.')
                        safe={'url':config['url'],'method':config.get('method','GET'),'headers':config.get('headers',{})}
                        result['safe_request']=await ADAPTERS['r7.safe_http_request'](safe,row,ctx)
                    result['active_payload_testing']=False
                elif kind=='infrastructure_assessment':
                    result=await ADAPTERS['r8.service_inventory']({},row,ctx)
                    if config.get('ports'):
                        if row.get('asset_id') is None: raise PermissionError('TCP assessment requires the workflow job to be bound to an authorized in-scope asset.')
                        result['pinned_tcp_assessment']=await ADAPTERS['r8.tcp_assessment']({'ports':config['ports']},row,ctx)
                    result['configuration_changes']=False
                elif kind=='code_analysis':
                    inputs=(payload.get('inputs') or {}).get(node_id,{})
                    files=inputs.get('files') if isinstance(inputs,dict) else None
                    if not isinstance(files,list) or not files: raise ValueError('Code analysis requires per-node inputs.files supplied at workflow run time.')
                    result=await ADAPTERS['r12.source_analysis']({'files':files,'name':inputs.get('name',f'workflow-{run_id}-{node_id}')},row,ctx)
                elif kind=='evidence_collection':
                    evidence=await db.rows('SELECT id,name,media_type,size_bytes,sha256,source_type,created_at FROM r15_evidence WHERE project_id=? ORDER BY id DESC LIMIT 500',(row['project_id'],))
                    result={'status':'completed','count':len(evidence),'evidence':evidence,'source':'project_evidence_manifest','binary_files_copied':False}
                elif kind in ('report_generation','reporting'):
                    title=str(config.get('title') or f"Assessment report — {wf[0]['name']}")[:180]
                    report_type=config.get('report_type','combined')
                    if report_type not in ('executive','technical','combined'): raise ValueError('Unsupported report type.')
                    data=await r15_report_data(row['project_id'],title,report_type)
                    blob=json.dumps(data,ensure_ascii=False,sort_keys=True); digest=hashlib.sha256(blob.encode()).hexdigest()
                    found=await db.rows('SELECT id FROM r15_reports WHERE project_id=? AND title=? AND content_sha256=? AND created_by=?',(row['project_id'],title,digest,row['owner_user_id']))
                    if found: report_id=found[0]['id']
                    else:
                        from . import reporting_r15 as r15
                        page=r15.build_html(data)
                        report_id=await db.execute('INSERT INTO r15_reports(project_id,title,report_type,content_json,content_html,content_sha256,created_by) VALUES(?,?,?,?,?,?,?)',(row['project_id'],title,report_type,blob,page,digest,row['owner_user_id']))
                    result={'status':'draft','report_id':report_id,'sha256':digest,'report_type':report_type,'published':False,'approval_required_for_publication':True}
                elif kind in ('validation','approval'):
                    raise PermissionError('Workflow validation/approval nodes cannot approve or execute themselves; use the independent R11/R17 reviewer workflow.')
                else: raise ValueError(f'No approved handler for workflow node type {kind}.')
                prior[node_id]=result
                await db.execute("UPDATE r16_node_runs SET status='completed',result_json=?,finished_at=CURRENT_TIMESTAMP WHERE run_id=? AND node_id=?",(json.dumps(result,ensure_ascii=True),run_id,node_id))
        except Exception as exc:
            await db.execute("UPDATE r16_node_runs SET status='failed',error=?,finished_at=CURRENT_TIMESTAMP WHERE run_id=? AND node_id=?",(type(exc).__name__,run_id,node_id))
            retry_limit=int(node.get('retries',0))
            transient=not isinstance(exc,PermissionError) and isinstance(exc,(asyncio.TimeoutError,TimeoutError,OSError,ConnectionError))
            if transient and previous_attempt>=retry_limit: raise WorkflowNodeRetryExhausted(f'Node {node_id} exhausted its configured retry allowance.') from exc
            raise
    await ctx.checkpoint('All workflow nodes completed',95)
    await db.execute("UPDATE r16_runs SET status='completed',result_json=?,finished_at=CURRENT_TIMESTAMP WHERE id=?",(json.dumps(prior,ensure_ascii=True),run_id))
    await db.audit('r17.8.workflow.completed',json.dumps({'run_id':run_id,'job_id':ctx.job_id,'project_id':row['project_id'],'nodes':len(prior)}))
    workflow_event={'run_id':run_id,'job_id':ctx.job_id,'workflow_id':workflow_id,'status':'completed'}
    workflow_blob=json.dumps(workflow_event,separators=(',',':'))
    await db.execute('INSERT INTO r178_webhook_outbox(project_id,event_type,payload_json,payload_sha256) VALUES(?,?,?,?)',(row['project_id'],'workflow.completed',workflow_blob,hashlib.sha256(workflow_blob.encode()).hexdigest()))
    return {'workflow_id':workflow_id,'run_id':run_id,'node_results':prior,'workflow_execution_mode':'r17.2_approval_gated_unified_engine','report_publication':'separate_approval_required'}

@register('r16.readonly_workflow')
async def r16_readonly_workflow(payload,row,ctx):
    workflow_id=payload.get('workflow_id')
    if not isinstance(workflow_id,int): raise ValueError('R16 workflow_id is required.')
    wf=await db.rows('SELECT * FROM r16_workflows WHERE id=? AND project_id=? AND enabled=1',(workflow_id,row['project_id']))
    if not wf: raise PermissionError('Enabled workflow not found in this project.')
    definition=json.loads(wf[0]['definition_json'])
    if any(n.get('type') not in ('discovery','inventory','vulnerability_assessment','evidence_collection') for n in definition.get('nodes',[])):
        raise PermissionError('Unified R16 workflow adapter supports read-only inventory/evidence nodes only; validation, approval and reporting checkpoints remain separate.')
    from .main import r16_node_handler
    nodes={n['id']:n for n in definition['nodes']}; prior={}
    for index,node_id in enumerate(definition['order']):
        await ctx.checkpoint(f'Executing read-only workflow node {node_id}',5+index/max(1,len(definition['order']))*85)
        node=nodes[node_id]
        result=await r16_node_handler(row['project_id'],node,prior)
        if result.get('status')=='approval_required': raise PermissionError('Workflow requested a separate human approval checkpoint.')
        prior[node_id]=result
    await ctx.checkpoint('Read-only workflow completed',95)
    return {'workflow_id':workflow_id,'node_results':prior,'workflow_execution_mode':'unified_engine_read_only_nodes'}

@register('r17.plugin_execute')
async def r178_plugin_execute(payload,row,ctx):
    from . import automation_r178 as sdk
    plugin_id=payload.get('plugin_id'); capability=payload.get('capability'); input_data=payload.get('input',{})
    if not isinstance(plugin_id,str) or not isinstance(capability,str) or not isinstance(input_data,dict): raise ValueError('Plugin ID, capability and object input are required.')
    plugin=await db.rows("SELECT * FROM r16_plugins WHERE plugin_id=? AND status='trusted'",(plugin_id,))
    if not plugin or await db.rows('SELECT plugin_id FROM r178_plugin_revocations WHERE plugin_id=?',(plugin_id,)):
        raise PermissionError('Plugin is disabled or revoked.')
    grant=await db.rows("SELECT * FROM r178_plugin_grants WHERE plugin_id=? AND project_id=? AND revoked_at IS NULL AND expires_at>CURRENT_TIMESTAMP ORDER BY id DESC LIMIT 1",(plugin_id,row['project_id']))
    if not grant: raise PermissionError('An explicit, current project capability grant is required.')
    manifest=json.loads(plugin[0]['manifest_json']); sdk.validate_plugin_manifest(manifest)
    granted_caps=set(json.loads(grant[0]['capabilities_json'])); granted_perms=set(json.loads(grant[0]['permissions_json']))
    if capability not in granted_caps or capability not in manifest['capabilities'] or not set(manifest['permissions'])<=granted_perms:
        raise PermissionError('Requested plugin capability or permission was not explicitly granted.')
    # Bounded object-schema validation: reject undeclared fields; never expose host APIs.
    schema=manifest['input_schema']
    try: sdk.validate_object_instance(input_data,schema)
    except ValueError as exc: raise ValueError(str(exc))
    from .config import DATA_DIR
    root=DATA_DIR/'plugins'/plugin_id/manifest['version']
    await ctx.checkpoint('Launching plugin in restricted OS sandbox',20)
    result=await sdk.run_plugin_sandbox(str(root),manifest['entrypoint'],{'project_id':row['project_id'],'capability':capability,'permissions':sorted(granted_perms),'input':input_data},timeout=30,memory_mb=256,cpu_seconds=20)
    if result.get('status')=='completed':
        out=result.get('output',{}); out_schema=manifest['output_schema']
        try: sdk.validate_object_instance(out,out_schema)
        except ValueError as exc: raise ValueError(f'Plugin output violates its declared output schema: {exc}')
    approval=await db.rows('SELECT decision_by FROM r17_job_approvals WHERE id=?',(row['approval_id'],)) if row.get('approval_id') else []
    reviewer_id=approval[0]['decision_by'] if approval else None
    await db.execute('INSERT INTO r178_plugin_audit(plugin_id,action,actor_id,details_json) VALUES(?,?,?,?)',(plugin_id,'execution_'+result.get('status','unknown'),reviewer_id or row['owner_user_id'],json.dumps({'job_id':ctx.job_id,'project_id':row['project_id'],'capability':capability,'sandboxed':True,'submitted_by':row['owner_user_id'],'reviewer_id':reviewer_id})))
    if result.get('status')!='completed': raise RuntimeError(f"Plugin sandbox did not complete: {result.get('status','unknown')}; no host fallback was attempted.")
    await ctx.checkpoint('Plugin result captured as untrusted data',95)
    return {'plugin_id':plugin_id,'version':manifest['version'],'capability':capability,'result':result,'result_trust':'untrusted_plugin_output','host_execution':False}

@register('r17.active_web_baseline')
async def r17_active_web_baseline(payload, row, ctx):
    """Bounded read-only web/API discovery against one exact authorized asset."""
    if row.get('asset_id') is None:
        raise ValueError('R17.16 active web validation requires one exact authorized web asset.')
    from . import active_validation_r1716 as active

    async def validate_acceptance():
        asset_rows = await db.rows('SELECT * FROM assets WHERE id=?', (row['asset_id'],))
        if not asset_rows or asset_rows[0]['asset_type'] not in ('web','website','api','domain','subdomain','host'):
            raise ValueError('R17.16 web validation supports only a registered web/domain/host asset.')
        project_rows = await db.rows('SELECT authorization_document_id,scope,exclusions FROM assessment_projects WHERE id=?', (row['project_id'],))
        if not project_rows:
            raise PermissionError('Project no longer exists.')
        doc_rows = await db.rows('SELECT sha256,status,valid_until FROM authorization_documents WHERE id=?', (project_rows[0]['authorization_document_id'],))
        if not doc_rows or doc_rows[0]['status'] != 'approved':
            raise PermissionError('Authorization is no longer approved.')
        from .main import _date_not_expired
        if not _date_not_expired(doc_rows[0]['valid_until']):
            raise PermissionError('Authorization has expired.')
        in_scope = await db.rows("SELECT a.id FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? AND pa.relationship='in_scope' AND a.scope_status='authorized' ORDER BY a.id", (row['project_id'],))
        scheme = str(payload.get('scheme', 'https'))
        digest = active.acceptance_digest(row['project_id'], doc_rows[0]['sha256'], project_rows[0]['scope'],
                                          [x['id'] for x in in_scope], scheme, project_rows[0]['exclusions'])
        if not payload.get('_acceptance_digest') or not __import__('hmac').compare_digest(str(payload['_acceptance_digest']), digest):
            raise PermissionError('The explicit user acceptance no longer matches the current authorization, scope, exclusions, protocol and asset inventory.')
        accepted = await db.rows("SELECT id FROM audit WHERE event='r17.16.user_acceptance' AND detail LIKE ? AND detail LIKE ? LIMIT 1",
                                 (f'%user_id={row["owner_user_id"]}%', f'%digest={digest}%'))
        if not accepted:
            raise PermissionError('No immutable R17.16 user acceptance record exists for this operator and scope.')
        asset = asset_rows[0]
        return asset, active.base_url_for_asset(asset['identifier'], scheme)

    asset, base_url = await validate_acceptance()
    from .main import r7_http_fetch
    requests, observations, cors_observations, discovery_resources = [], [], [], []

    # Root HTTP baseline.
    await ctx.checkpoint('Revalidating authorization before root HTTP observation', 5)
    asset, base_url = await validate_acceptance()
    root = await r7_http_fetch(row['project_id'], asset, base_url, 'GET', {}, '', allow_loopback_test=False)
    requests.append({'method': 'GET', 'url': root['url'], 'status_code': root['status_code']})
    root_result = active.evaluate_http_observation(root)
    observations.extend(root_result['observations'])

    # Read-only CORS preflight using a reserved origin which is not a real site.
    await ctx.checkpoint('Revalidating authorization before CORS preflight observation', 20)
    asset, base_url = await validate_acceptance()
    cors = await r7_http_fetch(row['project_id'], asset, base_url, 'OPTIONS', {
        'Origin': active.CORS_PROBE_ORIGIN,
        'Access-Control-Request-Method': 'GET',
        'Access-Control-Request-Headers': 'content-type',
    }, '', allow_loopback_test=False)
    requests.append({'method': 'OPTIONS', 'url': cors['url'], 'status_code': cors['status_code']})
    cors_observations.extend(active.evaluate_cors_observation(cors))

    # Fixed public metadata/API-description paths only; redirect destinations are never followed.
    total_paths = len(active.SAFE_DISCOVERY_PATHS)
    for index, path in enumerate(active.SAFE_DISCOVERY_PATHS):
        await ctx.checkpoint(f'Revalidating scope before read-only discovery probe {index + 1}/{total_paths}', 30 + int(index * 55 / total_paths))
        asset, base_url = await validate_acceptance()
        probe_url = active.url_for_probe(base_url, path)
        response = await r7_http_fetch(row['project_id'], asset, probe_url, 'GET', {'Accept': 'application/json,text/plain,*/*'}, '', allow_loopback_test=False)
        requests.append({'method': 'GET', 'url': response['url'], 'status_code': response['status_code']})
        discovery_resources.append(active.evaluate_discovery_probe(path, response))

    result = {'http_status': root_result['http_status'], 'duration_ms': root_result['duration_ms'],
              'observations': observations, 'observation_count': len(observations),
              'cors_observations': cors_observations, 'discovery_resources': discovery_resources,
              'confirmed_exploits': 0, 'assessment': 'active_read_only_web_api_discovery',
              'verification': 'Read-only HTTP and OPTIONS probes only. No authentication, exploit payload, mutation, or data extraction was attempted. Resource discovery and CORS signals are not proof of compromise.'}
    await ctx.checkpoint('Read-only web/API discovery completed; evidence retained in HTTP history', 100)
    return {'asset_id': row['asset_id'], 'target': asset['identifier'], 'requests': requests,
            'result': result, 'disclosure_draft': active.disclosure_summary(asset['identifier'], result),
            'execution_limits': {'requests': len(requests), 'max_requests': 2 + len(active.SAFE_DISCOVERY_PATHS),
                                 'redirects_followed': 0, 'methods': ['GET', 'OPTIONS'],
                                 'mutating_methods': False, 'exploit_payloads': False,
                                 'authentication_attempts': False, 'data_extraction': False}}



@register('r17.autonomous_infrastructure_assessment')
async def r17_autonomous_infrastructure_assessment(payload, row, ctx):
    """R17.18 fixed multi-infrastructure assessment coordinator.

    Calls only existing typed read-only adapters. One job is bound to one exact
    registered asset and retains the R17.2 independent reviewer approval.
    """
    from . import autonomous_assessment_r1717 as planmod
    import hmac, json, socket, shutil, platform

    async def revalidate():
        projects = await db.rows('SELECT authorization_document_id,scope,exclusions FROM assessment_projects WHERE id=?', (row['project_id'],))
        if not projects:
            raise PermissionError('Assessment project no longer exists.')
        project = projects[0]
        docs = await db.rows('SELECT sha256,status,valid_until FROM authorization_documents WHERE id=?', (project['authorization_document_id'],))
        if not docs or docs[0]['status'] != 'approved':
            raise PermissionError('Authorization is no longer approved.')
        from .main import _date_not_expired
        if not _date_not_expired(docs[0]['valid_until']):
            raise PermissionError('Authorization has expired.')
        assets = await db.rows("SELECT a.id,a.asset_type,a.identifier,a.attributes FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? AND pa.relationship='in_scope' AND a.scope_status='authorized' ORDER BY a.id", (row['project_id'],))
        current = next((a for a in assets if int(a['id']) == int(row['asset_id'] or 0)), None)
        if not current:
            raise PermissionError('The exact asset is no longer registered as authorized and in-scope.')
        digest = planmod.acceptance_digest(row['project_id'], docs[0]['sha256'], project['scope'], assets, project['exclusions'])
        if not payload.get('_acceptance_digest') or not hmac.compare_digest(str(payload['_acceptance_digest']), digest):
            raise PermissionError('R17.19 acceptance no longer matches authorization, scope, exclusions or the full asset inventory.')
        accepted = await db.rows("SELECT id FROM audit WHERE event='r17.19.user_acceptance' AND detail LIKE ? AND detail LIKE ? LIMIT 1",
                                 (f'%user_id={row["owner_user_id"]}%', f'%digest={digest}%'))
        if not accepted:
            raise PermissionError('No immutable R17.19 user acceptance record exists for this operator.')
        return current, project, docs[0], assets

    asset, project, doc, all_assets = await revalidate()
    kind = asset['asset_type']
    results = []

    async def run_step(label, adapter_id, args=None):
        await ctx.checkpoint(f'Revalidating scope before {label}', min(94, 5 + len(results) * 12))
        await revalidate()
        adapter = ADAPTERS.get(adapter_id)
        if not adapter:
            results.append({'module': label, 'status': 'unavailable', 'reason': 'Registered adapter is unavailable.'})
            return None
        value = await adapter(args or {}, row, ctx)
        results.append({'module': label, 'status': 'completed', 'result': value})
        return value

    # Existing project evidence is correlated automatically for every asset job.
    await run_step('project_asset_inventory', 'r5.asset_inventory')
    await run_step('existing_vulnerability_findings', 'r6.finding_inventory')
    await run_step('existing_infrastructure_observations', 'r8.service_inventory')

    tcp_result = None
    web_baseline_result = None
    network_kinds = {'host','ipv4','ipv6','domain','subdomain','network_device','iot_device','web','website','api'}
    if kind in network_kinds:
        if kind in {'host','domain','subdomain'}:
            await run_step('dns_resolution', 'r8.dns_assessment')
        tcp_supported = kind in {'host','ipv4','ipv6','domain','subdomain','network_device','iot_device'}
        if tcp_supported:
            tcp_result = await run_step('bounded_tcp_service_observation', 'r8.tcp_assessment', {'ports': list(planmod.TCP_PORTS)})
        open_ports = {int(x.get('port')) for x in (tcp_result or {}).get('observations', [])
                      if x.get('state') in ('open','open_tls_error') and isinstance(x.get('port'), int)}
        if 443 in open_ports and kind in {'host','ipv4','ipv6','domain','subdomain','network_device'}:
            await run_step('tls_certificate_chain_verification', 'r8.tls_assessment', {'port': 443})
        if kind in {'ipv4','ipv6','network_device'}:
            await run_step('bounded_udp_metadata_observation', 'r8.udp_assessment', {'ports': list(planmod.UDP_PORTS)})
        if kind == 'host':
            local_names = {socket.gethostname().casefold(), socket.getfqdn().casefold()}
            if asset['identifier'].casefold() in local_names:
                await ctx.checkpoint('Revalidating scope before local operating-system posture audit', min(94, 5 + len(results) * 12))
                await revalidate()
                try:
                    from .main import r8_linux_host_audit
                    host_audit = await r8_linux_host_audit(row['project_id'], int(row['asset_id']))
                    inventory = host_audit.get('inventory') if isinstance(host_audit, dict) else None
                    if isinstance(inventory, dict):
                        for private_key in ('administrators', 'local_users', 'shares'):
                            if private_key in inventory:
                                value = inventory[private_key]
                                inventory[private_key] = {'count': len(value) if isinstance(value, list) else (1 if value else 0), 'details_redacted': True}
                    results.append({'module':'local_os_posture_audit', 'status':'completed', 'result':host_audit})
                except Exception as exc:
                    results.append({'module':'local_os_posture_audit', 'status':'unavailable', 'reason':type(exc).__name__})
                runtime = 'docker' if shutil.which('docker') else ('podman' if shutil.which('podman') else None)
                if runtime:
                    await run_step('local_container_runtime_inventory', 'r8.container_inventory', {'runtime': runtime})
                else:
                    results.append({'module':'container_inventory','status':'unavailable','reason':'Neither Docker nor Podman CLI is installed.'})
            else:
                results.append({'module':'container_inventory','status':'skipped','reason':'Container inventory is local-only and the registered hostname does not exactly match this machine.'})
        web_candidate = kind in {'web','website','api'} or (kind in {'host','domain','subdomain'} and bool(open_ports.intersection({80,443,8080,8443})))
        if web_candidate:
            # R17.16 web acceptance is derived from the same accepted inventory/profile.
            from . import active_validation_r1716 as webmod
            web_digest = webmod.acceptance_digest(row['project_id'], doc['sha256'], project['scope'],
                                                  [int(x['id']) for x in all_assets], 'https', project['exclusions'])
            web_baseline_result = await run_step('active_readonly_web_api_discovery', 'r17.active_web_baseline',
                           {'scheme': 'https', '_acceptance_digest': web_digest})
        await run_step('existing_web_assessment_records', 'r7.web_inventory')

    elif kind == 'cloud_resource':
        attrs = asset.get('attributes')
        try: attrs = json.loads(attrs) if isinstance(attrs, str) else (attrs or {})
        except Exception: attrs = {}
        provider = attrs.get('provider') if isinstance(attrs, dict) else None
        scope = attrs.get('account_id') or attrs.get('tenant_id') or attrs.get('project_id') or asset['identifier'] if isinstance(attrs, dict) else asset['identifier']
        if provider in {'aws_ec2','azure_vms','gcp_compute'}:
            await run_step('read_only_cloud_resource_inventory', 'r8.cloud_inventory', {'provider': provider, 'scope': scope})
        else:
            results.append({'module':'cloud_inventory','status':'skipped','reason':'No explicit supported provider and exact account/project scope are registered in asset attributes.'})
        context = attrs.get('kubernetes_context') if isinstance(attrs, dict) else None
        if context and context == asset['identifier']:
            await run_step('read_only_kubernetes_inventory', 'r8.kubernetes_inventory', {'context': context})
        else:
            results.append({'module':'kubernetes_inventory','status':'skipped','reason':'No exact matching Kubernetes context was explicitly registered.'})

    elif kind == 'database':
        await run_step('database_profile_service_and_findings_correlation', 'r17.18.database_evidence_snapshot')
        results.append({'module':'live_database_configuration_audit','status':'permission_gated','reason':'Database login/configuration testing requires a separately approved least-privilege connection workflow; this run performs no login.'})

    elif kind in {'identity_domain','cloud_tenant','cloud_account','cloud_project','windows_host'}:
        if kind == 'windows_host':
            local_names={socket.gethostname().casefold(),socket.getfqdn().casefold()}
            if asset['identifier'].casefold() in local_names:
                await ctx.checkpoint('Revalidating scope before local Windows/Linux host posture audit', min(94, 5 + len(results) * 12))
                await revalidate()
                try:
                    from .main import r8_linux_host_audit
                    host_audit=await r8_linux_host_audit(row['project_id'],int(row['asset_id']))
                    results.append({'module':'local_host_posture_audit','status':'completed','result':host_audit})
                except Exception as exc:
                    results.append({'module':'local_host_posture_audit','status':'unavailable','reason':type(exc).__name__})
            else:
                results.append({'module':'local_host_posture_audit','status':'skipped','reason':'Local host audit requires exact hostname match with this SENTINEL machine.'})
        await run_step('identity_directory_evidence_correlation','r17.18.identity_evidence_snapshot')
        results.append({'module':'live_identity_connector_read','status':'permission_gated','reason':'Live directory/cloud reads require a separately approved provider permission and exact operator confirmation.'})

    elif kind == 'container':
        attrs=asset.get('attributes')
        try: attrs=json.loads(attrs) if isinstance(attrs,str) else (attrs or {})
        except Exception: attrs={}
        local_names={socket.gethostname().casefold(),socket.getfqdn().casefold()}
        parent=attrs.get('host') or attrs.get('hostname') if isinstance(attrs,dict) else None
        runtime=attrs.get('runtime') if isinstance(attrs,dict) else None
        if parent and str(parent).casefold() in local_names and runtime in {'docker','podman'}:
            await run_step('local_container_runtime_inventory','r8.container_inventory',{'runtime':runtime})
        else:
            results.append({'module':'container_inventory','status':'skipped','reason':'Container runtime inventory is local-only and requires exact host and runtime metadata.'})
        results.append({'module':'container_image_vulnerability_analysis','status':'not_implemented','reason':'Image CVE analysis is not claimed by this milestone.'})

    elif kind in {'wifi','bluetooth'}:
        await run_step('approved_wireless_inventory_snapshot', 'r9.wireless_inventory')
        results.append({'module':'live_radio_operations','status':'not_enabled','reason':'No pairing, connection, capture, deauthentication or radio transmission is initiated by this coordinator.'})

    else:
        results.append({'module':'asset_specific_assessment','status':'skipped','reason':f'No active profile is registered for asset type {kind}; existing project evidence snapshots were still collected.'})

    # R17.20: analyze only structured, explicitly registered artifact evidence.
    # Never open arbitrary paths, execute supplied commands, or contact providers here.
    await ctx.checkpoint('Revalidating scope before registered artifact posture analysis', 96)
    asset, project, doc, all_assets = await revalidate()
    try:
        from .posture_artifacts_r1720 import analyze_registered_artifacts
        artifact_result = analyze_registered_artifacts(asset.get('attributes') or '{}')
        # R17.21: verify signed SBOM/advisory snapshots only when an explicit
        # operator-configured Ed25519 trust anchor is attached to the asset.
        attrs = asset.get('attributes') or '{}'
        if isinstance(attrs, str): attrs = json.loads(attrs or '{}')
        if isinstance(attrs, dict):
            from .trusted_artifacts_r1721 import match_advisories, validate_sbom, analyze_readonly_provider_snapshot
            trust = attrs.get('artifact_trust') if isinstance(attrs.get('artifact_trust'), dict) else {}
            sbom = attrs.get('sbom')
            if isinstance(sbom, dict) and trust.get('sbom_signature') and trust.get('sbom_public_key'):
                artifact_result['sbom_provenance'] = validate_sbom(sbom, trust['sbom_signature'], trust['sbom_public_key'])
            feed = attrs.get('vulnerability_advisory_snapshot')
            if isinstance(sbom, dict) and isinstance(feed, dict) and trust.get('advisory_signature') and trust.get('advisory_public_key'):
                artifact_result['advisory_matching'] = match_advisories(sbom, feed, trust['advisory_signature'], trust['advisory_public_key'])
            provider = attrs.get('cloud_iam_snapshot')
            if isinstance(provider, dict):
                expected_provider = str(attrs.get('cloud_provider') or '')
                expected_account = str(attrs.get('cloud_account_id') or '')
                artifact_result['cloud_iam_snapshot'] = analyze_readonly_provider_snapshot(provider, expected_provider, expected_account)
            image_sbom = attrs.get('container_image_sbom')
            if isinstance(image_sbom, dict):
                if trust.get('image_sbom_signature') and trust.get('image_sbom_public_key'):
                    artifact_result['container_image_sbom_provenance'] = validate_sbom(image_sbom, trust['image_sbom_signature'], trust['image_sbom_public_key'])
                else:
                    artifact_result['container_image_sbom_provenance'] = {'status':'untrusted_artifact','reason':'Detached Ed25519 signature and configured trust anchor are required.'}
        results.append({'module':'registered_sbom_iam_database_posture_artifacts',
                        'status':'completed' if artifact_result['status']=='artifact_posture_analyzed' else 'skipped',
                        'result':artifact_result})
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        results.append({'module':'registered_sbom_iam_database_posture_artifacts',
                        'status':'invalid_evidence', 'reason':type(exc).__name__})

    await run_step('controlled_candidate_evidence_validation', 'r17.19.evidence_validation',
                   {'web_baseline': web_baseline_result})
    # R17.23: build an evidence-led offensive assessment plan for this exact
    # registered asset. This is research/planning only; active tests remain
    # separate reviewer-approved adapters with their own scope checkpoints.
    await run_step('offensive_research_attack_path_and_safe_validation_plan',
                   'r17.23.offensive_assessment')
    await ctx.checkpoint('Autonomous per-asset assessment completed; compiling coverage', 100)
    completed = sum(1 for x in results if x['status'] == 'completed')
    skipped = sum(1 for x in results if x['status'] in ('skipped','unavailable','not_enabled'))
    return {'milestone':'R17.25 DEV1','asset_id':row['asset_id'],'target':asset['identifier'],'asset_type':kind,
            'profile':planmod.PROFILE_ID,'modules':results,'modules_completed':completed,'modules_skipped_or_unavailable':skipped,
            'confirmed_exploits':0,'confirmed_vulnerabilities':0,'assessment_status':'completed_with_observations',
            'verification':'Autonomous orchestration plus R17.19 reproducibility assessment of supported evidence signals. Reproduced signals are not confirmed vulnerabilities. No exploit payloads, credential attempts, infrastructure mutation or data extraction are performed.',
            'limitations':['A module marked completed means its adapter ran, not that the asset is vulnerable.','Cloud/Kubernetes inventory requires explicitly registered exact provider/context metadata and a valid local CLI identity.','Wireless is inventory-only in this coordinator.','Source-code, identity-provider, database and directory deep checks require their dedicated registered evidence or connection references and are not inferred from host reachability.']}

@register('r17.23.offensive_assessment')
async def r1723_offensive_assessment(payload, row, ctx):
    """Generate exact-asset research, attack-path hypotheses and safe test plans."""
    asset_id = row.get('asset_id')
    project_id = int(row['project_id'])
    if not isinstance(asset_id, int):
        raise ValueError('R17.23 requires one exact registered asset.')
    await ctx.checkpoint('Loading exact-asset offensive assessment evidence', 30)
    assets = await db.rows('SELECT id,asset_type,identifier,attributes FROM assets WHERE id=?', (asset_id,))
    if not assets:
        raise PermissionError('The exact registered asset no longer exists.')
    findings = await db.rows('SELECT id,check_id,title,severity,confidence,status FROM r7_findings WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 500', (project_id, asset_id))
    findings += await db.rows('SELECT id,check_id,title,severity,confidence,status FROM r10_identity_findings WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 500', (project_id, asset_id))
    findings += await db.rows("SELECT id,title AS check_id,title,severity,'medium' AS confidence,status FROM r6_findings WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 500", (project_id, asset_id))
    services = await db.rows('SELECT port,protocol,service_name,state FROM r8_services WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 256', (project_id, asset_id))
    identity_edges = await db.rows('SELECT source_type,source_id,relation,target_type,target_id,provider FROM r10_identity_edges WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 1000', (project_id, asset_id))
    await ctx.checkpoint('Generating bounded research and attack-path hypotheses', 75)
    from .offensive_assessment_r1723 import build_safe_test_plan, build_assessment_report
    asset = assets[0]
    result = build_safe_test_plan(asset_id=asset_id, asset_type=asset['asset_type'],
                                  identifier=asset['identifier'], findings=findings, services=services, identity_edges=identity_edges)
    # Reuse only the R17.21 signed offline advisory snapshot; never trust an
    # unsigned feed or retrieve remote exploit material in this stage.
    try:
        attrs = asset.get('attributes') or '{}'
        if isinstance(attrs, str): attrs = json.loads(attrs or '{}')
        if isinstance(attrs, dict):
            feed = attrs.get('vulnerability_advisory_snapshot')
            sbom = attrs.get('sbom')
            trust = attrs.get('artifact_trust') if isinstance(attrs.get('artifact_trust'), dict) else {}
            if isinstance(feed, dict) and isinstance(sbom, dict) and trust.get('advisory_signature') and trust.get('advisory_public_key'):
                from .trusted_artifacts_r1721 import match_advisories
                matched = match_advisories(sbom, feed, trust['advisory_signature'], trust['advisory_public_key'])
                from .offensive_assessment_r1723 import research_candidates
                result['research_candidates'].extend(research_candidates(findings=[], advisory_matches=matched.get('matches', [])))
                result['coverage']['component_advisories'] = len(matched.get('matches', []))
                result['signed_advisory_snapshot'] = {'status':matched.get('status'), 'feed_id':matched.get('feed_id'),
                                                      'feed_provenance':matched.get('feed_provenance'),
                                                      'candidate_matches':len(matched.get('matches', [])),
                                                      'confirmed_vulnerabilities':0}
    except (ValueError, TypeError, json.JSONDecodeError) as exc:
        result['signed_advisory_snapshot'] = {'status':'invalid_or_unavailable', 'reason':type(exc).__name__}
    # R17.25: consume only explicitly registered Azure/GCP policy snapshots and
    # isolated-lab synthetic authorization observations. These are evidence
    # evaluators, not live provider calls or authenticated application tests.
    if isinstance(attrs, dict):
        for attr_name, adapter_name, result_name in (
            ('azure_iam_effective_snapshot', r1725_azure_iam_snapshot_evaluator, 'azure_iam_snapshot_evaluation'),
            ('gcp_iam_hierarchy_snapshot', r1725_gcp_iam_hierarchy_snapshot_evaluator, 'gcp_iam_hierarchy_evaluation'),
        ):
            if isinstance(attrs.get(attr_name), dict):
                try:
                    result[result_name] = await adapter_name({}, row, ctx)
                except (ValueError, TypeError, PermissionError, json.JSONDecodeError) as exc:
                    result[result_name] = {'status':'invalid_or_unavailable', 'reason':type(exc).__name__, 'provider_api_calls':0}
        if attrs.get('isolated_lab') is True and attrs.get('environment') == 'isolated_lab' and isinstance(attrs.get('canary_authorization_matrix'), dict):
            try:
                result['two_principal_canary_matrix'] = await r1725_two_principal_canary_matrix({}, row, ctx)
            except (ValueError, TypeError, PermissionError, json.JSONDecodeError) as exc:
                result['two_principal_canary_matrix'] = {'status':'invalid_or_unavailable', 'reason':type(exc).__name__, 'live_authentication_performed':False}
    result['scope_revalidation_required_before_execution'] = True
    result['independent_reviewer_approval_required'] = True
    result_snapshot = json.loads(json.dumps(result, ensure_ascii=False, default=str))
    result['report_preview'] = build_assessment_report(project_id=project_id, asset_reports=[result_snapshot])
    # R17.24: a registered isolated-lab asset may receive bounded GET-only
    # header/CORS checks. Non-lab assets never enter the active validator.
    if isinstance(attrs, dict) and attrs.get('isolated_lab') is True and attrs.get('environment') == 'isolated_lab':
        result['isolated_lab_validation'] = await r1724_loopback_web_validator({}, row, ctx)
        if isinstance(attrs.get('lab_two_principal_http'), dict):
            result['authenticated_two_principal_lab_http'] = await r1727_two_principal_authenticated_lab_http({}, row, ctx)
    # Persist a project report as an R15 draft, idempotently. It is not approved
    # or published; the separate independent reviewer workflow remains intact.
    result['persisted_report_draft'] = await r1724_report_draft({'title':f'SENTINEL R17.25 Assessment — Project {project_id}','report_type':'combined'}, row, ctx)
    await ctx.checkpoint('Offensive assessment plan and review-only report draft generated; no exploit was executed', 100)
    return result


@register('r17.19.evidence_validation')
async def r1719_evidence_validation(payload, row, ctx):
    """Correlate fresh safe observations to candidates for one exact asset."""
    asset_id = row.get('asset_id')
    if not isinstance(asset_id, int):
        raise ValueError('R17.19 evidence validation requires one exact registered asset.')
    await ctx.checkpoint('Loading exact-asset validation candidates', 25)
    asset = await db.rows('SELECT id FROM assets WHERE id=?', (asset_id,))
    if not asset:
        raise PermissionError('The exact registered asset no longer exists.')
    project_id = int(row['project_id'])
    web_findings = await db.rows('SELECT id,check_id,title,severity,confidence,status FROM r7_findings WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 500', (project_id, asset_id))
    identity_findings = await db.rows('SELECT id,check_id,title,severity,confidence,status,subject FROM r10_identity_findings WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 500', (project_id, asset_id))
    infra = await db.rows('SELECT id,check_id,severity,status,title FROM r8_observations WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 500', (project_id, asset_id))
    services = await db.rows('SELECT id,port,protocol,service_name,state FROM r8_services WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 500', (project_id, asset_id))
    general = await db.rows('SELECT id,title,severity,status,service FROM r6_findings WHERE project_id=? AND asset_id=? ORDER BY id DESC LIMIT 500', (project_id, asset_id))
    await ctx.checkpoint('Reproducing supported signals against fresh read-only evidence', 70)
    from .vulnerability_validation_r1719 import validate_evidence
    result = validate_evidence(asset_id=asset_id, web_baseline=payload.get('web_baseline'),
                               web_findings=web_findings, identity_findings=identity_findings,
                               infrastructure_observations=infra, services=services,
                               general_findings=general)
    await ctx.checkpoint('Evidence integrity hashes calculated; no finding status changed', 100)
    return result


@register('r17.24.loopback_web_validator')
async def r1724_loopback_web_validator(payload, row, ctx):
    """Safe active GET-only web checks against a registered loopback lab asset."""
    import json
    from urllib.parse import urlsplit
    asset_id = row.get('asset_id')
    if not isinstance(asset_id, int):
        raise ValueError('R17.24 lab validation requires one exact registered asset.')
    assets = await db.rows('SELECT id,identifier,attributes FROM assets WHERE id=?', (asset_id,))
    if not assets:
        raise PermissionError('Registered lab asset no longer exists.')
    attrs = assets[0].get('attributes') or '{}'
    if isinstance(attrs, str): attrs = json.loads(attrs or '{}')
    if not isinstance(attrs, dict) or attrs.get('environment') != 'isolated_lab' or attrs.get('isolated_lab') is not True:
        raise PermissionError('The registered asset must be explicitly marked isolated_lab by an operator.')
    url = str(attrs.get('lab_probe_url') or '')
    if not url or payload.get('url') not in (None, url):
        raise PermissionError('Probe URL must be the exact URL registered on the approved lab asset.')
    parsed = urlsplit(url)
    registered = str(assets[0]['identifier']).strip().strip('[]').casefold()
    host = (parsed.hostname or '').strip('[]').casefold()
    if host != registered:
        raise PermissionError('Loopback probe host must exactly match the registered asset identifier.')
    await ctx.checkpoint('Revalidating exact asset authorization before isolated-lab GET probes', 25)
    from .security_integrations_r1724 import validate_loopback_web
    result = await validate_loopback_web(url=url, asset_id=asset_id, environment='isolated_lab')
    await ctx.checkpoint('Loopback web validation completed; no credentials or payloads sent', 95)
    return result


@register('r17.27.two_principal_authenticated_lab_http')
async def r1727_two_principal_authenticated_lab_http(payload, row, ctx):
    """Run fixed GET-only own/cross-canary checks for one registered loopback lab."""
    import json
    asset_id = row.get('asset_id')
    if not isinstance(asset_id, int):
        raise ValueError('R17.27 requires one exact registered asset.')
    assets = await db.rows('SELECT id,identifier,attributes FROM assets WHERE id=?', (asset_id,))
    if not assets:
        raise PermissionError('The exact registered lab asset no longer exists.')
    attrs = assets[0].get('attributes') or '{}'
    if isinstance(attrs, str): attrs = json.loads(attrs or '{}')
    config = attrs.get('lab_two_principal_http') if isinstance(attrs, dict) else None
    if not isinstance(config, dict) or attrs.get('isolated_lab') is not True or attrs.get('environment') != 'isolated_lab':
        raise PermissionError('Exact registered isolated-lab two-principal configuration is required.')
    from .security_integrations_r1727 import get_lab_http_runtime, run_two_principal_lab_http_check
    runtime = get_lab_http_runtime()
    if runtime is None:
        return {'status':'not_configured', 'reason':'Deployment must inject independently tested synthetic-user auth and HTTP transport callbacks.',
                'requests_sent':0, 'credentials_persisted':False}
    await ctx.checkpoint('Revalidating exact lab authorization before synthetic-user checks', 25)
    result = await run_two_principal_lab_http_check(environment='isolated_lab', isolated_lab=True,
        registered_identifier=str(assets[0]['identifier']),
        registered_origin=str(config.get('origin') or ''),
        principal_a=str(config.get('principal_a') or ''), principal_b=str(config.get('principal_b') or ''),
        canary_a=str(config.get('canary_a') or ''), canary_b=str(config.get('canary_b') or ''),
        auth_resolver=runtime['auth_resolver'], requester=runtime['requester'])
    await ctx.checkpoint('Synthetic-user canary authorization matrix completed', 95)
    return result


@register('r17.24.report_draft')
async def r1724_report_draft(payload, row, ctx):
    """Persist a report preview as an R15 draft; never approve or publish it."""
    project_id = int(row['project_id'])
    owner_id = int(row['owner_user_id'])
    job_ref = str(row.get('id') or 'job-unknown')[:64]
    title = (str(payload.get('title') or f'SENTINEL R17.24 Assessment — Project {project_id}') + f' — Job {job_ref[:12]}')[:180]
    report_type = payload.get('report_type', 'combined')
    if report_type not in ('executive', 'technical', 'combined'):
        raise ValueError('Unsupported R15 report type.')
    membership = await db.rows("SELECT role FROM r15_project_members WHERE project_id=? AND user_id=?", (project_id, owner_id))
    if not membership or membership[0]['role'] not in ('owner','operator','reviewer'):
        raise PermissionError('Job owner lacks report-draft permission in this project.')
    await ctx.checkpoint('Revalidating authorization before creating an R15 report draft', 30)
    from .main import r15_report_data
    from .reporting_r15 import build_html
    report = await r15_report_data(project_id, title, report_type)
    report['milestone'] = 'R17.24 DEV1'
    report['execution_job_id'] = job_ref
    report['publication_status'] = 'draft_requires_independent_human_review'
    report['confirmed_exploits'] = 0
    report['confirmed_vulnerabilities'] = sum(1 for f in report.get('findings', []) if str(f.get('status','')).casefold() == 'confirmed')
    blob = json.dumps(report, ensure_ascii=False, sort_keys=True)
    digest = hashlib.sha256(blob.encode()).hexdigest()
    existing = await db.rows("SELECT id FROM r15_reports WHERE project_id=? AND title=? AND created_by=? AND status='draft' ORDER BY id DESC LIMIT 1", (project_id, title, owner_id))
    if existing:
        report_id = existing[0]['id']
        created = False
    else:
        report_id = await db.execute('INSERT INTO r15_reports(project_id,title,report_type,content_json,content_html,content_sha256,created_by) VALUES(?,?,?,?,?,?,?)',
                                     (project_id, title, report_type, blob, build_html(report), digest, owner_id))
        created = True
    await ctx.checkpoint('R15 report draft persisted; independent reviewer approval remains required', 95)
    return {'status':'draft','report_id':report_id,'created':created,'sha256':digest,
            'approval_required':True,'published':False,'report_type':report_type}


@register('r17.25.azure_iam_snapshot_evaluator')
async def r1725_azure_iam_snapshot_evaluator(payload, row, ctx):
    """Evaluate a registered Azure RBAC evidence snapshot; no provider API call."""
    import json
    asset_id = row.get('asset_id')
    if not isinstance(asset_id, int): raise ValueError('An exact registered asset is required.')
    assets = await db.rows('SELECT id,attributes FROM assets WHERE id=?', (asset_id,))
    if not assets: raise PermissionError('Registered asset no longer exists.')
    attrs = assets[0].get('attributes') or '{}'
    if isinstance(attrs, str): attrs = json.loads(attrs or '{}')
    snapshot = attrs.get('azure_iam_effective_snapshot') if isinstance(attrs, dict) else None
    if not isinstance(snapshot, dict): raise ValueError('No registered Azure IAM evidence snapshot is available.')
    await ctx.checkpoint('Revalidating authorization before Azure IAM snapshot evaluation', 35)
    from .security_integrations_r1725 import evaluate_azure_effective_snapshot
    result = evaluate_azure_effective_snapshot(**snapshot)
    result['provider_api_calls'] = 0
    result['source'] = 'registered_provider_snapshot'
    await ctx.checkpoint('Azure snapshot evaluated; no provider calls or policy changes', 95)
    return result


@register('r17.25.gcp_iam_hierarchy_snapshot_evaluator')
async def r1725_gcp_iam_hierarchy_snapshot_evaluator(payload, row, ctx):
    """Evaluate registered GCP hierarchy evidence; no provider API call."""
    import json
    asset_id = row.get('asset_id')
    if not isinstance(asset_id, int): raise ValueError('An exact registered asset is required.')
    assets = await db.rows('SELECT id,attributes FROM assets WHERE id=?', (asset_id,))
    if not assets: raise PermissionError('Registered asset no longer exists.')
    attrs = assets[0].get('attributes') or '{}'
    if isinstance(attrs, str): attrs = json.loads(attrs or '{}')
    snapshot = attrs.get('gcp_iam_hierarchy_snapshot') if isinstance(attrs, dict) else None
    if not isinstance(snapshot, dict): raise ValueError('No registered GCP IAM hierarchy snapshot is available.')
    await ctx.checkpoint('Revalidating authorization before GCP IAM hierarchy evaluation', 35)
    from .security_integrations_r1725 import evaluate_gcp_hierarchy_snapshot
    result = evaluate_gcp_hierarchy_snapshot(**snapshot)
    result['provider_api_calls'] = 0
    result['source'] = 'registered_provider_snapshot'
    await ctx.checkpoint('GCP hierarchy snapshot evaluated; no provider calls or policy changes', 95)
    return result


@register('r17.25.two_principal_canary_matrix')
async def r1725_two_principal_canary_matrix(payload, row, ctx):
    """Evaluate registered synthetic object-authorization observations for lab assets."""
    import json
    asset_id = row.get('asset_id')
    if not isinstance(asset_id, int): raise ValueError('An exact registered asset is required.')
    assets = await db.rows('SELECT id,attributes FROM assets WHERE id=?', (asset_id,))
    if not assets: raise PermissionError('Registered asset no longer exists.')
    attrs = assets[0].get('attributes') or '{}'
    if isinstance(attrs, str): attrs = json.loads(attrs or '{}')
    if not isinstance(attrs, dict) or attrs.get('environment') != 'isolated_lab' or attrs.get('isolated_lab') is not True:
        raise PermissionError('Two-principal authorization matrix is restricted to explicitly registered isolated labs.')
    matrix = attrs.get('canary_authorization_matrix')
    if not isinstance(matrix, dict): raise ValueError('No registered synthetic canary matrix is available.')
    await ctx.checkpoint('Revalidating authorization before isolated-lab canary matrix evaluation', 35)
    from .security_integrations_r1725 import evaluate_two_principal_canary_matrix
    result = evaluate_two_principal_canary_matrix(**matrix)
    result['source'] = 'registered_lab_observations'
    result['live_authentication_performed'] = False
    await ctx.checkpoint('Synthetic canary matrix evaluated; no production identities used', 95)
    return result
