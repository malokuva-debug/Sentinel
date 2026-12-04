"""Persisted, bounded asynchronous job queue. Only registered operations enter it."""
from __future__ import annotations
import asyncio, hashlib, json, time, uuid
from . import db
from .config import DATA_DIR
from .tool_registry import BY_ID

MAX_QUEUE=32
MAX_OUTPUT=1024*1024

class JobEngine:
    def __init__(self):
        self.queue=asyncio.Queue(maxsize=MAX_QUEUE)
        self.tasks={}
        self.worker=None
        self.cancelled=set()
        self.listeners={}

    async def start(self):
        if self.worker is None or self.worker.done():
            self.worker=asyncio.create_task(self._worker(),name='sentinel-job-worker')

    async def stop(self):
        if self.worker and not self.worker.done():
            self.worker.cancel()
        for task in list(self.tasks.values()):
            task.cancel()
        if self.worker:
            await asyncio.gather(self.worker,return_exceptions=True)

    async def submit(self,kind:str,payload:dict)->str:
        job_id=str(uuid.uuid4())
        await db.execute("INSERT INTO jobs(id,kind,status,payload,created_at) VALUES(?,?,?,?,CURRENT_TIMESTAMP)",(job_id,kind,'queued',json.dumps(payload)))
        try:
            self.queue.put_nowait((job_id,kind,payload))
        except asyncio.QueueFull:
            await db.execute("UPDATE jobs SET status='rejected',error='Queue capacity reached',error_class='capacity',finished_at=CURRENT_TIMESTAMP WHERE id=?",(job_id,))
            raise ValueError('Job queue is full.')
        await db.audit('job.queued',f'id={job_id} kind={kind}')
        return job_id

    async def cancel(self,job_id:str):
        self.cancelled.add(job_id)
        await db.execute("UPDATE jobs SET status='cancelling' WHERE id=? AND status IN ('queued','running')",(job_id,))
        task=self.tasks.get(job_id)
        if task and not task.done():
            task.cancel()
        await db.audit('job.cancel_requested',job_id)

    async def _emit(self,job_id,kind,message,progress=None):
        event={'job_id':job_id,'type':kind,'message':message,'progress':progress,'time':time.time()}
        for queue in self.listeners.get(job_id,[]):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                pass

    async def subscribe(self,job_id):
        queue=asyncio.Queue(maxsize=100)
        self.listeners.setdefault(job_id,[]).append(queue)
        return queue

    async def _worker(self):
        while True:
            job_id,kind,payload=await self.queue.get()
            task=asyncio.create_task(self._execute(job_id,kind,payload))
            self.tasks[job_id]=task
            try:
                await task
            except asyncio.CancelledError:
                pass
            finally:
                self.tasks.pop(job_id,None)
                self.queue.task_done()

    async def _stream_output(self,job_id,text):
        await db.execute('UPDATE jobs SET progress=MIN(95,progress+1) WHERE id=?',(job_id,))
        await self._emit(job_id,'output',text[:8000],None)

    async def _execute(self,job_id,kind,payload):
        if job_id in self.cancelled:
            await db.execute("UPDATE jobs SET status='cancelled',finished_at=CURRENT_TIMESTAMP WHERE id=?",(job_id,))
            await self._emit(job_id,'cancelled','Job cancelled before execution',None)
            self.cancelled.discard(job_id)
            return
        await db.execute("UPDATE jobs SET status='running',started_at=CURRENT_TIMESTAMP WHERE id=?",(job_id,))
        await self._emit(job_id,'started','Job started',0)
        try:
            if kind=='tool_install':
                result=await self._install(payload,job_id)
            elif kind=='repository_refresh':
                if not payload.get('broker_available'):
                    raise RuntimeError('Restricted privileged broker is not installed or reachable; no repository changes were made.')
                from .privileged_client import refresh_repositories
                result=await refresh_repositories(lambda text:self._stream_output(job_id,text))
            elif kind=='tool_health':
                from .tool_registry import discover_tools
                result={'tools':discover_tools()}
            else:
                raise ValueError('Unsupported job kind.')
            if job_id in self.cancelled:
                raise asyncio.CancelledError()
            if isinstance(result,dict) and result.get('output'):
                folder=DATA_DIR/'job-artifacts'/job_id
                folder.mkdir(parents=True,exist_ok=True)
                log_name='repository-refresh.log' if kind=='repository_refresh' else 'install.log'
                artifact=folder/log_name
                raw=result['output'].encode()[:MAX_OUTPUT]
                artifact.write_bytes(raw)
                digest=hashlib.sha256(raw).hexdigest()
                await db.execute('INSERT INTO job_artifacts(job_id,name,media_type,path,sha256) VALUES(?,?,?,?,?)',(job_id,log_name,'text/plain',str(artifact),digest))
                result={key:value for key,value in result.items() if key!='output'}
            await db.execute("UPDATE jobs SET status='completed',result=?,progress=100,finished_at=CURRENT_TIMESTAMP WHERE id=?",(json.dumps(result),job_id))
            await self._emit(job_id,'completed','Job completed',100)
            await db.audit('job.completed',f'id={job_id} kind={kind}')
            self.cancelled.discard(job_id)
        except asyncio.CancelledError:
            await db.execute("UPDATE jobs SET status='cancelled',finished_at=CURRENT_TIMESTAMP WHERE id=?",(job_id,))
            await self._emit(job_id,'cancelled','Job cancelled',None)
            await db.audit('job.cancelled',job_id)
            self.cancelled.discard(job_id)
        except Exception as exc:
            message=f'{type(exc).__name__}: {exc}'[:2000]
            lowered=str(exc).lower()
            error_class='timeout' if 'timeout' in lowered else 'permission' if isinstance(exc,PermissionError) else 'dependency' if 'not installed' in lowered or 'broker' in lowered else 'validation' if isinstance(exc,ValueError) else 'execution'
            await db.execute("UPDATE jobs SET status='failed',error=?,error_class=?,finished_at=CURRENT_TIMESTAMP WHERE id=?",(message,error_class,job_id))
            await self._emit(job_id,'error',str(exc)[:1000],None)
            await db.audit('job.failed',f'id={job_id} error={type(exc).__name__}')
            self.cancelled.discard(job_id)

    async def _install(self,payload,job_id):
        tool_ids=payload.get('tool_ids')
        if not isinstance(tool_ids,list) or not tool_ids or len(tool_ids)>20 or any(not isinstance(x,str) for x in tool_ids) or len(set(tool_ids))!=len(tool_ids):
            raise ValueError('Select 1–20 unique registered tool IDs.')
        supported=[]
        unsupported=[]
        for tool_id in tool_ids:
            if tool_id not in BY_ID:
                raise ValueError(f'Unregistered tool: {tool_id}')
            spec=BY_ID[tool_id]
            if not spec.package:
                unsupported.append({'tool':tool_id,'reason':'No verified official APT package configured; not installed.'})
            else:
                supported.append(spec)
        if not supported:
            return {'installed':[],'unsupported':unsupported,'message':'No selected tool has a supported APT package.'}
        if not payload.get('broker_available'):
            raise RuntimeError('Restricted privileged broker is not installed or reachable. No package changes were made.')
        from .privileged_client import install_packages
        packages=[spec.package for spec in supported]
        result=await install_packages(packages,payload.get('action','install'),lambda text:self._stream_output(job_id,text))
        result['requested_tools']=tool_ids
        result['unsupported']=unsupported
        return result

engine=JobEngine()
