"""R17.4 assessment lifecycle orchestration over the existing project, job, evidence and report systems.

This module never fabricates scan results. It schedules only registered R17.2 adapters,
waits for their independent approvals, and derives stage completion from persisted outcomes.
"""
from __future__ import annotations
import asyncio, hashlib, json, uuid, re
from datetime import date
from pathlib import Path
from typing import Any
from . import db
from .unified_execution import ADAPTERS, engine as execution_engine
from .config import DATA_DIR

STAGES=('project','discovery','assessment','correlation','validation','evidence','reporting','closure','closed')
OPERATIONS={
 'discovery':{'r5.asset_inventory','r7.web_inventory','r7.safe_http_request','r8.service_inventory','r8.tcp_assessment','r8.dns_assessment','r8.udp_assessment','r9.wireless_inventory','r9.local_hardware_inventory','r9.cached_wifi_inventory'},
 'assessment':{'r6.finding_inventory','r6.local_dependency_scan','r7.web_inventory','r7.safe_http_request','r8.service_inventory','r8.tcp_assessment','r8.dns_assessment','r8.udp_assessment','r8.tls_assessment','r8.container_inventory','r8.kubernetes_inventory','r8.cloud_inventory','r10.identity_inventory','r10.inventory_import','r10.connector_read','r12.source_analysis','r13.forensic_inventory','r13.log_ingestion','r14.knowledge_inventory','r14.local_ai_analysis','r16.workflow_inventory','r16.readonly_workflow'},
 'validation':{'r11.validation_inventory','r11.approved_validation_plan'},
}
TERMINAL={'completed','failed','timed_out','cancelled','permission_denied'}

class AssessmentError(ValueError): pass

async def _event(assessment_id:str,stage:str,event_type:str,payload:dict):
    clean=json.loads(json.dumps(payload,default=str))
    encoded=db._redact_audit_detail(json.dumps(clean,ensure_ascii=True,sort_keys=True))
    digest=hashlib.sha256(encoded.encode()).hexdigest()
    def write():
        with db._connection() as con:
            con.execute('BEGIN IMMEDIATE')
            prev=con.execute('SELECT sequence,payload_sha256 FROM r174_stage_events WHERE assessment_id=? ORDER BY sequence DESC LIMIT 1',(assessment_id,)).fetchone()
            seq=(prev['sequence'] if prev else 0)+1
            previous=prev['payload_sha256'] if prev else '0'*64
            chained=hashlib.sha256((previous+digest+stage+event_type).encode()).hexdigest()
            con.execute('INSERT INTO r174_stage_events(assessment_id,sequence,stage,event_type,payload_json,payload_sha256,previous_hash) VALUES(?,?,?,?,?,?,?)',(assessment_id,seq,stage,event_type,encoded,chained,previous))
            con.commit()
    await asyncio.to_thread(write)
    await db.audit('r17.4.assessment.'+event_type,json.dumps({'assessment_id':assessment_id,'stage':stage,'payload':clean},default=str))

async def get_assessment(assessment_id:str):
    found=await db.rows('SELECT * FROM r174_assessments WHERE id=?',(assessment_id,))
    if not found: raise KeyError('Assessment not found.')
    item=found[0]
    for key in ('plan_json','report_ids_json','correlation_json','evidence_check_json','closure_json'):
        default='[]' if key=='report_ids_json' else '{}'
        try:item[key[:-5] if key.endswith('_json') else key]=json.loads(item[key] or default)
        except Exception:item[key[:-5] if key.endswith('_json') else key]=[] if key=='report_ids_json' else {}
    return item

async def create(project_id:int,owner_id:int,title:str,plan:dict):
    projects=await db.rows('SELECT * FROM assessment_projects WHERE id=?',(project_id,))
    if not projects: raise AssessmentError('Project not found.')
    project=projects[0]
    if project['status'] not in ('planned','active'): raise AssessmentError('Project must be planned or active.')
    docs=await db.rows('SELECT status,valid_until FROM authorization_documents WHERE id=?',(project['authorization_document_id'],))
    if not docs or docs[0]['status']!='approved': raise PermissionError('Current independently approved authorization is required.')
    try:
        if date.fromisoformat(docs[0]['valid_until'])<date.today(): raise PermissionError('Project authorization has expired.')
    except PermissionError: raise
    except Exception: raise PermissionError('Project authorization expiry is invalid.')
    if not isinstance(plan,dict): raise AssessmentError('Assessment plan must be a JSON object.')
    allowed_plan_keys={'discovery','assessment','validation','validation_not_required_reason'}
    if set(plan)-allowed_plan_keys: raise AssessmentError('Assessment plan contains unsupported top-level fields.')
    try: plan_bytes=json.dumps(plan,ensure_ascii=False,allow_nan=False).encode('utf-8')
    except (TypeError,ValueError): raise AssessmentError('Assessment plan must contain only finite JSON values.')
    if len(plan_bytes)>512*1024: raise AssessmentError('Assessment plan must be under 512 KiB.')
    for stage in ('discovery','assessment','validation'):
        ops=plan.get(stage,[])
        if not isinstance(ops,list) or len(ops)>20: raise AssessmentError(f'{stage} must contain at most 20 operations (the per-project active-job quota).')
        if stage in ('discovery','assessment') and not ops: raise AssessmentError(f'{stage} requires at least one registered operation; empty stages cannot be marked complete.')
        if stage=='validation' and not ops and len(str(plan.get('validation_not_required_reason','')).strip())<20: raise AssessmentError('An empty validation stage requires an explicit validation_not_required_reason of at least 20 characters.')
        seen_operation_keys=set()
        for op_index,op in enumerate(ops):
            if not isinstance(op,dict): raise AssessmentError('Every operation must be an object.')
            op_key=str(op.get('key') or f"{op.get('job_type')}:{op_index}").strip()
            if not op_key or len(op_key)>120 or not re.fullmatch(r'[A-Za-z0-9._:-]+',op_key) or op_key in seen_operation_keys: raise AssessmentError('Operation keys must be unique ASCII identifiers (letters, digits, dot, underscore, colon or hyphen), max 120 characters.')
            seen_operation_keys.add(op_key)
            job_type=op.get('job_type')
            if job_type not in OPERATIONS[stage] or job_type not in ADAPTERS: raise AssessmentError(f'Adapter {job_type!r} is not supported for stage {stage}.')
            asset_id=op.get('asset_id')
            if asset_id is not None:
                if type(asset_id) is not int or asset_id<1: raise AssessmentError('asset_id must be a positive integer.')
                asset=await db.rows("SELECT a.id,a.identifier,a.asset_type,a.scope_status,pa.relationship FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? AND pa.asset_id=?",(project_id,asset_id))
                if not asset or asset[0]['relationship']!='in_scope' or asset[0]['scope_status']!='authorized': raise PermissionError('Operation asset is not authorized and in scope.')
                from .recon_r5 import project_scope_allows
                try: project_scope_allows(json.loads(project['scope']),asset[0]['identifier'],asset[0]['asset_type'])
                except Exception: raise PermissionError('Operation asset does not match exact project scope.')
            payload=op.get('payload',{})
            if not isinstance(payload,dict): raise AssessmentError('Operation payload must be a JSON object.')
            try: payload_size=len(json.dumps(payload,ensure_ascii=False,allow_nan=False).encode('utf-8'))
            except (TypeError,ValueError): raise AssessmentError('Operation payload must contain only finite JSON values.')
            if payload_size>128*1024: raise AssessmentError('Operation payload must be under 128 KiB.')
            for ref_key in ('finding_id','evidence_id'):
                ref=op.get(ref_key)
                if ref is not None and (type(ref) is not int or ref<1): raise AssessmentError(f'{ref_key} must be a positive integer.')
            if job_type=='r11.approved_validation_plan':
                if asset_id is None: raise AssessmentError('R11 validation operations require an exact asset_id.')
                required_r11={'plan_id','approval_id','operator','confirmation'}
                if not required_r11.issubset(payload) or type(payload.get('plan_id')) is not int or type(payload.get('approval_id')) is not int or not str(payload.get('operator','')).strip() or not str(payload.get('confirmation','')).strip():
                    raise AssessmentError('R11 validation payload requires integer plan_id/approval_id and explicit operator/confirmation.')
            timeout=op.get('timeout_seconds',900)
            if type(timeout) is not int or timeout<1 or timeout>3600: raise AssessmentError('Operation timeout must be between 1 and 3600 seconds.')
    assessment_id=str(uuid.uuid4())
    await db.execute("INSERT INTO r174_assessments(id,project_id,title,created_by,current_stage,status,plan_json,approval_status) VALUES(?,?,?,?,'project','pending_approval',?,'pending')",(assessment_id,project_id,title,owner_id,json.dumps(plan,ensure_ascii=False)))
    await _event(assessment_id,'project','created',{'project_id':project_id,'created_by':owner_id,'authorization_id':project['authorization_document_id'],'scope':json.loads(project['scope'] or '[]')})
    return await get_assessment(assessment_id)

async def approve(assessment_id:str,reviewer_id:int,notes:str=''):
    a=await get_assessment(assessment_id)
    if a['approval_status']!='pending' or a['current_stage']!='project': raise AssessmentError('Assessment is not awaiting project approval.')
    if reviewer_id==a['created_by']: raise PermissionError('Assessment creator cannot approve their own assessment.')
    reviewer=await db.rows('SELECT role,active FROM r15_users WHERE id=?',(reviewer_id,))
    if not reviewer or not reviewer[0]['active']: raise PermissionError('Active reviewer account required.')
    membership=await db.rows("SELECT role FROM r15_project_members WHERE project_id=? AND user_id=?",(a['project_id'],reviewer_id))
    if reviewer[0]['role']!='admin' and (not membership or membership[0]['role']=='viewer' or (reviewer[0]['role']!='reviewer' and membership[0]['role']!='reviewer')):
        raise PermissionError('Independent project reviewer membership required.')
    project=await db.rows('SELECT authorization_document_id FROM assessment_projects WHERE id=?',(a['project_id'],))
    doc=await db.rows('SELECT status,valid_until FROM authorization_documents WHERE id=?',(project[0]['authorization_document_id'],))
    if not doc or doc[0]['status']!='approved' or not _valid_date(doc[0]['valid_until']): raise PermissionError('Project authorization is expired, revoked or invalid.')
    await db.execute("UPDATE r174_assessments SET approval_status='approved',approved_by=?,approved_at=CURRENT_TIMESTAMP,current_stage='discovery',status='active',updated_at=CURRENT_TIMESTAMP WHERE id=? AND approval_status='pending'",(reviewer_id,assessment_id))
    await _event(assessment_id,'project','approved',{'reviewer_id':reviewer_id,'notes':notes[:2000]})
    return await get_assessment(assessment_id)

async def reject(assessment_id:str,reviewer_id:int,notes:str=''):
    a=await get_assessment(assessment_id)
    if a['approval_status']!='pending' or a['current_stage']!='project': raise AssessmentError('Assessment is not awaiting project approval.')
    if reviewer_id==a['created_by']: raise PermissionError('Assessment creator cannot reject their own assessment.')
    reviewer=await db.rows('SELECT role,active FROM r15_users WHERE id=?',(reviewer_id,))
    membership=await db.rows("SELECT role FROM r15_project_members WHERE project_id=? AND user_id=?",(a['project_id'],reviewer_id))
    if not reviewer or not reviewer[0]['active'] or (reviewer[0]['role']!='admin' and (not membership or membership[0]['role']=='viewer' or (reviewer[0]['role']!='reviewer' and membership[0]['role']!='reviewer'))):
        raise PermissionError('Independent project reviewer membership required.')
    await db.execute("UPDATE r174_assessments SET approval_status='rejected',status='failed',updated_at=CURRENT_TIMESTAMP WHERE id=? AND approval_status='pending'",(assessment_id,))
    await _event(assessment_id,'project','rejected',{'reviewer_id':reviewer_id,'notes':notes[:2000]})
    return await get_assessment(assessment_id)

async def revoke(assessment_id:str,reviewer_id:int,notes:str=''):
    a=await get_assessment(assessment_id)
    if a['approval_status']!='approved' or a['current_stage']=='closed': raise AssessmentError('Only an open, approved assessment can be revoked.')
    if reviewer_id==a['created_by']: raise PermissionError('Assessment creator cannot revoke their own assessment approval.')
    reviewer=await db.rows('SELECT role,active FROM r15_users WHERE id=?',(reviewer_id,))
    membership=await db.rows("SELECT role FROM r15_project_members WHERE project_id=? AND user_id=?",(a['project_id'],reviewer_id))
    if not reviewer or not reviewer[0]['active'] or (reviewer[0]['role']!='admin' and (not membership or membership[0]['role']=='viewer' or (reviewer[0]['role']!='reviewer' and membership[0]['role']!='reviewer'))):
        raise PermissionError('Independent project reviewer membership required.')
    await db.execute("UPDATE r174_assessments SET approval_status='revoked',status='blocked',updated_at=CURRENT_TIMESTAMP WHERE id=? AND approval_status='approved'",(assessment_id,))
    jobs=await db.rows("SELECT j.id,j.status FROM r174_job_links l JOIN r17_jobs j ON j.id=l.job_id WHERE l.assessment_id=? AND j.status NOT IN ('completed','failed','timed_out','cancelled','permission_denied')",(assessment_id,))
    revoked=[]
    for job in jobs:
        try:
            await execution_engine.revoke_approval(job['id'],reviewer_id,'Assessment approval revoked: '+notes[:500]); revoked.append(job['id'])
        except Exception:
            # Assessment boundary is already revoked; every subsequent adapter checkpoint fails closed.
            revoked.append(job['id'])
    await _event(assessment_id,a['current_stage'],'revoked',{'reviewer_id':reviewer_id,'notes':notes[:2000],'affected_job_ids':revoked})
    return await get_assessment(assessment_id)

def _valid_date(value):
    try:return date.fromisoformat(value)>=date.today()
    except Exception:return False

async def _launch_jobs(a:dict,stage:str,retry:bool=False):
    plan=a['plan'].get(stage,[])
    if not plan: raise AssessmentError(f'No operations configured for {stage}; stage cannot be represented as executed.')
    prior=await db.rows('SELECT COALESCE(MAX(attempt),0) AS n FROM r174_job_links WHERE assessment_id=? AND stage=?',(a['id'],stage))
    attempt=(prior[0]['n'] if prior else 0)+1
    project=await db.rows('SELECT authorization_document_id FROM assessment_projects WHERE id=?',(a['project_id'],))
    created=[]
    for index,op in enumerate(plan):
        key=str(op.get('key') or f'{op["job_type"]}:{index}')[:120]
        existing=await db.rows('SELECT job_id FROM r174_job_links WHERE assessment_id=? AND stage=? AND operation_key=? AND attempt=?',(a['id'],stage,key,attempt))
        if existing: continue
        payload=dict(op.get('payload') or {}); payload['_timeout_seconds']=op.get('timeout_seconds',900)
        job=await execution_engine.submit(project_id=a['project_id'],owner_user_id=a['created_by'],authorization_id=project[0]['authorization_document_id'],job_type=op['job_type'],module=op['job_type'].split('.',1)[0],payload=payload,asset_id=op.get('asset_id'),assessment_id=a['id'],finding_id=op.get('finding_id'),evidence_id=op.get('evidence_id'),idempotency_key=f"r174:{a['id']}:{stage}:{attempt}:{key}",timeout_seconds=op.get('timeout_seconds',900))
        await db.execute('INSERT INTO r174_job_links(assessment_id,stage,operation_key,attempt,job_id) VALUES(?,?,?,?,?)',(a['id'],stage,key,attempt,job['id']))
        created.append(job['id'])
    await _event(a['id'],stage,'jobs_submitted',{'attempt':attempt,'job_ids':created,'operations':len(plan)})
    return created

async def _stage_jobs(a,stage):
    return await db.rows('SELECT l.operation_key,l.attempt,j.id,j.job_type,j.status,j.progress,j.current_operation,j.error_json,j.result_json,j.created_at,j.started_at,j.finished_at FROM r174_job_links l JOIN r17_jobs j ON j.id=l.job_id WHERE l.assessment_id=? AND l.stage=? ORDER BY l.attempt,l.operation_key',(a['id'],stage))

async def _correlate(a):
    project_id=a['project_id']; groups={}
    for table,key,source in [('r6_findings','dedup_key','R6'),('r7_findings','fingerprint','R7'),('r15_findings','fingerprint','R15')]:
        confidence_expr="'unknown'" if table=='r6_findings' else 'confidence'
        rows=await db.rows(f'SELECT id,{key} AS fingerprint,title,{confidence_expr} AS confidence FROM {table} WHERE project_id=?',(project_id,))
        for item in rows:
            fp=str(item['fingerprint'] or '').strip().lower()
            if not fp: continue
            groups.setdefault(fp,[]).append({'source':source,'id':item['id'],'title':item['title'],'confidence':item.get('confidence','unknown')})
    for analysis in await db.rows('SELECT a.id,a.result_json FROM r12_analyses a JOIN r174_source_evidence se ON se.analysis_id=a.id AND se.assessment_id=? WHERE a.project_id=?',(a['id'],project_id)):
        try: items=json.loads(analysis['result_json'] or '{}').get('findings',[])
        except Exception: items=[]
        for index,item in enumerate(items):
            fp=hashlib.sha256(f"{item.get('rule_id')}:{item.get('path')}:{item.get('line')}".encode()).hexdigest()
            groups.setdefault(fp,[]).append({'source':'R12','id':f"{analysis['id']}:{index}",'title':item.get('title','Static analysis observation'),'confidence':'medium'})
    duplicates=[{'fingerprint':k,'records':v,'candidate_duplicate':True,'confidence':'medium' if len(v)>1 else 'low'} for k,v in groups.items() if len(v)>1]
    await db.execute('DELETE FROM r174_correlation_groups WHERE assessment_id=?',(a['id'],))
    for group in duplicates:
        await db.execute('INSERT INTO r174_correlation_groups(assessment_id,fingerprint,members_json,confidence) VALUES(?,?,?,?)',(a['id'],group['fingerprint'],json.dumps(group['records']),group['confidence']))
    missing=[]
    for table,label in [('r6_findings','R6'),('r7_findings','R7'),('r10_identity_findings','R10'),('r15_findings','R15')]:
        rows=await db.rows(f'SELECT id,title FROM {table} WHERE project_id=?',(project_id,))
        for item in rows:
            if label=='R6': ev=await db.rows('SELECT id FROM r6_finding_evidence WHERE finding_id=?',(item['id'],))
            elif label=='R7':
                r=await db.rows('SELECT evidence_json FROM r7_findings WHERE id=?',(item['id'],)); ev=[1] if r and r[0]['evidence_json'] not in ('{}','null','') else []
            elif label=='R10': ev=[]
            else: ev=await db.rows('SELECT id FROM r15_evidence WHERE finding_id=?',(item['id'],))
            if not ev: missing.append({'source':label,'finding_id':item['id'],'title':item['title']})
    false_positives=[]
    for table,label in [('r6_findings','R6'),('r7_findings','R7'),('r15_findings','R15')]:
        rows=await db.rows(f'SELECT id,title,status FROM {table} WHERE project_id=?',(project_id,))
        for item in rows:
            status=str(item['status'] or '').strip().casefold().replace('-',' ').replace('_',' ')
            if status in ('false positive','falsepositive','fp'):
                false_positives.append({'source':label,'finding_id':item['id'],'title':item['title'],'status':item['status']})
    result={'duplicate_candidates':duplicates,'missing_evidence':missing,'false_positive_records':false_positives,'findings_reviewed':sum(len(v) for v in groups.values()),'method':'Exact normalized fingerprint/dedup-key grouping only; candidate records are grouped in the assessment without deleting source findings.','confidence_policy':'Candidate correlations require operator review; no duplicate is silently deleted. False-positive statuses are preserved from their source lifecycle.'}
    await db.execute('UPDATE r174_assessments SET correlation_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(json.dumps(result),a['id']))
    await _event(a['id'],'correlation','completed',result)
    return result

async def _verify_evidence(a):
    project_id=a['project_id']; checked=[]; failures=[]
    for e in await db.rows('SELECT id,name,stored_path,sha256 FROM r15_evidence WHERE project_id=?',(project_id,)):
        path=Path(e['stored_path']).resolve(); root=(DATA_DIR/'r15-evidence'/str(project_id)).resolve()
        error=None
        try:
            if root not in path.parents or not path.is_file() or path.stat().st_size>12*1024*1024: raise ValueError('Evidence path or size is outside the approved storage boundary.')
            data=path.read_bytes(); actual=hashlib.sha256(data).hexdigest(); ok=actual==e['sha256']
        except Exception as exc: actual=None; ok=False; error=type(exc).__name__
        item={'source':'R15','id':e['id'],'name':e['name'],'expected_sha256':e['sha256'],'actual_sha256':actual,'valid':ok}
        if not ok: item['error']=error or 'hash_mismatch'; failures.append(item)
        checked.append(item)
    for e in await db.rows('SELECT e.id,e.name,e.content,e.sha256 FROM r11_evidence e JOIN r11_runs r ON r.id=e.run_id WHERE r.project_id=?',(project_id,)):
        actual=hashlib.sha256((e['content'] or '').encode()).hexdigest(); ok=actual==e['sha256']
        item={'source':'R11_validation','id':e['id'],'name':e['name'],'expected_sha256':e['sha256'],'actual_sha256':actual,'valid':ok}
        checked.append(item)
        if not ok: failures.append(item)
    source_root=(DATA_DIR/'r174-source-evidence'/str(project_id)).resolve()
    for e in await db.rows('SELECT id,name,stored_path,sha256,size_bytes FROM r174_source_evidence WHERE assessment_id=?',(a['id'],)):
        path=Path(e['stored_path']).resolve(); error=None
        try:
            if source_root not in path.parents or not path.is_file() or path.stat().st_size!=e['size_bytes'] or e['size_bytes']>25*1024*1024: raise ValueError('Protected source evidence path or size is invalid.')
            actual=hashlib.sha256(path.read_bytes()).hexdigest(); ok=actual==e['sha256']
        except Exception as exc: actual=None; ok=False; error=type(exc).__name__
        item={'source':'R12_original_source','id':e['id'],'name':e['name'],'expected_sha256':e['sha256'],'actual_sha256':actual,'valid':ok}
        if not ok: item['error']=error or 'hash_mismatch'; failures.append(item)
        checked.append(item)
    for e in await db.rows('SELECT DISTINCT e.id,e.evidence_type,e.content,e.content_sha256 FROM evidence e JOIN project_assets pa ON pa.asset_id=e.asset_id WHERE pa.project_id=? AND e.scan_id IS NULL',(project_id,)):
        actual=hashlib.sha256((e['content'] or '').encode()).hexdigest(); ok=actual==e['content_sha256']
        item={'source':'legacy_evidence','id':e['id'],'name':e['evidence_type'],'expected_sha256':e['content_sha256'],'actual_sha256':actual,'valid':ok}
        checked.append(item)
        if not ok: failures.append(item)
    result={'checked':len(checked),'valid':len(checked)-len(failures),'failures':failures,'status':'valid' if not failures else 'failed','scope':'Project evidence records checked for stored content/file hash integrity.'}
    await db.execute('UPDATE r174_assessments SET evidence_check_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(json.dumps(result),a['id']))
    await _event(a['id'],'evidence','integrity_checked',result)
    if failures: raise AssessmentError('Evidence integrity verification failed; see timeline details.')
    return result

async def _make_report(a):
    from .main import r15_report_data
    from . import reporting_r15
    report=await r15_report_data(a['project_id'],a['title']+' — Assessment Report','combined')
    findings=report.get('findings',[])
    # R12 static-analysis observations are normalized into the same report model.
    for analysis in await db.rows('SELECT a.id,a.analysis_type,a.input_name,a.input_sha256,a.result_json,a.created_at,se.id AS source_evidence_id,se.job_id FROM r12_analyses a JOIN r174_source_evidence se ON se.analysis_id=a.id AND se.assessment_id=? WHERE a.project_id=? ORDER BY a.id',(a['id'],a['project_id'])):
        try: parsed=json.loads(analysis['result_json'] or '{}')
        except Exception: parsed={}
        for index,item in enumerate(parsed.get('findings',[])):
            findings.append({'id':f"R12-{analysis['id']}-{index}",'fingerprint':hashlib.sha256(f"{item.get('rule_id')}:{item.get('path')}:{item.get('line')}".encode()).hexdigest(),
              'source':'R12 static source analysis','title':item.get('title','Static analysis observation'),'summary':f"Rule {item.get('rule_id')} at {item.get('path')}:{item.get('line')}. {item.get('evidence','')}",
              'asset':analysis['input_name'],'severity':item.get('severity','info'),'confidence':'medium','status':'unconfirmed','business_impact':'Not separately assessed',
              'reproduction':'Static pattern match; verify reachability and exploitability during manual review.','remediation':item.get('remediation','Review the flagged source pattern.'),
              'references':[],'evidence':[{'name':f"R12 analysis {analysis['id']} input SHA-256",'sha256':analysis['input_sha256'],'analysis_id':analysis['id'],'created_at':analysis['created_at']}],
              'provenance':{'module':'R12','analysis_id':analysis['id'],'execution_id':analysis.get('job_id'),'source_evidence_id':analysis.get('source_evidence_id'),'input_sha256':analysis['input_sha256'],'rule_id':item.get('rule_id'),'path':item.get('path'),'line':item.get('line')}})
    confirmed=[]; unconfirmed=[]
    for f in findings:
        confidence=str(f.get('confidence','unverified')).lower(); status=str(f.get('status','')).lower().replace('_',' ').replace('-',' ')
        item={**f,'provenance':f.get('source','unknown'),'evidence_references':f.get('evidence',[])}
        if confidence in ('high','confirmed') and status not in ('suspected','unconfirmed','discovered','false positive','falsepositive'): confirmed.append(item)
        else: unconfirmed.append(item)
    closed_statuses={'verified fixed','closed','resolved','fixed','false positive','falsepositive'}
    open_findings=[f for f in findings if str(f.get('status','')).strip().lower().replace('_',' ').replace('-',' ') not in closed_statuses]
    risk_counts={level:sum(1 for f in open_findings if str(f.get('severity','info')).lower()==level) for level in ('critical','high','medium','low','info')}
    overall_risk='Critical' if risk_counts['critical'] else 'High' if risk_counts['high'] else 'Moderate' if risk_counts['medium'] else 'Low' if risk_counts['low'] else 'Informational'
    report['risk_counts']=risk_counts; report['overall_risk']=overall_risk
    report['critical_findings']=[f"{f.get('title')} — {f.get('asset','')}" for f in open_findings if str(f.get('severity','')).lower()=='critical']
    report['executive_summary']=f"{report.get('title','Assessment')} recorded {len(findings)} normalized findings, including {risk_counts['critical']} critical and {risk_counts['high']} high findings that are not verified fixed or false positive. Current overall risk rating: {overall_risk}. This is an assessment snapshot, not a certification or compliance opinion."
    r12_recommendations=[str(f.get('remediation')) for f in findings if f.get('source')=='R12 static source analysis' and f.get('remediation')]
    report['recommendations']=list(dict.fromkeys((report.get('recommendations') or [])+r12_recommendations))
    limitations=[
      'Findings are limited to the tools and operations actually executed and approved in this assessment.',
      'Inventory snapshots are not equivalent to active discovery or vulnerability scans.',
      'A lack of findings is not proof that an asset is secure.',
      'Validation is limited to approved non-destructive plans; unexecuted checks remain unverified.',
      ('Validation skipped: '+str(a['plan'].get('validation_not_required_reason'))) if not a['plan'].get('validation') else 'Validation jobs were submitted through R11 and required their own independent approvals.',
      'Original R12 source bundles are stored locally with restrictive filesystem permissions but are not encrypted at rest.'
    ]
    execution_rows=await db.rows('SELECT l.stage,l.operation_key,l.attempt,j.id,j.job_type,j.status,j.progress,j.asset_id,j.finding_id,j.evidence_id,j.authorization_id,j.started_at,j.finished_at,j.result_json,j.error_json FROM r174_job_links l JOIN r17_jobs j ON j.id=l.job_id WHERE l.assessment_id=? ORDER BY l.stage,l.attempt,l.operation_key',(a['id'],))
    execution_records=[]
    for job in execution_rows:
        try: raw_result=json.loads(job['result_json']) if job['result_json'] else None
        except Exception: raw_result=None
        data=raw_result.get('data',{}) if isinstance(raw_result,dict) else {}
        result_summary={}
        if isinstance(data,dict):
            for key in ('count','files','bytes','ports_checked','findings','services','observations','run_id','analysis_id','source_evidence_id','evidence_sha256','sha256','execution_performed','active_discovery_performed','model_inference_performed'):
                if key in data: result_summary[key]=len(data[key]) if isinstance(data[key],list) else data[key]
        execution_records.append({'stage':job['stage'],'operation_key':job['operation_key'],'attempt':job['attempt'],'execution_id':job['id'],'job_type':job['job_type'],'status':job['status'],'progress':job['progress'],'links':{'asset_id':job['asset_id'],'finding_id':job['finding_id'],'evidence_id':job['evidence_id'],'authorization_id':job['authorization_id']},'started_at':job['started_at'],'finished_at':job['finished_at'],'result_sha256':hashlib.sha256((job['result_json'] or '').encode()).hexdigest() if job['result_json'] else None,'result_summary':result_summary,'error':json.loads(job['error_json']) if job['error_json'] else None})
    relationships=await db.rows('SELECT source_asset_id,target_asset_id,relation_type,attributes,created_at FROM asset_relationships WHERE project_id=? ORDER BY id',(a['project_id'],))
    report['scope']['asset_relationships']=relationships
    source_evidence=await db.rows('SELECT id,analysis_id,job_id,name,sha256,size_bytes,created_at FROM r174_source_evidence WHERE assessment_id=? ORDER BY id',(a['id'],))
    validation_evidence=await db.rows('SELECT e.id,e.name,e.sha256,e.run_id FROM r11_evidence e JOIN r11_runs r ON r.id=e.run_id WHERE r.project_id=? ORDER BY e.id',(a['project_id'],))
    base={**report,'findings':findings,'confirmed_findings':confirmed,'unconfirmed_findings':unconfirmed,'limitations':limitations,'correlation':a.get('correlation',{}),
      'original_source_evidence':source_evidence,'validation_evidence':validation_evidence,'execution_records':execution_records,
      'assessment_orchestration':{'assessment_id':a['id'],'project_id':a['project_id'],'stage_events':await db.rows('SELECT sequence,stage,event_type,created_at FROM r174_stage_events WHERE assessment_id=? ORDER BY sequence',(a['id'],))}}
    executive={**base,'title':a['title']+' — Executive Report','report_type':'executive',
      'finding_summary':{'total':len(findings),'confirmed':len(confirmed),'unconfirmed':len(unconfirmed),'risk_counts':base.get('risk_counts',{})},
      'findings':[],'confirmed_findings':[],'unconfirmed_findings':[]}
    technical={**base,'title':a['title']+' — Technical Report','report_type':'technical'}
    report_rows=[]
    for content in (executive,technical):
        blob=json.dumps(content,ensure_ascii=False,sort_keys=True)
        if len(blob.encode('utf-8'))>5*1024*1024: raise AssessmentError('Generated report exceeds the 5 MiB per-report limit.')
        digest=hashlib.sha256(blob.encode()).hexdigest(); page=reporting_r15.build_html(content)
        report_rows.append((a['project_id'],content['title'],content['report_type'],blob,page,digest,a['created_by']))
    def persist_reports():
        with db._connection() as con:
            con.execute('BEGIN IMMEDIATE')
            created=[]
            for row in report_rows:
                cursor=con.execute('INSERT INTO r15_reports(project_id,title,report_type,content_json,content_html,content_sha256,created_by) VALUES(?,?,?,?,?,?,?)',row)
                created.append(cursor.lastrowid)
            con.execute('UPDATE r174_assessments SET report_id=?,report_ids_json=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(created[1],json.dumps(created),a['id']))
            con.commit()
            return created
    created=await asyncio.to_thread(persist_reports)
    await _event(a['id'],'reporting','drafts_generated',{'report_ids':created,'sha256s':[hashlib.sha256((await db.rows('SELECT content_json FROM r15_reports WHERE id=?',(rid,)))[0]['content_json'].encode()).hexdigest() for rid in created],'confirmed_findings':len(confirmed),'unconfirmed_findings':len(unconfirmed)})
    return {'report_id':created[1],'report_ids':created,'status':'draft','confirmed_findings':len(confirmed),'unconfirmed_findings':len(unconfirmed)}

async def advance(assessment_id:str,actor_id:int,retry:bool=False):
    a=await get_assessment(assessment_id)
    if a['approval_status']!='approved': raise PermissionError('Independent assessment approval is required.')
    project=await db.rows('SELECT authorization_document_id,status FROM assessment_projects WHERE id=?',(a['project_id'],))
    doc=await db.rows('SELECT status,valid_until FROM authorization_documents WHERE id=?',(project[0]['authorization_document_id'],))
    if not doc or doc[0]['status']!='approved' or not _valid_date(doc[0]['valid_until']):
        await db.execute("UPDATE r174_assessments SET status='blocked',updated_at=CURRENT_TIMESTAMP WHERE id=?",(assessment_id,))
        await _event(assessment_id,a['current_stage'],'permission_denied',{'reason':'Project authorization expired or revoked.'})
        raise PermissionError('Project authorization expired or revoked; assessment blocked.')
    stage=a['current_stage']
    if retry and stage not in ('discovery','assessment','validation'): raise AssessmentError('Only a failed job-execution stage can be retried.')
    if stage=='project': raise AssessmentError('Project approval must complete before discovery.')
    if stage=='validation' and not a['plan'].get('validation'):
        reason=str(a['plan'].get('validation_not_required_reason','')).strip()
        if len(reason)<20: raise AssessmentError('Validation is not configured. Add an approved R11 plan or provide validation_not_required_reason (at least 20 characters) to record an explicit limitation; the stage will be skipped, not passed.')
        await _event(assessment_id,'validation','skipped',{'reason':reason,'validation_performed':False})
        next_stage='evidence'
        await db.execute("UPDATE r174_assessments SET current_stage=?,status='active',updated_at=CURRENT_TIMESTAMP WHERE id=?",(next_stage,assessment_id))
        await _event(assessment_id,next_stage,'entered',{'from_stage':'validation','validation_skipped':True})
        return {'assessment_id':assessment_id,'completed_stage':'validation','current_stage':next_stage,'status':'active','validation_performed':False,'limitation':reason}
    if stage in ('discovery','assessment','validation'):
        jobs=await _stage_jobs(a,stage)
        if retry:
            if not jobs: raise AssessmentError('There is no prior job attempt to retry.')
            previous_attempt=max(j['attempt'] for j in jobs)
            previous_jobs=[j for j in jobs if j['attempt']==previous_attempt]
            if any(j['status'] not in TERMINAL for j in previous_jobs):
                raise AssessmentError('Stage retry is blocked while any prior attempt is still active or awaiting approval.')
            if all(j['status']=='completed' for j in previous_jobs):
                raise AssessmentError('A successfully completed stage cannot be retried.')
        if not jobs or retry:
            ids=await _launch_jobs(a,stage,retry)
            await db.execute("UPDATE r174_assessments SET status='active',updated_at=CURRENT_TIMESTAMP WHERE id=?",(assessment_id,))
            return {'assessment_id':assessment_id,'stage':stage,'status':'awaiting_job_approval','submitted_job_ids':ids,'jobs':await _stage_jobs(await get_assessment(assessment_id),stage)}
        latest_attempt=max(j['attempt'] for j in jobs)
        active_jobs=[j for j in jobs if j['attempt']==latest_attempt]
        statuses={j['status'] for j in active_jobs}
        if statuses-{'completed'}:
            if statuses & {'failed','timed_out','cancelled','permission_denied'}:
                await db.execute("UPDATE r174_assessments SET status='failed',updated_at=CURRENT_TIMESTAMP WHERE id=?",(assessment_id,))
                await _event(assessment_id,stage,'failed',{'attempt':latest_attempt,'job_statuses':{s:sum(1 for j in active_jobs if j['status']==s) for s in statuses}})
                return {'assessment_id':assessment_id,'stage':stage,'status':'failed','jobs':jobs}
            return {'assessment_id':assessment_id,'stage':stage,'status':'awaiting_jobs','jobs':jobs}
        await _event(assessment_id,stage,'completed',{'attempt':latest_attempt,'job_ids':[j['id'] for j in active_jobs]})
    elif stage=='correlation':
        await _correlate(a)
    elif stage=='evidence':
        await _verify_evidence(a)
    elif stage=='reporting':
        if not a.get('report_id'):
            return {'assessment_id':assessment_id,'stage':stage,**(await _make_report(a)),'next_action':'Independent reviewer must approve this report using R15 reporting approval.'}
        report_ids=a.get('report_ids') or ([a['report_id']] if a.get('report_id') else [])
        if not report_ids: raise AssessmentError('Linked executive and technical reports are missing.')
        report_states=[]
        for rid in report_ids:
            report=await db.rows('SELECT id,status,content_sha256,content_json FROM r15_reports WHERE id=? AND project_id=?',(rid,a['project_id']))
            if not report: raise AssessmentError(f'Linked report {rid} is missing.')
            if hashlib.sha256(report[0]['content_json'].encode()).hexdigest()!=report[0]['content_sha256']: raise AssessmentError(f'Report {rid} integrity verification failed.')
            report_states.append({'report_id':rid,'status':report[0]['status']})
        if any(x['status']!='approved' for x in report_states): return {'assessment_id':assessment_id,'stage':stage,'status':'awaiting_report_review','reports':report_states}
        await _event(assessment_id,stage,'report_approved',{'reports':report_states})
    elif stage=='closure':
        jobs=await db.rows('SELECT j.status FROM r174_job_links l JOIN r17_jobs j ON j.id=l.job_id WHERE l.assessment_id=?',(assessment_id,))
        pending=await db.rows("SELECT COUNT(*) AS n FROM r17_job_approvals ap JOIN r174_job_links l ON l.job_id=ap.job_id WHERE l.assessment_id=? AND ap.status='pending'",(assessment_id,))
        report_ids=a.get('report_ids') or ([a['report_id']] if a.get('report_id') else [])
        reports=[]
        for rid in report_ids: reports.extend(await db.rows('SELECT id,status FROM r15_reports WHERE id=? AND project_id=?',(rid,a['project_id'])))
        ev=json.loads(a.get('evidence_check_json') or '{}')
        if any(j['status'] not in TERMINAL for j in jobs) or pending[0]['n'] or len(reports)!=len(report_ids) or any(r['status']!='approved' for r in reports) or ev.get('status')!='valid':
            raise AssessmentError('Closure blocked: jobs, approvals, both report approvals or evidence integrity are incomplete.')
        closure={'assessment_id':assessment_id,'project_id':a['project_id'],'jobs':len(jobs),'job_statuses':{s:sum(1 for j in jobs if j['status']==s) for s in sorted({j['status'] for j in jobs})},'pending_approvals':pending[0]['n'],'report_ids':report_ids,'report_statuses':reports,'evidence_integrity':ev,'closed_by':actor_id}
        await db.execute("UPDATE r174_assessments SET current_stage='closed',status='closed',closure_json=?,closed_at=CURRENT_TIMESTAMP,updated_at=CURRENT_TIMESTAMP WHERE id=?",(json.dumps(closure),assessment_id))
        await _event(assessment_id,'closure','closed',closure)
        return {'assessment_id':assessment_id,'stage':'closed','status':'closed','summary':closure}
    next_stage=STAGES[STAGES.index(stage)+1]
    await db.execute('UPDATE r174_assessments SET current_stage=?,status=\'active\',updated_at=CURRENT_TIMESTAMP WHERE id=?',(next_stage,assessment_id))
    await _event(assessment_id,next_stage,'entered',{'from_stage':stage})
    return {'assessment_id':assessment_id,'completed_stage':stage,'current_stage':next_stage,'status':'active'}

async def verify_events(assessment_id:str):
    events=await db.rows('SELECT sequence,stage,event_type,payload_json,payload_sha256,previous_hash FROM r174_stage_events WHERE assessment_id=? ORDER BY sequence',(assessment_id,))
    previous='0'*64; errors=[]
    for index,event in enumerate(events,1):
        raw=event['payload_json']; payload_hash=hashlib.sha256(raw.encode()).hexdigest()
        expected=hashlib.sha256((previous+payload_hash+event['stage']+event['event_type']).encode()).hexdigest()
        if event['sequence']!=index or event['previous_hash']!=previous or event['payload_sha256']!=expected:
            errors.append({'sequence':event['sequence'],'reason':'chain_mismatch'})
        previous=event['payload_sha256']
    return {'valid':not errors,'records_checked':len(events),'errors':errors,'head_hash':previous}

async def timeline(assessment_id:str):
    a=await get_assessment(assessment_id)
    events=await db.rows('SELECT sequence,stage,event_type,payload_json,payload_sha256,previous_hash,created_at FROM r174_stage_events WHERE assessment_id=? ORDER BY sequence',(assessment_id,))
    latest={}
    for e in events:
        try:e['payload']=json.loads(e.pop('payload_json'))
        except Exception:e['payload']={}
        latest[e['stage']]=e
    links=await db.rows('SELECT l.stage,l.operation_key,l.attempt,j.id AS job_id,j.job_type,j.status,j.progress,j.current_operation,j.error_json,j.result_json FROM r174_job_links l JOIN r17_jobs j ON j.id=l.job_id WHERE l.assessment_id=? ORDER BY l.created_at',(assessment_id,))
    for j in links:
        for k in ('error_json','result_json'):
            try:j[k[:-5]]=json.loads(j[k]) if j[k] else None
            except Exception:j[k[:-5]]=None
            j.pop(k,None)
    stage_rows=[]
    for stage in STAGES:
        if stage=='closed' and a['current_stage']!='closed': continue
        ev=latest.get(stage); event_type=ev['event_type'] if ev else ''
        if event_type=='failed': state='failed'
        elif event_type=='rejected': state='rejected'
        elif event_type=='revoked': state='blocked'
        elif event_type=='skipped': state='skipped'
        elif stage=='reporting' and event_type=='drafts_generated': state='awaiting_review'
        elif stage==a['current_stage']: state='current'
        elif stage=='project' and event_type=='approved': state='completed'
        elif stage in ('discovery','assessment','validation','correlation') and event_type=='completed': state='completed'
        elif stage=='evidence' and event_type=='integrity_checked': state='completed' if ev.get('payload',{}).get('status')=='valid' else 'failed'
        elif stage=='reporting' and event_type=='report_approved': state='completed'
        elif stage=='closure' and event_type=='closed': state='completed'
        else: state='pending'
        stage_rows.append({'id':stage,'status':state,'last_event':event_type})
    reports=[]
    for rid in (a.get('report_ids') or ([a['report_id']] if a.get('report_id') else [])):
        reports.extend(await db.rows('SELECT id,title,report_type,status,content_sha256 FROM r15_reports WHERE id=? AND project_id=?',(rid,a['project_id'])))
    source_evidence=await db.rows('SELECT id,analysis_id,job_id,name,sha256,size_bytes,created_at FROM r174_source_evidence WHERE assessment_id=? ORDER BY id',(assessment_id,))
    project=await db.rows('SELECT p.id,p.name,p.client,p.status,p.scope,p.exclusions,p.authorization_document_id,d.status AS authorization_status,d.scope_host,d.valid_until,d.issuer,d.engagement_ref FROM assessment_projects p JOIN authorization_documents d ON d.id=p.authorization_document_id WHERE p.id=?',(a['project_id'],))
    members=await db.rows('SELECT u.username,u.display_name,m.role FROM r15_project_members m JOIN r15_users u ON u.id=m.user_id WHERE m.project_id=? ORDER BY m.role,u.username',(a['project_id'],))
    if project:
        project[0]['scope']=json.loads(project[0]['scope'] or '[]'); project[0]['exclusions']=json.loads(project[0]['exclusions'] or '[]')
    return {'assessment':a,'project':project[0] if project else None,'members':members,'stages':stage_rows,'jobs':links,'events':events,'report_id':a.get('report_id'),'reports':reports,'source_evidence':source_evidence}
