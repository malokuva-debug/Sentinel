import asyncio, json, re, shutil, time, uuid, hashlib
from pathlib import Path
from urllib.parse import urlparse
import httpx
from .config import MAX_SCAN_SECONDS, MAX_REQUEST_RATE, MAX_NUCLEI_RATE, SAFE_NUCLEI_TEMPLATES
from .db import execute, audit, rows
from .process_runner import run_bounded

TOOLS={
 'dns':{'binary':None,'description':'Passive DNS resolution and certificate-transparency observations','category':'recon','mode':'passive'},
 'subfinder':{'binary':'subfinder','description':'Passive subdomain enumeration; discovered names are never scanned automatically','category':'recon','mode':'passive'},
 'nmap':{'binary':'nmap','description':'Conservative TCP service discovery and version identification','category':'network','mode':'active'},
 'whatweb':{'binary':'whatweb','description':'Low-aggression web technology fingerprinting','category':'web','mode':'active'},
 'httpx':{'binary':'httpx','description':'HTTP response, title, technology and TLS metadata','category':'web','mode':'active'},
 'wafw00f':{'binary':'wafw00f','description':'Web application firewall fingerprinting','category':'web','mode':'active'},
 'testssl':{'binary':'testssl.sh','description':'TLS configuration and protocol inspection','category':'web','mode':'active'},
 'zap':{'binary':'zap-baseline.py','description':'OWASP ZAP passive baseline assessment','category':'web','mode':'active'},
 'nuclei':{'binary':'nuclei','description':'Reviewed non-intrusive templates only','category':'web','mode':'active'}
}
ALLOWED_MODULES=set(TOOLS)

class ScanManager:
 def __init__(self): self.tasks={}; self.listeners={}; self.cancel_flags={}
 async def emit(self,sid,kind,message,progress=None,stage=None):
  payload={'type':kind,'message':message,'progress':progress,'stage':stage,'scan_id':sid,'time':time.time()}
  for q in list(self.listeners.get(sid,[])):
   try: q.put_nowait(payload)
   except asyncio.QueueFull: pass
 async def subscribe(self,sid):
  q=asyncio.Queue(maxsize=200); self.listeners.setdefault(sid,[]).append(q); return q
 def unsubscribe(self,sid,q):
  if q in self.listeners.get(sid,[]): self.listeners[sid].remove(q)
 async def cancel(self,sid):
  self.cancel_flags[sid]=True
  task=self.tasks.get(sid)
  if task and not task.done(): task.cancel()
  await audit('scan.cancel_requested',sid)
 async def run(self,sid,target_id,url,host,modules):
  start=time.monotonic(); findings=[]
  try:
   await execute('UPDATE scans SET status=? WHERE id=?',('running',sid))
   await self.emit(sid,'status','Scan started',0,'preflight')
   for idx,mod in enumerate(modules):
    if self.cancel_flags.get(sid): raise asyncio.CancelledError()
    if time.monotonic()-start>MAX_SCAN_SECONDS: raise TimeoutError('Maximum scan duration exceeded')
    pct=int(idx/len(modules)*90)+5
    await self.emit(sid,'stage',f'Running {mod}',pct,mod)
    result=await self.run_module(mod,url,host,sid)
    findings.extend(result)
    for f in result:
     finding_id=await execute('INSERT INTO findings(scan_id,tool,severity,title,detail,evidence) VALUES(?,?,?,?,?,?)',(sid,mod,f['severity'],f['title'],f['detail'],f.get('evidence','')))
     asset=await rows("SELECT id FROM assets WHERE asset_type='web' AND identifier=? LIMIT 1",(host,))
     content=(f.get('evidence') or f.get('detail') or '')[:50000]
     if content:
      await execute('INSERT INTO evidence(asset_id,scan_id,finding_id,evidence_type,source_tool,title,content,content_sha256) VALUES(?,?,?,?,?,?,?,?)',((asset[0]['id'] if asset else None),sid,finding_id,'scanner_observation',mod,f['title'],content,hashlib.sha256(content.encode()).hexdigest()))
    await self.emit(sid,'log',f'{mod}: completed; {len(result)} finding(s)',pct+int(85/len(modules)),mod)
   await execute('UPDATE scans SET status=?,finished_at=CURRENT_TIMESTAMP WHERE id=?',('completed',sid))
   await audit('scan.completed',sid)
   await self.emit(sid,'complete',f'Scan completed. {len(findings)} finding(s) recorded.',100,'complete')
  except asyncio.CancelledError:
   await execute('UPDATE scans SET status=?,finished_at=CURRENT_TIMESTAMP WHERE id=?',('cancelled',sid)); await self.emit(sid,'cancelled','Scan cancelled by operator.',None,'cancelled'); await audit('scan.cancelled',sid)
  except Exception as e:
   msg=f'{type(e).__name__}: {e}'
   await execute('UPDATE scans SET status=?,error=?,finished_at=CURRENT_TIMESTAMP WHERE id=?',('failed',msg,sid)); await self.emit(sid,'error',msg,None,'error'); await audit('scan.failed',sid)
 async def run_cmd(self,cmd,timeout=180):
  from .tool_registry import require_verified_tool
  executable=Path(str(cmd[0])).name
  tool_ids={'nmap':'nmap','subfinder':'subfinder','whatweb':'whatweb','httpx':'httpx','wafw00f':'wafw00f','testssl.sh':'testssl','zap-baseline.py':'zap','nuclei':'nuclei'}
  tool_id=tool_ids.get(executable)
  if tool_id: require_verified_tool(tool_id)
  result=await run_bounded(cmd,timeout=timeout,max_output_bytes=2*1024*1024)
  return result.output
 async def run_module(self,mod,url,host,sid):
  parsed=urlparse(url); base=f'{parsed.scheme}://{parsed.netloc}'
  if mod=='dns':
   results=[]
   try:
    infos=__import__('socket').getaddrinfo(host,None); ips=sorted({x[4][0] for x in infos})
    results.extend([{'severity':'info','title':'DNS address record','detail':f'{host} resolves to {ip}'} for ip in ips])
   except Exception as e: results.append({'severity':'low','title':'DNS resolution observation','detail':str(e)})
   try:
    async with httpx.AsyncClient(timeout=12,follow_redirects=False) as c:
     r=await c.get('https://crt.sh/',params={'q':f'%.{host}','output':'json'}); r.raise_for_status(); certs=r.json()
    names=sorted({n.strip().lower() for x in certs[:300] for n in x.get('name_value','').splitlines() if n.strip().lower().endswith('.'+host) or n.strip().lower()==host})
    results.extend([{'severity':'info','title':'Certificate transparency hostname','detail':n+' (passive CT observation; not automatically scanned)'} for n in names[:100]])
   except Exception as e: results.append({'severity':'info','title':'Certificate transparency lookup unavailable','detail':str(e)[:500]})
   return results
  if mod=='subfinder':
   if not shutil.which('subfinder'): raise RuntimeError('subfinder is not installed')
   try: __import__('ipaddress').ip_address(host); return [{'severity':'info','title':'Passive subdomain enumeration skipped','detail':'Subfinder requires a DNS domain, not an IP address.'}]
   except ValueError: pass
   out=await self.run_cmd(['subfinder','-d',host,'-silent','-max-time','3','-timeout','5'],90)
   names=sorted({x.strip().lower() for x in out.splitlines() if x.strip() and (x.strip().lower()==host or x.strip().lower().endswith('.'+host))})
   return [{'severity':'info','title':'Passive subdomain discovered','detail':n+' (not automatically scanned; add separately after scope approval)'} for n in names[:200]]
  if mod=='wafw00f':
   if not shutil.which('wafw00f'): raise RuntimeError('wafw00f is not installed')
   out=await self.run_cmd(['wafw00f',url],90)
   return [{'severity':'info','title':'WAF fingerprint observation','detail':line[:1200]} for line in out.splitlines() if line.strip() and ('is behind' in line.lower() or 'no waf' in line.lower() or 'waf' in line.lower())][:15]
  if mod=='nmap':
   if not shutil.which('nmap'): raise RuntimeError('nmap is not installed')
   out=await self.run_cmd(['nmap','-sV','-T2','--top-ports','100','--version-light','--max-retries','1','--host-timeout','120s',host],150)
   return self.parse_nmap(out)
  if mod=='whatweb':
   out=await self.run_cmd(['whatweb','--aggression=1','--color=never',url],90)
   return [{'severity':'info','title':'Technology fingerprint','detail':line[:1500]} for line in out.splitlines() if line.strip()][:20]
  if mod=='httpx':
   out=await self.run_cmd(['httpx','-u',url,'-silent','-status-code','-title','-tech-detect','-web-server','-tls-grab','-no-fallback','-timeout','8','-retries','0','-rate-limit',str(MAX_REQUEST_RATE)],90)
   return [{'severity':'info','title':'HTTP service fingerprint','detail':line[:1500]} for line in out.splitlines() if line.strip()][:10]
  if mod=='testssl':
   out=await self.run_cmd(['testssl.sh','--fast','--warnings','off','--color','0',base],180)
   return self.parse_testssl(out)
  if mod=='zap':
   if not shutil.which('zap-baseline.py'): raise RuntimeError('zap-baseline.py not found. Install OWASP ZAP and add its baseline script to PATH.')
   out=await self.run_cmd(['zap-baseline.py','-t',url,'-m','2','-T','5','-I','-J',f'/tmp/sentinel-zap-{sid}.json'],240)
   return self.parse_zap(Path(f'/tmp/sentinel-zap-{sid}.json')) + [{'severity':'info','title':'ZAP baseline summary','detail':x[:1200]} for x in out.splitlines() if 'WARN' in x or 'FAIL' in x][:10]
  if mod=='nuclei':
   template=Path(SAFE_NUCLEI_TEMPLATES)
   if not template.is_dir() or not any(template.rglob('*.yaml')): raise RuntimeError(f'No safe Nuclei templates found in {template}. Add reviewed, non-intrusive templates.')
   out=await self.run_cmd(['nuclei','-u',url,'-t',str(template),'-severity','info,low,medium','-rl',str(MAX_NUCLEI_RATE),'-c','1','-timeout','8','-retries','0','-no-interactsh','-disable-update-check','-jsonl','-silent'],240)
   return self.parse_nuclei(out)
  raise RuntimeError('Unknown scanner module')
 def parse_nmap(self,out):
  return [{'severity':'info','title':'Nmap service observation','detail':x.strip()} for x in out.splitlines() if '/tcp' in x and ('open' in x or 'filtered' in x)][:30]
 def parse_testssl(self,out):
  arr=[]
  for line in out.splitlines():
   if re.search(r'\b(OK|WARN|VULNERABLE|NOT offered|offered)\b',line,re.I):
    sev='medium' if re.search(r'WARN|VULNERABLE|\bNOT\s+ok\b',line,re.I) else 'info'
    arr.append({'severity':sev,'title':'TLS configuration observation','detail':line[:1500]})
  return arr[:60]
 def parse_nuclei(self,out):
  arr=[]
  for line in out.splitlines():
   try:
    x=json.loads(line); info=x.get('info',{}); arr.append({'severity':info.get('severity','info'),'title':info.get('name') or x.get('template-id','Nuclei finding'),'detail':f"Template: {x.get('template-id')} | Matched: {x.get('matched-at')} | {info.get('description','')}",'evidence':line[:3000]})
   except Exception: continue
  return arr[:100]
 def parse_zap(self,path):
  if not path.exists(): return []
  try: data=json.loads(path.read_text())
  except Exception: return []
  arr=[]
  for site in data.get('site',[]):
   for alert in site.get('alerts',[]):
    risk=alert.get('riskdesc','Informational').lower(); sev='high' if 'high' in risk else 'medium' if 'medium' in risk else 'low' if 'low' in risk else 'info'
    arr.append({'severity':sev,'title':alert.get('name','ZAP alert'),'detail':(alert.get('desc','')+' '+alert.get('solution',''))[:3000],'evidence':json.dumps(alert.get('instances',[])[:3])[:3000]})
  return arr[:100]

manager=ScanManager()
