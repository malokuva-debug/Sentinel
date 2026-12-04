"""R13 defensive log normalization, ATT&CK mapping and evidence integrity helpers."""
from __future__ import annotations
import hashlib, json, re, shlex
from datetime import datetime, timezone
from typing import Any

SECRET_RE=re.compile(r'(?i)(password|passwd|token|api[_-]?key|authorization|secret)=([^\s,;]+)')
ATTACK={
 'T1110':('Brute Force','Credential Access'), 'T1078':('Valid Accounts','Initial Access, Persistence, Privilege Escalation, Defense Evasion'),
 'T1021':('Remote Services','Lateral Movement'), 'T1059':('Command and Scripting Interpreter','Execution'),
 'T1562':('Impair Defenses','Defense Evasion'), 'T1046':('Network Service Discovery','Discovery'),
 'T1190':('Exploit Public-Facing Application','Initial Access'), 'T1053':('Scheduled Task/Job','Execution, Persistence'),
}
def sha256(raw:bytes)->str:return hashlib.sha256(raw).hexdigest()
def redact(s:str)->str:return SECRET_RE.sub(lambda m:m.group(1)+'=[REDACTED]',s)[:20000]
def parse_log(text:str, source_type:str='auto')->dict:
 if not isinstance(text,str) or len(text.encode('utf-8'))>5_000_000: raise ValueError('Log input must be text no larger than 5 MB.')
 events=[]; errors=0
 if source_type in ('windows_xml','xml') or (source_type=='auto' and text.lstrip().startswith('<Event')):
  import xml.etree.ElementTree as ET
  try:
   root=ET.fromstring(text); nodes=[root] if root.tag.endswith('Event') else [x for x in root.iter() if x.tag.endswith('Event')]
   for i,node in enumerate(nodes,1):
    system=next((x for x in node if x.tag.endswith('System')),None);data=next((x for x in node if x.tag.endswith('EventData')),None)
    def childval(parent,suffix):
     if parent is None:return None
     el=next((x for x in parent.iter() if x.tag.endswith(suffix)),None)
     return (el.attrib.get('SystemTime') or el.text or el.attrib.get('Name')) if el is not None else None
    vals={x.attrib.get('Name','Data'+str(j)):x.text for j,x in enumerate(list(data) if data is not None else [])}
    events.append({'line':i,'timestamp':childval(system,'TimeCreated'),'host':childval(system,'Computer'),'user':vals.get('TargetUserName') or vals.get('SubjectUserName'),'source':childval(system,'Provider'),'event_id':childval(system,'EventID'),'event_type':'windows_event','severity':'info','message':redact(json.dumps(vals,ensure_ascii=True))})
   return {'events':events,'count':len(events),'parse_errors':0,'format':'windows_xml','parser':'sentinel-r13-normalizer-v1','limitations':['EVTX binary files must be exported to XML/CSV first.','Timezone and clock-skew normalization are not inferred.']}
  except Exception as exc: raise ValueError('Invalid Windows Event XML export.') from exc
 if source_type in ('windows_csv','csv'):
  import csv,io
  try:
   for i,row in enumerate(csv.DictReader(io.StringIO(text)),1):
    low={str(k).strip().lower():v for k,v in row.items() if k}
    events.append({'line':i,'timestamp':low.get('timecreated') or low.get('timestamp') or low.get('date'),'host':low.get('computer') or low.get('hostname'),'user':low.get('targetusername') or low.get('user'),'source':low.get('provider') or low.get('source'),'event_id':low.get('id') or low.get('eventid'),'event_type':'windows_event' if ('eventid' in low or 'id' in low) else 'log_line','severity':low.get('level') or low.get('severity') or 'info','message':redact(json.dumps(low,ensure_ascii=True))})
   return {'events':events,'count':len(events),'parse_errors':0,'format':'windows_csv','parser':'sentinel-r13-normalizer-v1','limitations':['CSV column names vary by exporter; unmapped columns remain in the redacted message.','EVTX binary parsing is not included.']}
  except Exception as exc: raise ValueError('Invalid CSV log export.') from exc
 for n,line in enumerate(text.splitlines(),1):
  if not line.strip(): continue
  item={'line':n,'timestamp':None,'host':None,'user':None,'source':source_type,'event_type':'log_line','severity':'info','message':redact(line)}
  try:
   j=json.loads(line)
   if isinstance(j,dict):
    item.update({k:j[k] for k in ('timestamp','host','user','source','event_type','severity','message','event_id','src_ip','dst_ip') if k in j and isinstance(j[k],(str,int,float))})
    if isinstance(item.get('message'),str): item['message']=redact(item['message'])
  except Exception:
   # RFC3164/RFC5424-ish syslog, ISO timestamps, nginx/apache combined, auth messages.
   m=re.match(r'^(\w{3}\s+\d+\s+[\d:]+)\s+(\S+)\s+(.*)$',line)
   if m: item.update(timestamp=m.group(1),host=m.group(2),message=redact(m.group(3)))
   else:
    m=re.match(r'^(\d{4}-\d\d-\d\d[T ][^ ]+)\s+(.*)$',line)
    if m:item.update(timestamp=m.group(1),message=redact(m.group(2)))
   um=re.search(r'(?:user|for|account)[= :]+([A-Za-z0-9_.@\\-]+)',line,re.I)
   if um:item['user']=um.group(1)
   ip=re.search(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',line)
   if ip:item['src_ip']=ip.group(0)
   if re.search(r'failed|failure|denied|invalid|unauthorized',line,re.I):item['severity']='warning';item['event_type']='authentication_failure' if re.search(r'auth|login|password|ssh',line,re.I) else 'security_warning'
   elif re.search(r'error|critical|fatal',line,re.I):item['severity']='error'
  events.append(item)
 if not events and text.strip(): errors=1
 return {'events':events,'count':len(events),'parse_errors':errors,'format':source_type,'parser':'sentinel-r13-normalizer-v1','limitations':['Windows EVTX binary parsing requires an external validated parser; supply exported JSON/CSV/XML events.','Timestamps are preserved as supplied; timezone normalization requires an explicit source timezone.']}
def map_attack(findings:list[dict])->list[dict]:
 out=[]
 for f in findings[:2000]:
  text=' '.join(str(f.get(k,'')) for k in ('title','detail','event_type','message')).lower()
  ids=[]
  if any(x in text for x in ('failed login','authentication failure','brute force')):ids=['T1110']
  if any(x in text for x in ('remote service','rdp','ssh login')):ids+=['T1021']
  if any(x in text for x in ('powershell','command execution','shell command')):ids+=['T1059']
  if any(x in text for x in ('port scan','service discovery','network scan')):ids+=['T1046']
  if any(x in text for x in ('public-facing','sql injection','remote code execution')):ids+=['T1190']
  if any(x in text for x in ('scheduled task','cron job')):ids+=['T1053']
  for tid in dict.fromkeys(ids):
   name,tactic=ATTACK[tid];out.append({'technique_id':tid,'technique':name,'tactic':tactic,'source_finding':f.get('id'),'evidence':str(f.get('evidence') or f.get('message') or f.get('title',''))[:1000],'confidence':'low' if f.get('theoretical') else 'medium','status':'candidate_mapping','verified':False})
 return out
def make_rule(name:str,field:str,operator:str,value:str)->dict:
 if field not in {'event_type','severity','source','user','message'} or operator not in {'contains','equals'}:raise ValueError('Unsupported detection rule field/operator.')
 if not name.strip() or len(value)>200:raise ValueError('Rule name/value invalid.')
 return {'title':name.strip()[:120],'condition':{'field':field,'operator':operator,'value':value},'format':'sentinel-r13-rule-v1','status':'draft','note':'Generic normalized-event rule; export to a SIEM only after platform-specific review.'}
def validate_rule(rule:dict,events:list[dict])->dict:
 c=rule.get('condition',{});field=c.get('field');op=c.get('operator');v=str(c.get('value','')).lower()
 if field not in {'event_type','severity','source','user','message'} or op not in {'contains','equals'}:raise ValueError('Invalid rule condition.')
 hits=[]
 for e in events:
  x=str(e.get(field,'')).lower(); ok=(v in x) if op=='contains' else (v==x)
  if ok:hits.append({'line':e.get('line'),'timestamp':e.get('timestamp'),'event_type':e.get('event_type'),'message':redact(str(e.get('message','')))[:500]})
 return {'matched':len(hits),'total_events':len(events),'matches':hits[:500],'validation':'sample_log_only','detection_confirmed':False}
