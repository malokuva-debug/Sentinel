"""SENTINEL R15 professional reporting, identity helpers and safe document exports."""
from __future__ import annotations
import hashlib, hmac, secrets, json, html, io, csv, re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

PBKDF2_ROUNDS=310_000
MAX_EVIDENCE_BYTES=12*1024*1024
FRAMEWORKS={
 'ISO27001':{'A.5.15':'Access control','A.5.16':'Identity management','A.5.17':'Authentication information','A.8.8':'Management of technical vulnerabilities','A.8.9':'Configuration management','A.8.15':'Logging','A.8.16':'Monitoring activities','A.8.20':'Network security','A.8.24':'Use of cryptography'},
 'NIST_CSF_2.0':{'GV.RR':'Roles, responsibilities and authorities','ID.AM':'Asset Management','ID.RA':'Risk Assessment','PR.AA':'Identity Management, Authentication and Access Control','PR.PS':'Platform Security','DE.CM':'Continuous Monitoring','RS.MA':'Incident Management','RC.RP':'Incident Recovery Plan Execution'},
 'CIS_CONTROLS_8.1':{'1':'Inventory and Control of Enterprise Assets','2':'Inventory and Control of Software Assets','4':'Secure Configuration of Enterprise Assets and Software','5':'Account Management','6':'Access Control Management','7':'Continuous Vulnerability Management','8':'Audit Log Management','12':'Network Infrastructure Management','16':'Application Software Security'},
 'OWASP_ASVS_5':{'V1':'Encoding and Sanitization','V2':'Validation and Business Logic','V3':'Web Frontend Security','V4':'API and Web Service','V5':'File Handling','V6':'Authentication','V7':'Session Management','V8':'Authorization','V9':'Self-contained Tokens','V10':'OAuth and OIDC','V11':'Cryptography','V12':'Secure Communication','V13':'Configuration'},
 'OWASP_API_TOP10_2023':{'API1':'Broken Object Level Authorization','API2':'Broken Authentication','API3':'Broken Object Property Level Authorization','API4':'Unrestricted Resource Consumption','API5':'Broken Function Level Authorization','API6':'Unrestricted Access to Sensitive Business Flows','API7':'Server Side Request Forgery','API8':'Security Misconfiguration','API9':'Improper Inventory Management','API10':'Unsafe Consumption of APIs'},
 'MITRE_ATTACK':{'T1190':'Exploit Public-Facing Application','T1078':'Valid Accounts','T1110':'Brute Force','T1059':'Command and Scripting Interpreter','T1068':'Exploitation for Privilege Escalation','T1021':'Remote Services','T1046':'Network Service Discovery','T1552':'Unsecured Credentials','T1562':'Impair Defenses','T1071':'Application Layer Protocol','T1041':'Exfiltration Over C2 Channel','T1486':'Data Encrypted for Impact','TA0001':'Initial Access','TA0002':'Execution','TA0004':'Privilege Escalation','TA0005':'Defense Evasion','TA0006':'Credential Access','TA0007':'Discovery','TA0008':'Lateral Movement','TA0010':'Exfiltration','TA0040':'Impact'}
}

def password_hash(password:str)->str:
    salt=secrets.token_bytes(16); dk=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,PBKDF2_ROUNDS)
    return f"pbkdf2_sha256${PBKDF2_ROUNDS}${salt.hex()}${dk.hex()}"

def verify_password(password:str,encoded:str)->bool:
    try:
        algo,rounds,salt,digest=encoded.split('$'); actual=hashlib.pbkdf2_hmac(algo.split('_')[-1],password.encode(),bytes.fromhex(salt),int(rounds)).hex()
        return hmac.compare_digest(actual,digest)
    except Exception:return False

def token_hash(token:str)->str:return hashlib.sha256(token.encode()).hexdigest()
def new_token()->str:return secrets.token_urlsafe(40)
def expiry(days:int=12)->str:return (datetime.now(timezone.utc)+timedelta(days=days)).isoformat()
def valid_expiry(value:str)->bool:
    try:
        parsed=datetime.fromisoformat(value.replace('Z','+00:00'))
        if len(value.strip())==10:parsed=parsed.replace(hour=23,minute=59,second=59,tzinfo=timezone.utc)
        elif parsed.tzinfo is None:parsed=parsed.replace(tzinfo=timezone.utc)
        return parsed>datetime.now(timezone.utc)
    except Exception:return False

def esc(x:Any)->str:return html.escape(str(x if x is not None else ''),quote=True)
def build_html(report:dict)->str:
    sections=[]
    for key,title in [('executive_summary','Executive summary'),('scope','Scope'),('methodology','Methodology'),('overall_risk','Overall risk'),('critical_findings','Critical findings'),('risk_methodology','Risk rating method'),('business_impact','Business impact'),('recommendations','Recommendations'),('confirmed_findings','Confirmed findings'),('unconfirmed_findings','Unconfirmed findings'),('limitations','Limitations'),('findings','Technical findings'),('compliance','Control mappings'),('comparison','Assessment comparison')]:
        value=report.get(key)
        if value in (None,'',[],{}):continue
        if isinstance(value,list):
            if key=='compliance': body='<ul>'+''.join(f"<li>{esc(x.get('framework'))} {esc(x.get('control_id'))} — {esc(x.get('control_name'))}</li>" for x in value)+'</ul>'
            elif key in ('findings','confirmed_findings','unconfirmed_findings'): body=''.join(f"<article><h3>{esc(f.get('title'))}</h3><p><b>Source:</b> {esc(f.get('source',''))} · <b>Severity:</b> {esc(f.get('severity'))} · <b>Confidence:</b> {esc(f.get('confidence'))} · <b>Status:</b> {esc(f.get('status'))}</p><p>{esc(f.get('summary'))}</p><p><b>Asset:</b> {esc(f.get('asset'))}</p><p><b>Impact:</b> {esc(f.get('business_impact'))}</p><p><b>Remediation:</b> {esc(f.get('remediation'))}</p><p><b>Evidence:</b> {esc('; '.join(str(e.get('name'))+' SHA256 '+str(e.get('sha256')) for e in f.get('evidence',[])))}</p></article>" for f in value)
            else: body='<ul>'+''.join(f'<li>{esc(x)}</li>' for x in value)+'</ul>'
        elif isinstance(value,dict):body='<pre>'+esc(json.dumps(value,indent=2))+'</pre>'
        else:body='<p>'+esc(value)+'</p>'
        sections.append(f'<section><h2>{esc(title)}</h2>{body}</section>')
    return '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>'+esc(report.get('title','SENTINEL Assessment'))+'</title><style>body{font:15px/1.6 Arial,sans-serif;max-width:980px;margin:40px auto;padding:0 24px;color:#20242a}h1{border-bottom:3px solid #bd9a4b;padding-bottom:14px}h2{margin-top:32px;color:#263344}article{border:1px solid #ddd;padding:16px;margin:16px 0;break-inside:avoid}pre{white-space:pre-wrap;background:#f4f5f6;padding:14px}footer{margin-top:48px;color:#666;font-size:12px}</style></head><body><h1>'+esc(report.get('title','SENTINEL Assessment'))+'</h1><p>'+esc(report.get('client',''))+' · '+esc(report.get('generated_at',''))+'</p>'+''.join(sections)+'<footer>Confidential · Automated observations require professional validation. Control mappings are indicative and do not constitute certification.</footer></body></html>'

def export_bytes(report:dict,fmt:str)->tuple[bytes,str,str]:
    fmt=fmt.lower()
    if fmt=='json':return json.dumps(report,indent=2,ensure_ascii=False).encode(),'application/json','json'
    if fmt=='html':return build_html(report).encode(),'text/html; charset=utf-8','html'
    if fmt=='csv':
        out=io.StringIO(); fields=['id','source','title','severity','confidence','status','asset','summary','business_impact','reproduction','remediation','references','evidence','compliance']; w=csv.DictWriter(out,fieldnames=fields,extrasaction='ignore');w.writeheader()
        for finding in report.get('findings',[]):
            row={k:finding.get(k,'') for k in fields}
            for key,value in row.items():
                if isinstance(value,(dict,list)):value=json.dumps(value,ensure_ascii=False)
                value=str(value)
                if value.lstrip().startswith(('=','+','-','@','\t','\r')):value="'"+value
                row[key]=value
            w.writerow(row)
        return out.getvalue().encode('utf-8-sig'),'text/csv; charset=utf-8','csv'
    if fmt=='pdf':
        try:
            from reportlab.lib.pagesizes import A4
            from reportlab.platypus import SimpleDocTemplate,Paragraph,Spacer,Table,TableStyle,KeepTogether
            from reportlab.lib.styles import getSampleStyleSheet,ParagraphStyle
            from reportlab.lib import colors
            from reportlab.lib.units import mm
        except ImportError as e:raise RuntimeError('PDF export requires reportlab; install backend requirements.') from e
        b=io.BytesIO();doc=SimpleDocTemplate(b,pagesize=A4,rightMargin=18*mm,leftMargin=18*mm,topMargin=18*mm,bottomMargin=18*mm); styles=getSampleStyleSheet(); story=[Paragraph(esc(report.get('title','SENTINEL Assessment')),styles['Title']),Paragraph(esc(report.get('client',''))+' · '+esc(report.get('generated_at','')),styles['Normal']),Spacer(1,8*mm)]
        for key,title in [('executive_summary','Executive summary'),('scope','Scope'),('methodology','Methodology'),('overall_risk','Overall risk'),('critical_findings','Critical findings'),('risk_methodology','Risk rating method'),('business_impact','Business impact'),('recommendations','Recommendations')]:
            v=report.get(key)
            if not v:continue
            story.append(Paragraph(esc(title),styles['Heading2']))
            vals=v if isinstance(v,list) else [v]
            for item in vals:story.append(Paragraph('• '+esc(item) if isinstance(v,list) else esc(item),styles['BodyText']))
        story.append(Paragraph('Technical findings',styles['Heading2']))
        for f in report.get('findings',[]):
            story.append(KeepTogether([Paragraph(esc(f.get('title')),styles['Heading3']),Paragraph(f"{esc(f.get('source',''))} · {esc(f.get('severity'))} · {esc(f.get('confidence'))} confidence · Retest: {esc(f.get('status'))}",styles['BodyText']),Paragraph(esc(f.get('summary')),styles['BodyText']),Paragraph('<b>Asset:</b> '+esc(f.get('asset')),styles['BodyText']),Paragraph('<b>Business impact:</b> '+esc(f.get('business_impact')),styles['BodyText']),Paragraph('<b>Reproduction:</b> '+esc(f.get('reproduction')),styles['BodyText']),Paragraph('<b>Remediation:</b> '+esc(f.get('remediation')),styles['BodyText']),Paragraph('<b>References:</b> '+esc(', '.join(f.get('references',[]))),styles['BodyText']),Paragraph('<b>Evidence:</b> '+esc('; '.join(str(e.get('name'))+' SHA256 '+str(e.get('sha256')) for e in f.get('evidence',[]))),styles['BodyText']),Spacer(1,4*mm)]))
        if report.get('compliance'):
            story.append(Paragraph('Control mappings',styles['Heading2']))
            for item in report['compliance']:story.append(Paragraph(esc(item.get('framework'))+' '+esc(item.get('control_id'))+' — '+esc(item.get('control_name')),styles['BodyText']))
        story.append(Paragraph('Control mappings are indicative and do not constitute certification.',styles['Italic']));doc.build(story);return b.getvalue(),'application/pdf','pdf'
    if fmt=='docx':
        try:from docx import Document
        except ImportError as e:raise RuntimeError('DOCX export requires python-docx; install backend requirements.') from e
        d=Document();d.add_heading(report.get('title','SENTINEL Assessment'),0);d.add_paragraph(f"{report.get('client','')} · {report.get('generated_at','')}")
        for key,title in [('executive_summary','Executive summary'),('scope','Scope'),('methodology','Methodology'),('overall_risk','Overall risk'),('critical_findings','Critical findings'),('risk_methodology','Risk rating method'),('business_impact','Business impact'),('recommendations','Recommendations')]:
            v=report.get(key)
            if not v:continue
            d.add_heading(title,level=1)
            for item in (v if isinstance(v,list) else [v]):d.add_paragraph(str(item),style='List Bullet' if isinstance(v,list) else 'Normal')
        d.add_heading('Technical findings',level=1)
        for f in report.get('findings',[]):
            d.add_heading(f.get('title','Finding'),level=2)
            for label,key in [('Source','source'),('Severity','severity'),('Confidence','confidence'),('Retest status','status'),('Affected asset','asset'),('Details','summary'),('Business impact','business_impact'),('Reproduction','reproduction'),('Remediation','remediation')]:d.add_paragraph(f'{label}: {f.get(key,"—")}')
            d.add_paragraph('References: '+', '.join(f.get('references',[])));d.add_paragraph('Evidence: '+'; '.join(str(e.get('name'))+' SHA256 '+str(e.get('sha256')) for e in f.get('evidence',[])))
        if report.get('compliance'):
            d.add_heading('Control mappings',level=1)
            for item in report['compliance']:d.add_paragraph(f"{item.get('framework')} {item.get('control_id')} — {item.get('control_name')}",style='List Bullet')
        d.add_paragraph('Control mappings are indicative and do not constitute certification.')
        b=io.BytesIO();d.save(b);return b.getvalue(),'application/vnd.openxmlformats-officedocument.wordprocessingml.document','docx'
    raise ValueError('Supported formats: pdf, html, docx, csv, json.')
