"""R7 safe web/API assessment primitives. Passive by default; no exploit payloads."""
from __future__ import annotations
import hashlib, json, re
from urllib.parse import urlsplit, urljoin, urldefrag, parse_qsl, urlencode, urlunsplit
from html.parser import HTMLParser

SENSITIVE_HEADERS={'authorization','proxy-authorization','cookie','set-cookie','x-api-key','x-auth-token'}
SECRET_KEYS=re.compile(r'(token|secret|password|passwd|api[_-]?key|authorization|cookie|session)',re.I)
SAFE_METHODS={'GET','HEAD','OPTIONS'}
MAX_BODY=256_000
MAX_PAGES=100
MAX_HISTORY_BODY=64_000

class WebSecurityError(ValueError): pass

def normalize_base_url(url:str)->str:
    p=urlsplit(url.strip())
    if p.scheme not in ('http','https') or not p.hostname or p.username or p.password:
        raise WebSecurityError('Only credential-free HTTP(S) URLs are accepted.')
    if p.fragment: url=url.split('#',1)[0]
    return url.rstrip('/')

def same_origin(base:str, candidate:str)->bool:
    a,b=urlsplit(base),urlsplit(candidate)
    return (a.scheme,a.hostname,a.port or (443 if a.scheme=='https' else 80))==(b.scheme,b.hostname,b.port or (443 if b.scheme=='https' else 80))

def redact_url(url:str)->str:
    try:
        p=urlsplit(url); pairs=parse_qsl(p.query,keep_blank_values=True)
        safe=[(k,'[REDACTED]' if SECRET_KEYS.search(k) else v) for k,v in pairs]
        return urlunsplit((p.scheme,p.netloc,p.path,urlencode(safe),''))
    except Exception:
        return '[REDACTED_URL]'

def redact_headers(headers):
    out={}
    for k,v in dict(headers or {}).items():
        out[str(k)[:200]]='[REDACTED]' if str(k).lower() in SENSITIVE_HEADERS else (redact_url(str(v)) if str(k).lower()=='location' else redact_text(str(v),4000))
    return out

def redact_text(text:str, limit:int=MAX_HISTORY_BODY)->str:
    value=(text or '')[:limit]
    value=re.sub(r'(?i)(authorization\s*[:=]\s*)(bearer\s+)?[^\s,";]+',r'\1[REDACTED]',value)
    value=re.sub(r'(?i)((?:access|refresh|id)?_?token|api[_-]?key|password|secret)(["\']?\s*[:=]\s*["\']?)[^"\'\s&,}]+',r'\1\2[REDACTED]',value)
    value=re.sub(r'(?i)(sessionid|session|sid)=([^;\s]+)',r'\1=[REDACTED]',value)
    return value

def redact_json(value):
    if isinstance(value,dict): return {str(k):('[REDACTED]' if SECRET_KEYS.search(str(k)) else redact_json(v)) for k,v in value.items()}
    if isinstance(value,list): return [redact_json(x) for x in value[:1000]]
    if isinstance(value,str): return redact_text(value,20000)
    return value

class PageParser(HTMLParser):
    def __init__(self): super().__init__(); self.links=[]; self.forms=[]; self.scripts=[]; self.current=None
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=='a' and a.get('href'): self.links.append(a['href'])
        if tag=='script' and a.get('src'): self.scripts.append(a['src'])
        if tag=='form': self.current={'action':a.get('action',''),'method':a.get('method','GET').upper(),'fields':[]}; self.forms.append(self.current)
        if self.current is not None and tag in ('input','textarea','select','button'):
            self.current['fields'].append({'name':a.get('name'),'type':a.get('type','text')})
    def handle_endtag(self,tag):
        if tag=='form': self.current=None

def parse_page(url:str, html:str):
    parser=PageParser(); parser.feed(html[:MAX_BODY])
    routes=[]
    for raw in parser.links:
        candidate=urldefrag(urljoin(url,raw))[0]
        if candidate.startswith(('http://','https://')): routes.append(candidate)
    scripts=[urljoin(url,x) for x in parser.scripts if x and not x.startswith(('data:','javascript:'))]
    parameters=sorted({k for route in routes for k,_ in parse_qsl(urlsplit(route).query,keep_blank_values=True)})
    return {'links':list(dict.fromkeys(routes)),'scripts':list(dict.fromkeys(scripts)),'forms':parser.forms,'parameters':parameters}

def passive_checks(url:str,status:int,headers:dict,body:str='',forms=None):
    h={str(k).lower():str(v) for k,v in dict(headers).items()}; findings=[]
    checks=[('missing_hsts','Strict-Transport-Security','medium','Add HSTS after confirming HTTPS is deployed consistently.'),('missing_content_type_options','X-Content-Type-Options','low','Set X-Content-Type-Options: nosniff.'),('missing_frame_policy','Content-Security-Policy','medium','Set a restrictive frame-ancestors policy; X-Frame-Options may be used for legacy clients.'),('missing_referrer_policy','Referrer-Policy','low','Set a privacy-preserving Referrer-Policy.')]
    for key,header,severity,fix in checks:
        if header.lower() not in h and not (key=='missing_frame_policy' and 'x-frame-options' in h):
            findings.append({'check':key,'title':f'Missing {header}','severity':severity,'confidence':'high','evidence':f'{header} response header absent','remediation':fix})
    if 'access-control-allow-origin' in h and h['access-control-allow-origin']=='*' and h.get('access-control-allow-credentials','').lower()=='true':
        findings.append({'check':'cors_wildcard_credentials','title':'Potentially unsafe CORS policy','severity':'high','confidence':'medium','evidence':'Wildcard origin and credentials header observed. Browser enforcement and actual credential use require manual validation.','remediation':'Use an explicit allowlist of trusted origins; never combine wildcard origins with credentialed access.'})
    if status>=500: findings.append({'check':'server_error','title':'Server returned an HTTP 5xx response','severity':'info','confidence':'low','evidence':f'HTTP {status}; response content is not interpreted as proof of a vulnerability.','remediation':'Review server logs and error handling.'})
    # Passive, low-confidence indicators only; no attack payloads are generated.
    parsed=urlsplit(url); query=dict(parse_qsl(parsed.query,keep_blank_values=True))
    sensitive_param_names={k for k in query if SECRET_KEYS.search(k)}
    for key,value in query.items():
        if key in sensitive_param_names or not value or len(value)>80: continue
        if value in body:
            findings.append({'check':'reflected_input','title':'Request parameter is reflected in response','severity':'low','confidence':'low','parameter':key,'evidence':f'Parameter name {key!r} appears to be reflected. No script payload was sent or executed.','remediation':'Apply context-aware output encoding and validate reflected values.'})
            break
    sql_markers=('sql syntax','sqlite error','mysql_fetch','postgresql error','odbc sql','unterminated quoted string','ora-')
    if any(marker in body.lower() for marker in sql_markers):
        findings.append({'check':'database_error_disclosure','title':'Database error signature in response','severity':'medium','confidence':'low','evidence':'A database error-like string was observed; this does not establish SQL injection.','remediation':'Suppress detailed database errors from client responses and review parameterized query usage.'})
    param_names={k.lower() for k in query}
    if param_names & {'url','uri','callback','webhook','image','remote','fetch','target'}:
        findings.append({'check':'ssrf_parameter_surface','title':'Potential server-side fetch parameter','severity':'info','confidence':'low','parameter':sorted(param_names & {'url','uri','callback','webhook','image','remote','fetch','target'})[0],'evidence':'A URL-like parameter name is present; no server-side request was triggered.','remediation':'Use strict destination allowlists, block metadata/private ranges and validate redirects at the application layer.'})
    if param_names & {'file','path','document','download','template','include'}:
        findings.append({'check':'path_parameter_surface','title':'File/path-like parameter exposed','severity':'info','confidence':'low','parameter':sorted(param_names & {'file','path','document','download','template','include'})[0],'evidence':'A file/path-like parameter name is present; no traversal sequence was sent.','remediation':'Resolve paths beneath a fixed allowed directory and reject traversal after canonicalization.'})
    location=h.get('location')
    if location:
        target=urljoin(url,location)
        if not same_origin(url,target):
            findings.append({'check':'external_redirect','title':'Response redirects to an external origin','severity':'low','confidence':'low','evidence':'An external Location header was observed; redirect intent and parameter controllability require manual verification.','remediation':'Validate redirect destinations against an explicit same-origin or trusted-origin allowlist.'})
    for form in (forms or []):
        fields=form.get('fields',[]); names={str(x.get('name') or '').lower() for x in fields}
        if str(form.get('method','GET')).upper()=='POST' and not any(('csrf' in n or 'xsrf' in n or 'nonce' in n) for n in names):
            findings.append({'check':'csrf_token_not_observed','title':'POST form has no obvious anti-CSRF field','severity':'low','confidence':'low','evidence':'No commonly named CSRF token field was found in the parsed form; protection may be implemented elsewhere.','remediation':'Use framework CSRF protection and SameSite cookies for state-changing browser requests.'})
        if any(str(x.get('type','')).lower()=='file' for x in fields):
            findings.append({'check':'file_upload_surface','title':'File upload form discovered','severity':'info','confidence':'high','evidence':'A file input was found; upload validation and storage controls have not been tested.','remediation':'Validate content server-side, enforce size/type limits, store outside web root and scan files before use.'})
    if url.startswith('https://') and 'strict-transport-security' not in h: pass
    if 'set-cookie' in h and ('; secure' not in h['set-cookie'].lower() or '; httponly' not in h['set-cookie'].lower()):
        findings.append({'check':'cookie_flags','title':'Session cookie missing security attributes','severity':'medium','confidence':'medium','evidence':'Set-Cookie lacks Secure and/or HttpOnly. Cookie value is not retained.','remediation':'Set Secure, HttpOnly and an appropriate SameSite attribute for session cookies.'})
    return findings

def finding_fingerprint(project_id:int, asset_id:int, url:str, method:str, check:str, parameter:str=''):
    raw='|'.join((str(project_id),str(asset_id),url,method.upper(),check,parameter))
    return hashlib.sha256(raw.encode()).hexdigest()

def parse_api_document(doc:dict, kind:str):
    if kind=='postman':
        out=[]
        def walk(items):
            for item in items or []:
                if 'request' in item:
                    req=item['request']; u=req.get('url',{})
                    raw=u.get('raw') if isinstance(u,dict) else u
                    out.append({'name':item.get('name','Request'),'method':str(req.get('method','GET')).upper(),'url':raw or '', 'source':'postman'})
                walk(item.get('item',[]))
        walk(doc.get('item',[])); return out
    if kind=='graphql':
        operations=doc.get('operations',[])
        if not isinstance(operations,list): raise WebSecurityError('GraphQL operations must be a list.')
        return [{'name':str(x.get('name','GraphQL operation')),'method':'POST','path':str(x.get('path','/graphql')),'parameters':redact_json(x.get('variables',{})),'source':'graphql'} for x in operations[:1000] if isinstance(x,dict)]
    if kind=='soap':
        operations=doc.get('operations',[])
        if not isinstance(operations,list): raise WebSecurityError('SOAP operations must be a list.')
        return [{'name':str(x)[:200],'method':'POST','path':str(doc.get('endpoint','/soap')),'parameters':[],'source':'soap'} for x in operations[:1000]]
    if kind=='websocket':
        return [{'name':'WebSocket endpoint','method':'GET','path':str(doc.get('url','/ws')),'parameters':[],'source':'websocket'}]
    if kind=='openapi':
        paths=doc.get('paths',{})
        if not isinstance(paths,dict): raise WebSecurityError('OpenAPI paths must be an object.')
        out=[]
        for path,methods in list(paths.items())[:5000]:
            if not isinstance(methods,dict): continue
            for method,operation in methods.items():
                if method.lower() in ('get','post','put','patch','delete','head','options') and isinstance(operation,dict):
                    out.append({'name':operation.get('summary',path),'method':method.upper(),'path':path,'parameters':redact_json(operation.get('parameters',[])),'source':'openapi'})
        return out
    raise WebSecurityError('Supported import kinds are openapi, postman, graphql, soap and websocket.')
