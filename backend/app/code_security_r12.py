"""R12 offline source, dependency, SBOM, binary and firmware inspection.
All parsers are bounded and non-executing. No uploaded code is imported or run.
"""
from __future__ import annotations
import hashlib, json, re, struct, tarfile, io, zipfile, itertools, xml.etree.ElementTree as ET
from pathlib import PurePosixPath
from typing import Any

MAX_FILES=5000; MAX_FILE_BYTES=2_000_000; MAX_TOTAL_BYTES=25_000_000; MAX_ARCHIVE_ENTRIES=10000
SECRET_PATTERNS=[
 ('private_key',re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----')),
 ('aws_access_key',re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
 ('github_token',re.compile(r'\bgh[pousr]_[A-Za-z0-9]{20,}\b')),
 ('slack_token',re.compile(r'\bxox[baprs]-[A-Za-z0-9-]{16,}\b')),
 ('generic_assignment',re.compile(r'''(?i)\b(api[_-]?key|secret|password|passwd|access[_-]?token|token)\b\s*[:=]\s*(?:"([^"]{8,})"|'([^']{8,})'|([A-Za-z0-9_./+=-]{12,}))''')),
]
RULES=[
 ('python.subprocess_shell','high',re.compile(r'subprocess\.(?:run|Popen|call|check_output)\s*\([^\n]{0,500}?shell\s*=\s*True'), 'Avoid shell=True; pass an argument array and validate every argument.'),
 ('python.eval','high',re.compile(r'\beval\s*\('), 'Remove eval or replace it with a strict parser for the required data format.'),
 ('python.exec','high',re.compile(r'\bexec\s*\('), 'Avoid dynamic code execution; use explicit dispatch and typed inputs.'),
 ('python.pickle','high',re.compile(r'\bpickle\.(?:load|loads)\s*\('), 'Do not deserialize untrusted pickle data; use a non-executable format.'),
 ('python.yaml_unsafe','high',re.compile(r'yaml\.load\s*\([^\n]{0,200}(?!.*SafeLoader)'), 'Use yaml.safe_load or an explicit SafeLoader.'),
 ('tls.verification_disabled','high',re.compile(r'(?i)(verify\s*=\s*False|CERT_NONE|check_hostname\s*=\s*False)'), 'Keep certificate and hostname verification enabled.'),
 ('sql.dynamic_format','high',re.compile(r'(?i)(execute|executemany)\s*\(\s*f["\']|\.format\s*\([^\n]{0,100}\).*?(?:SELECT|UPDATE|DELETE|INSERT)'), 'Use parameterized SQL queries.'),
 ('weak_hash.md5','medium',re.compile(r'\b(?:hashlib\.)?md5\s*\('), 'Use SHA-256 or a modern password-hashing scheme as appropriate.'),
 ('weak_hash.sha1','low',re.compile(r'\b(?:hashlib\.)?sha1\s*\('), 'Avoid SHA-1 for security-sensitive integrity or signatures.'),
 ('cors.wildcard','medium',re.compile(r'(?i)allow_origins\s*=\s*\[[^\]]*["\']\*["\']'), 'Restrict CORS origins to trusted application origins.'),
]

def _redact(s:str)->str:
    out=s
    for kind,rx in SECRET_PATTERNS:
        if kind=='generic_assignment': out=rx.sub(lambda m:m.group(1)+'="[REDACTED]"',out)
        else: out=rx.sub('[REDACTED_'+kind.upper()+']',out)
    return out

def analyze_source(files:list[dict[str,Any]])->dict:
    if not isinstance(files,list) or not files or len(files)>MAX_FILES: raise ValueError('Provide 1–5000 source files.')
    total=0; findings=[]; secret_count=0; inventory=[]
    for item in files:
        path=str(item.get('path','')).replace('\\','/')
        if not path or len(path)>500 or path.startswith('/') or '..' in PurePosixPath(path).parts: raise ValueError('Unsafe source path.')
        content=item.get('content','')
        if not isinstance(content,str): raise ValueError('Source content must be UTF-8 text.')
        raw=content.encode('utf-8'); total+=len(raw)
        if len(raw)>MAX_FILE_BYTES or total>MAX_TOTAL_BYTES: raise ValueError('Source size limit exceeded.')
        inventory.append({'path':path,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()})
        for kind,rx in SECRET_PATTERNS:
            for m in rx.finditer(content):
                secret_count+=1; findings.append({'rule_id':'secret.'+kind,'severity':'critical' if kind=='private_key' else 'high','path':path,'line':content.count('\n',0,m.start())+1,'title':'Potential exposed secret','evidence':'[REDACTED]','remediation':'Revoke and rotate the exposed credential; remove it from source history and use a managed secret store.'})
        for rule,severity,rx,fix in RULES:
            for m in rx.finditer(content):
                findings.append({'rule_id':rule,'severity':severity,'path':path,'line':content.count('\n',0,m.start())+1,'title':rule.replace('.',' ').replace('_',' ').title(),'evidence':_redact(content[max(0,m.start()-60):min(len(content),m.end()+80)])[:240],'remediation':fix})
    return {'engine':'SENTINEL-R12-STATIC','files':len(inventory),'bytes':total,'inventory':inventory,'findings':findings,'summary':_summary(findings),'secret_values_masked':True,'execution_performed':False}

def _summary(findings):
    return {s:sum(1 for f in findings if f.get('severity')==s) for s in ('critical','high','medium','low','info')}

def parse_dependencies(manifests:dict[str,str])->list[dict]:
    if not isinstance(manifests,dict) or len(manifests)>100: raise ValueError('Manifest limit exceeded.')
    out=[]
    for name,txt in manifests.items():
        if not isinstance(txt,str) or len(txt)>MAX_FILE_BYTES: raise ValueError('Manifest size limit exceeded.')
        low=name.lower()
        if low.endswith(('requirements.txt','constraints.txt')):
            for line in txt.splitlines():
                s=line.strip()
                if not s or s.startswith(('#','-')): continue
                m=re.match(r'^([A-Za-z0-9_.-]+)\s*(==|>=|<=|~=|!=|>|<)?\s*([^;\s]+)?',s)
                if m: out.append({'ecosystem':'pypi','name':m.group(1),'version':m.group(3) if m.group(2) else 'unspecified','manifest':name,'direct':True})
        elif low.endswith('package.json'):
            try: data=json.loads(txt)
            except Exception: continue
            for section in ('dependencies','devDependencies','optionalDependencies','peerDependencies'):
                for pkg,ver in (data.get(section) or {}).items(): out.append({'ecosystem':'npm','name':pkg,'version':str(ver),'manifest':name,'direct':True,'scope':section})
        elif low.endswith('go.mod'):
            for m in re.finditer(r'^\s*(?:require\s+)?([\w./-]+)\s+(v[0-9][^\s]+)',txt,re.M): out.append({'ecosystem':'golang','name':m.group(1),'version':m.group(2),'manifest':name,'direct':True})
        elif low.endswith('cargo.toml'):
            section=''
            for line in txt.splitlines():
                sm=re.match(r'\s*\[([^]]+)\]',line)
                if sm: section=sm.group(1); continue
                m=re.match(r'\s*([A-Za-z0-9_-]+)\s*=\s*["\']([^"\']+)',line)
                if m and 'dependenc' in section: out.append({'ecosystem':'crates','name':m.group(1),'version':m.group(2),'manifest':name,'direct':True})
        elif low.endswith('pom.xml'):
            try: root=ET.fromstring(txt)
            except Exception: continue
            ns={'m':'http://maven.apache.org/POM/4.0.0'}
            for dep in root.findall('.//m:dependency',ns):
                g=dep.findtext('m:groupId',default='',namespaces=ns); a=dep.findtext('m:artifactId',default='',namespaces=ns); v=dep.findtext('m:version',default='unspecified',namespaces=ns)
                if g and a: out.append({'ecosystem':'maven','name':g+':'+a,'version':v,'manifest':name,'direct':True})
    for component in out:
        source=component.get('manifest','')
        component['provenance']={'manifest':source,'manifest_sha256':hashlib.sha256(manifests.get(source,'').encode()).hexdigest(),'source':'uploaded manifest','integrity_verified':False}
    return out

def make_sbom(components:list[dict],name='SENTINEL assessment'):
    comps=[]
    for i,c in enumerate(components):
        purl=f"pkg:{c['ecosystem']}/{c['name']}@{c['version']}"
        comps.append({'type':'library','bom-ref':purl,'name':c['name'],'version':c['version'],'purl':purl,'scope':'required' if c.get('direct',True) else 'optional','properties':[{'name':'sentinel:manifest','value':c.get('manifest','')}]})
    return {'bomFormat':'CycloneDX','specVersion':'1.5','serialNumber':'urn:uuid:'+hashlib.sha256(json.dumps(comps,sort_keys=True).encode()).hexdigest()[:32],'version':1,'metadata':{'component':{'type':'application','name':name}},'components':comps}

def compare_sbom(old:dict,new:dict)->dict:
    def ix(b):
        result={}
        for c in b.get('components',[]):
            p=c.get('purl','')
            key=p.rsplit('@',1)[0] if p.startswith('pkg:') and '@' in p else c.get('name','')
            result[key]=c
        return result
    a,b=ix(old),ix(new)
    added=[b[k] for k in sorted(b.keys()-a.keys())]; removed=[a[k] for k in sorted(a.keys()-b.keys())]
    changed=[]
    for k in sorted(a.keys()&b.keys()):
        if a[k].get('version')!=b[k].get('version'): changed.append({'name':b[k].get('name'),'from':a[k].get('version'),'to':b[k].get('version'),'purl':k})
    return {'added':added,'removed':removed,'changed':changed,'summary':{'added':len(added),'removed':len(removed),'changed':len(changed)}}

def _printable_strings(data:bytes,min_len=5,limit=1000):
    found=[]
    for m in re.finditer(rb'[\x20-\x7e]{%d,}'%min_len,data):
        found.append(_redact(m.group().decode('ascii','replace'))[:300])
        if len(found)>=limit: break
    return found

def analyze_binary(data:bytes,filename='upload.bin')->dict:
    if not data or len(data)>20_000_000: raise ValueError('Binary must be between 1 byte and 20 MB.')
    info={'filename':filename[:180],'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'format':'unknown','architecture':'unknown','security_properties':{},'sections':[],'imports':[],'strings':_printable_strings(data),'execution_performed':False,'limitations':[]}
    if data.startswith(b'\x7fELF') and len(data)>=52:
        cls=data[4]; endian='<' if data[5]==1 else '>' if data[5]==2 else None
        if endian:
            info['format']='ELF'; info['bits']=64 if cls==2 else 32 if cls==1 else None
            if cls==2 and len(data)>=64: typ,machine=struct.unpack_from(endian+'HH',data,16); phoff=struct.unpack_from(endian+'Q',data,32)[0]; phentsize,phnum=struct.unpack_from(endian+'HH',data,54)
            elif cls==1: typ,machine=struct.unpack_from(endian+'HH',data,16); phoff=struct.unpack_from(endian+'I',data,28)[0]; phentsize,phnum=struct.unpack_from(endian+'HH',data,42)
            else: typ=machine=0; phoff=phentsize=phnum=0
            info['architecture']={3:'x86',40:'ARM',62:'x86_64',183:'AArch64',243:'RISC-V'}.get(machine,f'machine-{machine}')
            info['security_properties']['pie']='likely' if typ==3 else 'not_pie_or_unknown'
            nx=False
            for i in range(min(phnum,128)):
                off=phoff+i*phentsize
                if off+phentsize>len(data): break
                ptype=struct.unpack_from(endian+'I',data,off)[0]
                if ptype==0x6474e551:
                    flags=struct.unpack_from(endian+'I',data,off+(4 if cls==2 else 24))[0]; nx=not bool(flags&1)
            info['security_properties']['nx_stack']='enabled' if nx else 'unknown_or_executable'
            info['limitations'].append('ELF section/symbol/import parsing is not a full disassembler; use Ghidra/readelf for deep analysis.')
    elif data[:2]==b'MZ' and len(data)>=0x40:
        peoff=struct.unpack_from('<I',data,0x3c)[0]
        if peoff+24<=len(data) and data[peoff:peoff+4]==b'PE\0\0':
            info['format']='PE'; machine,nsec=struct.unpack_from('<HH',data,peoff+4); optsize=struct.unpack_from('<H',data,peoff+20)[0]
            info['architecture']={0x14c:'x86',0x8664:'x86_64',0x1c0:'ARM',0xaa64:'ARM64'}.get(machine,f'machine-{machine}')
            opt=peoff+24
            if opt+optsize<=len(data) and optsize>=70:
                magic=struct.unpack_from('<H',data,opt)[0]; dllchars=struct.unpack_from('<H',data,opt+(70 if magic==0x20b else 70))[0]
                info['security_properties']={'aslr':bool(dllchars&0x40),'dep_nx':bool(dllchars&0x100),'high_entropy_va':bool(dllchars&0x20) if magic==0x20b else False}
            sec=opt+optsize
            for i in range(min(nsec,96)):
                off=sec+i*40
                if off+40>len(data): break
                raw=data[off:off+8].split(b'\0')[0].decode('ascii','replace'); info['sections'].append(raw)
            info['limitations'].append('PE import table and Authenticode signature are not fully parsed by this lightweight parser.')
    else:
        info['limitations'].append('Unknown binary format; only hashes and bounded printable strings were extracted.')
    return info

def inspect_firmware(data:bytes,filename='firmware.bin')->dict:
    if not data or len(data)>50_000_000: raise ValueError('Firmware image must be between 1 byte and 50 MB.')
    out={'filename':filename[:180],'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'format':'raw','entries':[],'findings':[],'execution_performed':False,'extracted':False,'limitations':[]}
    if data.startswith(b'PK\x03\x04'):
        out['format']='zip'
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for i,zi in enumerate(z.infolist()[:MAX_ARCHIVE_ENTRIES]):
                    p=PurePosixPath(zi.filename)
                    safe=not p.is_absolute() and '..' not in p.parts
                    out['entries'].append({'path':zi.filename[:300],'size':zi.file_size,'safe_path':safe})
                    if not safe: out['findings'].append({'severity':'high','title':'Archive path traversal entry','path':zi.filename[:300],'remediation':'Reject archive entries with absolute or parent-relative paths.'})
                    if zi.file_size>MAX_FILE_BYTES: out['findings'].append({'severity':'medium','title':'Oversized archive component','path':zi.filename[:300],'remediation':'Inspect in a resource-limited firmware analysis environment.'})
                    if re.search(r'(?i)(shadow|passwd|authorized_keys|id_rsa|private|\.pem$|\.key$)',zi.filename): out['findings'].append({'severity':'high','title':'Potential sensitive firmware component','path':zi.filename[:300],'remediation':'Review offline; redact any embedded credentials and rotate exposed secrets.'})
        except zipfile.BadZipFile: out['limitations'].append('ZIP signature present but archive is malformed.')
    elif data.startswith(b'\x1f\x8b'):
        out['format']='gzip'; out['limitations'].append('Gzip payload is not decompressed automatically; use isolated firmware tooling.')
    elif len(data)>262 and data[257:262]==b'ustar':
        out['format']='tar'
        try:
            with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as tf:
                for i,m in enumerate(itertools.islice(iter(tf),MAX_ARCHIVE_ENTRIES)):
                    safe=not m.name.startswith('/') and '..' not in PurePosixPath(m.name).parts
                    out['entries'].append({'path':m.name[:300],'size':m.size,'type':'file' if m.isfile() else 'directory' if m.isdir() else 'link_or_special','safe_path':safe})
                    if not safe or m.issym() or m.islnk(): out['findings'].append({'severity':'high','title':'Unsafe firmware archive member','path':m.name[:300],'remediation':'Do not extract unsafe paths or links; inspect in a disposable sandbox.'})
                    if re.search(r'(?i)(shadow|passwd|authorized_keys|id_rsa|private|\.pem$|\.key$)',m.name): out['findings'].append({'severity':'high','title':'Potential sensitive firmware component','path':m.name[:300],'remediation':'Review offline and rotate any exposed credentials.'})
        except tarfile.TarError: out['limitations'].append('TAR signature present but archive is malformed.')
    else:
        out['limitations'].append('Filesystem carving (SquashFS/UBI/YAFFS/EXT) requires specialist tools; raw image was not unpacked.')
    out['summary']=_summary(out['findings']); return out

def git_review(files:list[dict],metadata:dict|None=None)->dict:
    """Review uploaded repository snapshot/history metadata; never invokes git."""
    source=analyze_source(files); metadata=metadata or {}; commits=metadata.get('commits',[]); diff=str(metadata.get('diff',''))[:2_000_000]
    if not isinstance(commits,list) or len(commits)>5000: raise ValueError('Commit metadata limit exceeded.')
    history=[]
    for c in commits:
        if not isinstance(c,dict): continue
        subject=_redact(str(c.get('subject',''))[:500]); author=_redact(str(c.get('author',''))[:200]); files_changed=c.get('files',[])
        risk=[]
        if re.search(r'(?i)(disable|bypass).{0,30}(tls|auth|mfa|security|verify)',subject): risk.append('security_control_weakening_subject')
        if re.search(r'(?i)(secret|credential|\.env|id_rsa|private.key)',subject): risk.append('sensitive_change_subject')
        history.append({'hash':str(c.get('hash',''))[:64],'author':author,'subject':subject,'files':files_changed[:200] if isinstance(files_changed,list) else [],'risk_indicators':risk})
    diff_indicators=[]
    for line in diff.splitlines():
        if line.startswith('+') and not line.startswith('+++') and re.search(r'(?i)(verify\s*=\s*false|shell\s*=\s*true|chmod\s+\+s|curl.+\|\s*(sh|bash)|authorized_keys|password\s*=)',line):
            diff_indicators.append(_redact(line[:300]))
            if len(diff_indicators)>=200: break
    return {'review_mode':'uploaded_snapshot_no_git_execution','source_analysis':source,'commit_history':history,'diff_risk_indicators':diff_indicators,'checks':['secret_patterns','dangerous_source_rules','sensitive_config_paths','dependency_manifest_presence','uploaded_commit_subjects','uploaded_diff_additions'],'sensitive_paths':[f['path'] for f in source['inventory'] if re.search(r'(?i)(\.env|id_rsa|\.pem$|\.key$|credentials|secrets)',f['path'])],'limitations':['History and diff are trusted only as uploaded metadata; cryptographic commit verification and repository provenance are not established.']}

def analyze_container_image(data:bytes,filename='docker-image.tar')->dict:
    if not data or len(data)>50_000_000: raise ValueError('Container archive must be between 1 byte and 50 MB.')
    out={'filename':filename[:180],'size':len(data),'sha256':hashlib.sha256(data).hexdigest(),'format':'unknown','tags':[],'layers':[],'config':{},'findings':[],'extracted':False,'execution_performed':False,'limitations':[]}
    try:
        with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as tf:
            members=list(itertools.islice(iter(tf),MAX_ARCHIVE_ENTRIES)); byname={m.name:m for m in members if m.isfile() and not m.issym() and not m.islnk()}
            manifest_member=byname.get('manifest.json')
            if not manifest_member: out['limitations'].append('Not a recognized Docker-save archive (manifest.json missing).'); return out
            if manifest_member.size>1_000_000: raise ValueError('Docker manifest exceeds parser limit.')
            manifest=json.loads(tf.extractfile(manifest_member).read())
            if not isinstance(manifest,list) or len(manifest)>100: raise ValueError('Invalid Docker manifest.')
            out['format']='docker-save'
            for entry in manifest:
                out['tags'].extend(entry.get('RepoTags') or [])
                out['layers'].extend([str(x)[:300] for x in entry.get('Layers',[])[:500]])
                cfg=str(entry.get('Config',''))
                cm=byname.get(cfg)
                if cm and cm.size<=2_000_000:
                    c=json.loads(tf.extractfile(cm).read()); conf=c.get('config') or {}; env=conf.get('Env') or []
                    safe_env=[]; secret_env=False
                    for item in env[:300]:
                        item=str(item); key,sep,val=item.partition('=')
                        if sep and re.search(r'(?i)(secret|token|password|passwd|api[_-]?key|credential)',key): safe_env.append(key+'=[REDACTED]'); secret_env=True
                        else: safe_env.append(_redact(item)[:500])
                    out['config']={'user':conf.get('User',''),'entrypoint':conf.get('Entrypoint'),'cmd':conf.get('Cmd'),'exposed_ports':list((conf.get('ExposedPorts') or {}).keys())[:100],'environment':safe_env,'created':c.get('created'),'architecture':c.get('architecture'),'os':c.get('os')}
                    if not conf.get('User') or conf.get('User') in ('0','root'): out['findings'].append({'severity':'medium','title':'Container configured as root or unspecified user','remediation':'Set a non-root USER where application requirements permit.'})
                    if secret_env or any('[REDACTED' in x for x in safe_env): out['findings'].append({'severity':'high','title':'Potential secret in image environment metadata','remediation':'Remove secrets from image layers/configuration; rotate exposed credentials and use runtime secret injection.'})
                    if not out['config'].get('exposed_ports'): out['limitations'].append('No exposed ports are declared in image config; runtime network exposure is not determined.')
            if len(out['layers'])>500: out['layers']=out['layers'][:500]
            out['limitations'].append('Layer filesystem contents and package CVEs are not unpacked/scanned; no container runtime was contacted.')
    except (tarfile.TarError,json.JSONDecodeError,KeyError,TypeError) as e: out['limitations'].append('Archive metadata could not be parsed safely: '+type(e).__name__)
    out['summary']=_summary(out['findings']); return out

# R17.6 language-aware rules. These remain syntax-light static heuristics; each
# finding carries a confidence value and a stable rule identifier.
POLYGLOT_RULES = [
 ('javascript.eval','high','javascript',r'\beval\s*\(', 'Avoid eval; use structured parsing.'),
 ('javascript.child_process_shell','high','javascript',r'exec\s*\(\s*[`\'"].*\$\{', 'Avoid constructing shell commands from untrusted input.'),
 ('javascript.innerhtml','medium','javascript',r'\.innerHTML\s*=', 'Prefer textContent or a context-aware sanitizer.'),
 ('javascript.tls_reject_unauthorized','high','javascript',r'rejectUnauthorized\s*:\s*false', 'Keep TLS certificate validation enabled.'),
 ('typescript.eval','high','typescript',r'\beval\s*\(', 'Avoid eval; use structured parsing.'),
 ('java.runtime_exec','high','java',r'Runtime\.getRuntime\s*\(\s*\)\.exec\s*\(', 'Avoid shell/process execution with concatenated input.'),
 ('java.object_input_stream','high','java',r'new\s+ObjectInputStream\s*\(', 'Do not deserialize untrusted Java object streams.'),
 ('java.weak_tls','high','java',r'TrustAll|ALLOW_ALL_HOSTNAME_VERIFIER|setHostnameVerifier\s*\(', 'Use platform certificate and hostname validation.'),
 ('c.unsafe_copy','high','c',r'\b(?:strcpy|strcat|sprintf|gets)\s*\(', 'Use bounded APIs and validate buffer sizes.'),
 ('cpp.unsafe_copy','high','cpp',r'\b(?:strcpy|strcat|sprintf|gets)\s*\(', 'Use bounded APIs and validate buffer sizes.'),
 ('go.command_injection','high','go',r'exec\.Command\s*\(\s*"sh"\s*,\s*"-c"', 'Avoid shell -c; pass executable and arguments separately.'),
 ('go.tls_insecure','high','go',r'InsecureSkipVerify\s*:\s*true', 'Keep TLS certificate verification enabled.'),
 ('rust.command_shell','high','rust',r'Command::new\s*\(\s*"(?:sh|bash|cmd|powershell)"\s*\)', 'Avoid shell interpreters for untrusted command construction.'),
 ('rust.unsafe_block','low','rust',r'\bunsafe\s*\{', 'Review unsafe blocks and document invariants.'),
 ('csharp.process_shell','high','csharp',r'Process\.Start\s*\([^\n]*(?:cmd\.exe|powershell)', 'Avoid shell execution with untrusted arguments.'),
 ('csharp.binaryformatter','critical','csharp',r'BinaryFormatter\s*\(', 'Remove BinaryFormatter; use a safe, schema-bound format.'),
]


def analyze_source_r176(files: list[dict[str, Any]], suppressions: list[dict] | None = None) -> dict:
    """Multi-language wrapper around original bounded SAST with explicit FP lifecycle."""
    result=analyze_source(files)
    suppressions=suppressions or []
    if not isinstance(suppressions,list) or len(suppressions)>2000: raise ValueError('Suppression limit exceeded.')
    suppress_map={}
    for s in suppressions:
        if not isinstance(s,dict): continue
        rid=str(s.get('rule_id',''))[:120]; path=str(s.get('path',''))[:500]; line=s.get('line')
        if rid and path and isinstance(line,int) and line>0:
            suppress_map[(rid,path,line)]={'status':'false_positive_suppressed','reason':str(s.get('reason',''))[:500]}
    ext_lang={'.py':'python','.js':'javascript','.jsx':'javascript','.mjs':'javascript','.cjs':'javascript','.ts':'typescript','.tsx':'typescript','.java':'java','.c':'c','.h':'c','.cc':'cpp','.cpp':'cpp','.cxx':'cpp','.hpp':'cpp','.go':'go','.rs':'rust','.cs':'csharp'}
    # Legacy Python-specific patterns must not be attributed to other languages.
    result['findings']=[f for f in result['findings'] if not f.get('rule_id','').startswith('python.') or PurePosixPath(f.get('path','')).suffix.lower()=='.py']
    extra=[]
    for item in files:
        path=str(item.get('path','')).replace('\\','/'); content=item.get('content','')
        ext=PurePosixPath(path).suffix.lower(); lang=ext_lang.get(ext)
        if not lang: continue
        for rid,severity,rule_lang,pattern,fix in POLYGLOT_RULES:
            if rule_lang!=lang: continue
            rx=re.compile(pattern,re.I if lang in ('javascript','typescript','csharp') else 0)
            for m in rx.finditer(content):
                line=content.count('\n',0,m.start())+1
                extra.append({'rule_id':rid,'severity':severity,'confidence':'medium' if rid.endswith('unsafe_block') or rid.endswith('innerhtml') else 'high','path':path,'line':line,'title':rid.replace('.',' ').replace('_',' ').title(),'evidence':_redact(content.splitlines()[line-1][:240]),'remediation':fix,'status':'open','language':lang,'engine':'SENTINEL-R12-POLYGLOT-HEURISTIC'})
    all_findings=result['findings']+extra
    for f in all_findings:
        f.setdefault('confidence','high' if f.get('rule_id','').startswith('secret.') else 'medium')
        f.setdefault('status','open')
        suppression=suppress_map.get((f.get('rule_id'),f.get('path'),f.get('line')))
        if suppression:
            f.update(suppression)
    result['findings']=all_findings
    result['summary']=_summary([f for f in all_findings if f.get('status')!='false_positive_suppressed'])
    result['false_positive_suppressions']=[{'rule_id':k[0],'path':k[1],'line':k[2],**v} for k,v in suppress_map.items()]
    result['supported_languages']=sorted(set(ext_lang.values()))
    result['engine']='SENTINEL-R12-STATIC-R17.6'
    result['execution_performed']=False
    return result


def validate_sbom(document: dict, format_hint: str | None = None) -> dict:
    """Structural CycloneDX 1.4/1.5/1.6 and SPDX 2.2/2.3 JSON validation."""
    if not isinstance(document,dict) or len(json.dumps(document))>10_000_000: raise ValueError('SBOM must be a JSON object under 10 MB.')
    fmt=(format_hint or document.get('bomFormat') or ('SPDX' if 'spdxVersion' in document else '')).upper()
    errors=[]; components=[]
    if fmt=='CYCLONEDX':
        if document.get('bomFormat')!='CycloneDX': errors.append('bomFormat must be CycloneDX')
        if document.get('specVersion') not in ('1.4','1.5','1.6'): errors.append('Unsupported CycloneDX specVersion')
        if not isinstance(document.get('version'),int) or document['version']<1: errors.append('CycloneDX version must be a positive integer')
        raw=document.get('components',[])
        if not isinstance(raw,list): errors.append('components must be an array'); raw=[]
        for i,c in enumerate(raw[:100000]):
            if not isinstance(c,dict) or not c.get('name'): errors.append(f'component[{i}] missing name'); continue
            components.append({'name':str(c['name'])[:300],'version':str(c.get('version',''))[:120],'purl':str(c.get('purl',''))[:500],'license':c.get('licenses'),'bom_ref':c.get('bom-ref')})
    elif fmt in ('SPDX','SPDX-JSON'):
        if not str(document.get('spdxVersion','')).startswith('SPDX-2.'): errors.append('Unsupported SPDX version')
        if not document.get('SPDXID') or not document.get('name'): errors.append('SPDXID and name are required')
        raw=document.get('packages',[])
        if not isinstance(raw,list): errors.append('packages must be an array'); raw=[]
        for i,p in enumerate(raw[:100000]):
            if not isinstance(p,dict) or not p.get('name'): errors.append(f'package[{i}] missing name'); continue
            components.append({'name':str(p['name'])[:300],'version':str(p.get('versionInfo',''))[:120],'license':p.get('licenseConcluded'),'spdxid':p.get('SPDXID')})
    else: errors.append('Unsupported SBOM format; expected CycloneDX or SPDX JSON')
    return {'format':fmt,'valid':not errors,'errors':errors,'component_count':len(components),'components':components[:100000],'license_inventory':sorted({str(c.get('license') or 'NOASSERTION') for c in components}),'validation_scope':'Structural schema-level checks; official upstream JSON schema validation is not claimed.'}


def analyze_lockfiles(manifests: dict[str,str]) -> dict:
    components=parse_dependencies(manifests); seen={}; out=[]
    for c in components:
        key=(c['ecosystem'],c['name'].casefold(),c['version'])
        if key in seen: continue
        seen[key]=True; c['provenance']={'manifest':c['manifest'],'source':'uploaded lock/manifest text','integrity_verified':False}
        c['dependency_depth']='direct' if c.get('direct') else 'unknown'
        c['license']='unknown'
        out.append(c)
    return {'components':out,'count':len(out),'transitive_dependencies':'only identified when explicit lockfile records include dependency edges; manifest-only transitive closure is unknown','licenses':'unknown unless supplied by validated SBOM or registry metadata','provenance':'uploaded manifest provenance only; signatures and registry attestations not verified'}


def reverse_tool_inventory() -> dict:
    import os, shutil, subprocess
    tools={'ghidra':('analyzeHeadless','analyzeHeadless'),'gdb':('gdb','--version'),'radare2':('r2','-v'),'rizin':('rizin','-v'),'bubblewrap':('bwrap','--version')}
    out={}
    for name,(exe,arg) in tools.items():
        path=shutil.which(exe); record={'available':bool(path),'path':path,'version':None,'headless_supported':name in ('ghidra','gdb','radare2','rizin'),'sandbox_available':bool(shutil.which('bwrap')),'execution':'not_run'}
        if path:
            try:
                p=subprocess.run([path,arg],capture_output=True,text=True,timeout=5,shell=False,check=False)
                record['version']=(p.stdout or p.stderr).strip()[:500]; record['version_status']='ok' if p.returncode==0 else 'error'
            except subprocess.TimeoutExpired: record['version_status']='timeout'
            except OSError as e: record['version_status']='error'; record['error']=str(e)[:200]
        out[name]=record
    gh_home=os.environ.get('GHIDRA_HOME')
    if gh_home:
        candidate=os.path.join(gh_home,'support','analyzeHeadless')
        if os.path.isfile(candidate) and os.access(candidate,os.X_OK):
            
            version='unknown'
            props=os.path.join(gh_home,'Ghidra','application.properties')
            try:
                pm=re.search(r'(?m)^application\.version\s*=\s*(.+)$',open(props,encoding='utf-8',errors='replace').read())
                if pm: version=pm.group(1).strip()[:100]
            except OSError: pass
            out['ghidra']={'available':True,'path':candidate,'version':version,'version_source':'Ghidra/application.properties','headless_supported':True,'sandbox_available':bool(shutil.which('bwrap')),'execution':'not_run'}
    return out


def _structured_reverse_output(tool: str, stdout: str, stderr: str='') -> dict:
    """Retain bounded raw output and extract machine-readable summaries where possible."""
    parsed=[]
    if tool=='radare2':
        decoder=json.JSONDecoder(); pos=0
        while pos<len(stdout) and len(parsed)<32:
            while pos<len(stdout) and stdout[pos].isspace(): pos+=1
            if pos>=len(stdout): break
            try:
                value,end=decoder.raw_decode(stdout,pos); parsed.append(value); pos=end
            except ValueError:
                nl=stdout.find('\n',pos)
                if nl<0: break
                pos=nl+1
    lines=[x.strip() for x in stdout.splitlines() if x.strip()]
    return {'tool':tool,'parsed_json':parsed,'summary_lines':lines[:200],'stderr_lines':[x.strip() for x in stderr.splitlines() if x.strip()][:50],'raw_output_truncated':len(stdout)>200000}


def _reverse_resource_limits():
    import resource
    resource.setrlimit(resource.RLIMIT_CPU,(90,90))
    resource.setrlimit(resource.RLIMIT_AS,(3*1024*1024*1024,3*1024*1024*1024))
    resource.setrlimit(resource.RLIMIT_FSIZE,(200*1024*1024,200*1024*1024))
    resource.setrlimit(resource.RLIMIT_NOFILE,(128,128))
    if hasattr(resource,'RLIMIT_NPROC'): resource.setrlimit(resource.RLIMIT_NPROC,(64,64))


def reverse_analyze_sample(data: bytes, filename: str='sample.bin', timeout: int=90) -> dict:
    """Static tool integration only. Requires bubblewrap isolation; never launches sample."""
    import os, shutil, subprocess, tempfile
    if not data or len(data)>20_000_000: raise ValueError('Sample must be 1 byte–20 MB.')
    inv=reverse_tool_inventory(); sandbox=shutil.which('bwrap')
    base={'sha256':hashlib.sha256(data).hexdigest(),'filename':PurePosixPath(filename).name[:180],'tools':inv,'execution_performed':False,'sample_executed':False,'results':{},'limitations':[]}
    if not sandbox:
        base['status']='sandbox_unavailable'; base['limitations'].append('bubblewrap is required; Ghidra/GDB/radare2 analysis was not launched on the host.')
        return base
    with tempfile.TemporaryDirectory(prefix='sentinel-r12-re-') as td:
        sample=os.path.join(td,'sample.bin'); open(sample,'wb').write(data); os.chmod(sample,0o400)
        for name,exe,args in (('radare2','r2',['-2','-q','-c','aaa;ij; iIj; aflj','sample.bin']),('gdb','gdb',['--nx','--batch','-iex','set auto-load off','-ex','file sample.bin','-ex','info files'])):
            path=shutil.which(exe)
            if not path: base['results'][name]={'status':'unavailable'}; continue
            argv=[sandbox,'--die-with-parent','--unshare-all','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp','--bind',td,'/work','--chdir','/work','--','timeout',str(min(max(timeout,5),120)),path,*args]
            try:
                p=subprocess.run(argv,capture_output=True,text=True,timeout=min(max(timeout,5),125),shell=False,check=False,env={'PATH':'/usr/bin:/bin','HOME':'/tmp','LANG':'C'},preexec_fn=_reverse_resource_limits)
                base['results'][name]={'status':'ok' if p.returncode==0 else 'error','returncode':p.returncode,'stdout':(p.stdout or '')[:200000],'stderr':(p.stderr or '')[:10000],'structured_output':_structured_reverse_output(name,p.stdout or '',p.stderr or ''),'sample_executed':False}
            except subprocess.TimeoutExpired: base['results'][name]={'status':'timeout','sample_executed':False}
            except OSError as e: base['results'][name]={'status':'error','reason':str(e)[:300]}
        gh=inv.get('ghidra',{}).get('path')
        if gh:
            project='/work/ghidra-project'
            argv=[sandbox,'--die-with-parent','--unshare-all','--ro-bind','/','/','--dev','/dev','--proc','/proc','--tmpfs','/tmp','--bind',td,'/work','--chdir','/work','--setenv','HOME','/tmp','--','timeout',str(min(max(timeout,5),120)),gh,project,'SENTINEL_SAMPLE','-import','/work/sample.bin','-analysisTimeoutPerFile','60','-deleteProject']
            try:
                p=subprocess.run(argv,capture_output=True,text=True,timeout=min(max(timeout,5),125),shell=False,check=False,env={'PATH':'/usr/bin:/bin','HOME':'/tmp','LANG':'C'},preexec_fn=_reverse_resource_limits)
                base['results']['ghidra']={'status':'ok' if p.returncode==0 else 'error','returncode':p.returncode,'stdout':(p.stdout or '')[:200000],'stderr':(p.stderr or '')[:10000],'structured_output':_structured_reverse_output('ghidra',p.stdout or '',p.stderr or ''),'headless':True,'sample_executed':False}
            except subprocess.TimeoutExpired: base['results']['ghidra']={'status':'timeout','sample_executed':False}
            except OSError as e: base['results']['ghidra']={'status':'error','reason':str(e)[:300]}
        base['status']='completed' if any(x.get('status')=='ok' for x in base['results'].values()) else 'partial'
        base['limitations'].append('Reverse-engineering tools run only inside bubblewrap network-isolated workspace when available. GDB and radare2 perform static metadata/analysis commands only; sample execution is disabled.')
    return base


def inspect_firmware_r176(data: bytes, filename: str='firmware.bin') -> dict:
    """Add read-only filesystem/component signatures to bounded archive metadata."""
    out=inspect_firmware(data,filename)
    signatures=[(b'hsqs','SquashFS'),(b'UBI#','UBI'),(b'\x85\x19','JFFS2'),(b'\x53\xef','EXT filesystem (possible superblock)'),(b'yaffs','YAFFS marker (heuristic)'),(b'F2FS','F2FS marker (heuristic)'),(b'cramfs','CramFS')]
    found=[]
    for magic,label in signatures:
        offsets=[]; start=0
        while len(offsets)<100:
            idx=data.find(magic,start)
            if idx<0: break
            offsets.append(idx); start=idx+1
        if offsets: found.append({'filesystem':label,'offsets':offsets,'evidence':'magic/signature match; not mounted or extracted'})
    out['filesystem_signatures']=found
    paths=[x.get('path','') for x in out.get('entries',[])]
    out['embedded_component_inventory']={'kernel_candidates':[p for p in paths if re.search(r'(?i)(^|/)(vmlinuz|zimage|bzimage|Image)$',p)][:100],'bootloader_candidates':[p for p in paths if re.search(r'(?i)(u-boot|grub|bootloader)',p)][:100],'package_manifests':[p for p in paths if re.search(r'(?i)(manifest|opkg|status$|packages\.db|apk$)',p)][:200],'init_scripts':[p for p in paths if re.search(r'(?i)(/init$|init\.d/|systemd/)',p)][:200]}
    out['extraction_performed']=False
    out['execution_performed']=False
    out['limitations'].append('Filesystem signatures are heuristic offsets only; no filesystem was mounted, extracted or modified.')
    return out


def parse_lockfiles(manifests: dict[str,str]) -> list[dict]:
    """Parse common lockfiles as declared resolved packages; preserve provenance."""
    if not isinstance(manifests,dict) or len(manifests)>100: raise ValueError('Manifest limit exceeded.')
    out=[]
    for name,txt in manifests.items():
        if not isinstance(txt,str) or len(txt)>MAX_FILE_BYTES: raise ValueError('Manifest size limit exceeded.')
        low=name.lower(); records=[]
        try:
            if low.endswith(('package-lock.json','npm-shrinkwrap.json','pnpm-lock.yaml','yarn.lock')):
                if low.endswith(('.json',)):
                    d=json.loads(txt); pkgs=d.get('packages',{})
                    for key,v in list(pkgs.items())[:50000]:
                        if not key or not isinstance(v,dict): continue
                        pkg=key.split('node_modules/')[-1]
                        if pkg: records.append(('npm',pkg,str(v.get('version','unspecified')),'direct' if key.count('node_modules/')<=1 else 'transitive',v.get('license','unknown')))
                else:
                    for m in re.finditer(r'(?m)^\s{0,6}([^\s#][^\n]*)\n\s+(?:version\s+["\']?([^\s"\']+)|resolution:\s+[^\n]*@([^\s]+))',txt):
                        pkg=m.group(1).strip().strip('"\'').split('@')[0]; ver=m.group(2) or m.group(3) or 'unspecified'
                        if pkg: records.append(('npm',pkg,ver,'transitive_or_direct_unknown'))
            elif low.endswith('cargo.lock'):
                for block in re.split(r'\[\[package\]\]',txt)[1:]:
                    nm=re.search(r'(?m)^name\s*=\s*"([^"]+)"',block); vr=re.search(r'(?m)^version\s*=\s*"([^"]+)"',block)
                    if nm: records.append(('crates',nm.group(1),vr.group(1) if vr else 'unspecified','transitive_or_direct_unknown'))
            elif low.endswith(('poetry.lock','pipfile.lock')):
                if low.endswith('pipfile.lock'):
                    d=json.loads(txt)
                    for section in ('default','develop'):
                        for pkg,v in (d.get(section) or {}).items(): records.append(('pypi',pkg,str((v or {}).get('version','unspecified')),'transitive_or_direct_unknown'))
                else:
                    for block in re.split(r'(?m)^\[\[package\]\]',txt)[1:]:
                        nm=re.search(r'(?m)^name\s*=\s*["\']([^"\']+)',block); vr=re.search(r'(?m)^version\s*=\s*["\']([^"\']+)',block)
                        if nm: records.append(('pypi',nm.group(1),vr.group(1) if vr else 'unspecified','transitive_or_direct_unknown'))
            elif low.endswith('go.sum'):
                for line in txt.splitlines():
                    parts=line.split()
                    if len(parts)>=2: records.append(('golang',parts[0],parts[1].removesuffix('/go.mod'),'transitive_or_direct_unknown'))
            elif low.endswith('composer.lock'):
                d=json.loads(txt)
                for section in ('packages','packages-dev'):
                    for v in d.get(section,[])[:50000]: records.append(('composer',str(v.get('name','')),str(v.get('version','unspecified')),'transitive_or_direct_unknown'))
        except (ValueError,TypeError,AttributeError):
            continue
        for record in records:
            eco,pkg,ver,depth,*license=record
            out.append({'ecosystem':eco,'name':pkg,'version':ver,'manifest':name,'direct':depth=='direct','dependency_depth':depth,'license':license[0] if license else 'unknown','provenance':{'manifest':name,'manifest_sha256':hashlib.sha256(txt.encode()).hexdigest(),'source':'uploaded lockfile','integrity_verified':False}})
            if len(out)>=100000: return out
    return out


def enrich_vulnerabilities(components: list[dict], advisory_records: list[dict] | None = None) -> dict:
    """Match against explicitly supplied OSV/CVE advisory export; no network claims."""
    advisories=advisory_records or []
    if len(components)>100000 or len(advisories)>50000: raise ValueError('Vulnerability enrichment input limit exceeded.')
    matches=[]
    for c in components:
        for a in advisories:
            names={str(a.get('package','')).casefold(),str(a.get('name','')).casefold()}
            if str(c.get('name','')).casefold() not in names: continue
            affected=a.get('affected_versions') or a.get('versions') or []
            if not affected or str(c.get('version','')) in [str(x) for x in affected]:
                matches.append({'component':c.get('name'),'version':c.get('version'),'id':a.get('id') or a.get('cve'),'severity':a.get('severity','unknown'),'summary':str(a.get('summary',''))[:500],'source':a.get('source','operator_supplied_advisory_export'),'match':'exact version' if affected else 'package-only candidate','confidence':'high' if affected else 'low'})
    return {'matches':matches,'match_count':len(matches),'advisory_source':'explicitly supplied advisory records','live_feed_queried':False,'limitations':['Version matching is exact-string only; semantic version ranges and ecosystem aliases require a trusted advisory parser.']}


def firmware_package_inventory(data: bytes) -> list[dict]:
    """Read package database files in-memory from ZIP/TAR firmware without extraction."""
    out=[]; budget=10_000_000; examined=0
    def parse_text(path: str, raw: bytes):
        text=raw.decode('utf-8','replace')
        if path.endswith('/var/lib/dpkg/status') or path.endswith('var/lib/dpkg/status') or path.endswith('/usr/lib/opkg/status') or path.endswith('usr/lib/opkg/status'):
            for block in re.split(r'\n\s*\n',text):
                name=re.search(r'(?m)^Package:\s*(.+)$',block); ver=re.search(r'(?m)^Version:\s*(.+)$',block)
                if name: out.append({'name':name.group(1).strip()[:200],'version':ver.group(1).strip()[:120] if ver else 'unknown','source_path':path,'ecosystem':'firmware-os-package','provenance':'embedded package database'})
        elif path.endswith('/lib/apk/db/installed') or path.endswith('lib/apk/db/installed'):
            for block in re.split(r'\n\n',text):
                name=re.search(r'(?m)^P:(.+)$',block); ver=re.search(r'(?m)^V:(.+)$',block)
                if name: out.append({'name':name.group(1).strip()[:200],'version':ver.group(1).strip()[:120] if ver else 'unknown','source_path':path,'ecosystem':'alpine-apk','provenance':'embedded package database'})
        elif path.endswith('/etc/os-release') or path=='etc/os-release':
            osinfo={}
            for line in text.splitlines():
                m=re.match(r'([A-Z_]+)=(.*)',line)
                if m: osinfo[m.group(1)]=m.group(2).strip().strip('"')[:200]
            if osinfo: out.append({'name':osinfo.get('NAME','unknown OS'),'version':osinfo.get('VERSION_ID','unknown'),'ecosystem':'firmware-os','source_path':path,'metadata':osinfo,'provenance':'embedded os-release'})
    try:
        if data.startswith(b'PK\x03\x04'):
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for zi in z.infolist()[:MAX_ARCHIVE_ENTRIES]:
                    if zi.is_dir() or zi.file_size>2_000_000 or zi.file_size<=0: continue
                    path=zi.filename
                    if not any(x in path for x in ('/var/lib/dpkg/status','var/lib/dpkg/status','/usr/lib/opkg/status','usr/lib/opkg/status','/lib/apk/db/installed','lib/apk/db/installed','/etc/os-release')) and path not in ('etc/os-release',): continue
                    if zi.file_size>budget-examined: break
                    with z.open(zi) as f: raw=f.read(min(2_000_001,budget-examined))
                    examined+=len(raw); parse_text(path,raw)
        elif len(data)>262 and data[257:262]==b'ustar':
            with tarfile.open(fileobj=io.BytesIO(data),mode='r:') as tf:
                for m in itertools.islice(iter(tf),MAX_ARCHIVE_ENTRIES):
                    if not m.isfile() or m.size>2_000_000 or m.size<=0: continue
                    path=m.name
                    if not any(x in path for x in ('/var/lib/dpkg/status','var/lib/dpkg/status','/usr/lib/opkg/status','usr/lib/opkg/status','/lib/apk/db/installed','lib/apk/db/installed','/etc/os-release')) and path not in ('etc/os-release',): continue
                    if m.size>budget-examined: break
                    f=tf.extractfile(m)
                    if f:
                        raw=f.read(min(2_000_001,budget-examined)); examined+=len(raw); parse_text(path,raw)
    except (tarfile.TarError,zipfile.BadZipFile,OSError): pass
    return out[:50000]


def correlate_firmware_vulnerabilities(firmware_data: bytes, advisory_records: list[dict] | None = None) -> dict:
    components=firmware_package_inventory(firmware_data)
    enriched=enrich_vulnerabilities(components,advisory_records)
    return {'components':components,'component_count':len(components),'vulnerability_correlation':enriched,'extraction_performed':False,'execution_performed':False}
