"""R11 controlled validation primitives. No exploit, shell, or arbitrary module execution."""
from __future__ import annotations
import hashlib, json, re
from datetime import datetime, timezone

MAX_EVIDENCE_BYTES = 256_000
SAFE_TESTS = {
    'evidence_consistency': {
        'title':'Evidence consistency review','category':'proof_review','risk':'low',
        'description':'Checks supplied evidence for required finding identifiers and explicit verification markers. Does not contact the target.',
        'prerequisites':['Existing finding evidence','Exact approved project asset'],
        'expected':'A deterministic pass/fail result with hashes and matched indicators.',
        'detection':'SENTINEL audit event and validation record.',
        'cleanup':'Not required; no target interaction.', 'execution_mode':'local_evidence_only'
    },
    'lab_marker': {
        'title':'Disposable lab marker test','category':'atomic_safe_simulation','risk':'low',
        'description':'Creates a uniquely named marker inside SENTINEL-managed disposable lab storage only. No OS command or external target is used.',
        'prerequisites':['SENTINEL disposable lab','Operator confirmation'],
        'expected':'A marker file is created within the lab directory and its SHA-256 is recorded.',
        'detection':'Lab operation event and file hash.',
        'cleanup':'Delete the marker and verify the path no longer exists.', 'execution_mode':'sentinel_sandbox_only'
    },
    'http_security_evidence_review': {
        'title':'HTTP security evidence review','category':'safe_poc_review','risk':'low',
        'description':'Reviews an operator-supplied HTTP response-header evidence snapshot. No request is sent.',
        'prerequisites':['Previously collected response headers','Exact approved web asset'],
        'expected':'Missing or weak security-header observations with conservative confidence.',
        'detection':'Evidence hash and finding correlation.',
        'cleanup':'Not required; supplied evidence only.', 'execution_mode':'local_evidence_only'
    }
}

ATOMIC_CATALOG = [
 {'id':'sentinel.lab_marker','name':'SENTINEL disposable lab marker','technique':'T1059.001 (simulation label only)','risk':'low','prerequisites':['Disposable SENTINEL lab'],'expected_behavior':'Create a marker file only inside the lab sandbox. No PowerShell is launched.','detection_opportunities':['File creation telemetry in the lab','SENTINEL operation audit'],'cleanup':'SENTINEL deletes the marker and verifies absence.','execution_mode':'sentinel_sandbox_only','available':True},
 {'id':'atomic.external_tests','name':'External Atomic Red Team tests','technique':'Multiple','risk':'variable','prerequisites':['Reviewed Atomic definition','Exact test and target approvals','Isolated disposable VM'],'expected_behavior':'Not executed by this release.','detection_opportunities':['Depends on test definition'],'cleanup':'Must be reviewed per test before support.','execution_mode':'catalog_only','available':False,'reason':'External Atomic definitions can execute arbitrary platform commands; no safe allowlisted execution adapter is installed.'}
]

METASPLOIT_CATALOG = [
 {'module':'auxiliary/scanner/http/title','type':'auxiliary','risk':'low','options':['RHOSTS','RPORT','SSL','TARGETURI'],'description':'HTTP title fingerprinting; read-only request but still contacts a remote service.','execution_mode':'catalog_only','available':False,'reason':'Remote module execution is disabled until a dedicated target-bound sandbox adapter is validated.'},
 {'module':'exploit/*','type':'exploit','risk':'high','options':[],'description':'Exploit modules are not executable through SENTINEL R11.','execution_mode':'blocked','available':False,'reason':'Exploit execution intentionally disabled.'}
]

def catalog():
    return {'safe_tests':SAFE_TESTS,'atomic_red_team':ATOMIC_CATALOG,'metasploit':METASPLOIT_CATALOG,
      'policy':{'scanner_findings_never_auto_execute':True,'arbitrary_commands':False,'arbitrary_module_paths':False,'external_exploitation':False,'all_executions_bounded':True}}

def redact_evidence(text: str) -> str:
    """Remove common bearer/API/password material before persistence or hashing."""
    if not isinstance(text,str): raise ValueError('Evidence must be text.')
    text=re.sub(r'(?i)(authorization\s*:\s*bearer\s+)[^\s,;]+',r'\1[REDACTED]',text)
    text=re.sub(r'(?i)((?:password|passwd|client_secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\s*[=:]\s*)[^\s,;]+',r'\1[REDACTED]',text)
    text=re.sub(r'(?i)(set-cookie\s*:\s*)[^\r\n]+',r'\1[REDACTED]',text)
    return text[:MAX_EVIDENCE_BYTES]

def validate_evidence(test_id: str, evidence: str) -> dict:
    if test_id not in ('evidence_consistency','http_security_evidence_review'):
        raise ValueError('This test is not an evidence-only validator.')
    if not isinstance(evidence,str) or not evidence.strip(): raise ValueError('Evidence text is required.')
    original=evidence.encode('utf-8',errors='replace')
    if len(original)>MAX_EVIDENCE_BYTES: raise ValueError('Evidence exceeds 256 KB.')
    evidence=redact_evidence(evidence)
    raw=evidence.encode('utf-8',errors='replace')
    digest=hashlib.sha256(raw).hexdigest()
    if test_id=='http_security_evidence_review':
        headers={}
        for line in evidence.splitlines()[:500]:
            if ':' in line:
                k,v=line.split(':',1); headers[k.strip().lower()]=v.strip()[:2000]
        checks={k:(k in headers) for k in ('strict-transport-security','content-security-policy','x-content-type-options','referrer-policy')}
        return {'status':'completed','result':'reviewed','sha256':digest,'checks':checks,'observations':[f'Missing {k}' for k,v in checks.items() if not v], 'network_contacted':False}
    indicators={'finding_id':bool(re.search(r'(?i)\b(?:finding|cve|check)[-_ ]?[a-z0-9-]+',evidence)), 'verification_marker':bool(re.search(r'(?i)\b(?:verified|reproduced|not reproduced|false positive)\b',evidence))}
    return {'status':'completed','result':'consistent' if all(indicators.values()) else 'inconclusive','sha256':digest,'checks':indicators,'network_contacted':False}
