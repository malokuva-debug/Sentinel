"""R10 identity inventory normalization and conservative risk analysis.

This module is intentionally read-only. It parses directory/cloud exports and
normalizes identity -> group -> permission -> resource relationships. It never
creates, changes, disables, deletes, or authenticates as an identity.
"""
from __future__ import annotations
import json, re, hashlib, shutil
from urllib.parse import urlsplit
from typing import Any

MAX_ITEMS = 20000
SECRET_KEYS = re.compile(r'(password|passwd|secret|token|credential|private.?key|access.?key|client.?secret|refresh.?token)', re.I)


def _clean(value: Any, limit: int = 500) -> str:
    if value is None: return ''
    text = str(value).strip()
    return text[:limit]


def _redact(value: Any, depth: int = 0) -> Any:
    if depth > 12: return '[depth-limited]'
    if isinstance(value, dict):
        return {str(k)[:120]: ('[REDACTED]' if SECRET_KEYS.search(str(k)) else _redact(v, depth+1)) for k,v in list(value.items())[:500]}
    if isinstance(value, list): return [_redact(v, depth+1) for v in value[:MAX_ITEMS]]
    if isinstance(value, str): return value[:10000]
    if isinstance(value, (int,float,bool)) or value is None: return value
    return _clean(value)



def valid_graph_next_link(value: Any) -> bool:
    """Accept only Microsoft Graph HTTPS v1.0 continuation links."""
    if not isinstance(value,str) or len(value)>4096: return False
    try:
        parsed=urlsplit(value)
        return parsed.scheme=='https' and parsed.hostname=='graph.microsoft.com' and parsed.port in (None,443) and parsed.username is None and parsed.password is None and parsed.path.startswith('/v1.0/')
    except Exception: return False

def normalize_inventory(source: str, provider: str, payload: Any) -> dict:
    """Normalize common AD/Entra/AWS/GCP/Windows export shapes."""
    if isinstance(payload, str):
        if len(payload.encode('utf-8')) > 8*1024*1024: raise ValueError('Identity import exceeds 8 MB.')
        try: payload = json.loads(payload)
        except json.JSONDecodeError as exc: raise ValueError(f'Invalid JSON inventory: {exc.msg}')
    if not isinstance(payload, (dict,list)): raise ValueError('Inventory root must be an object or array.')
    safe = _redact(payload)
    if len(json.dumps(safe, ensure_ascii=False).encode()) > 8*1024*1024: raise ValueError('Sanitized identity inventory exceeds 8 MB.')
    p = provider.lower().strip()
    if p not in {'active_directory','entra_id','aws_iam','gcp_iam','windows_local','generic'}: raise ValueError('Unsupported identity provider.')
    items = safe if isinstance(safe,list) else safe.get('items', safe.get('value', safe.get('users', [])))
    if not isinstance(items,list): items=[]
    if len(items)>MAX_ITEMS: raise ValueError('Inventory contains too many objects.')
    principals=[]; groups=[]; resources=[]; relationships=[]; policies=[]
    def add_principal(obj, kind='user'):
        if not isinstance(obj,dict): return
        ident=_clean(obj.get('id') or obj.get('objectId') or obj.get('sid') or obj.get('arn') or obj.get('UserId') or obj.get('RoleId') or obj.get('userPrincipalName') or obj.get('UserName') or obj.get('RoleName') or obj.get('name') or obj.get('SamAccountName'))
        if not ident: return
        name=_clean(obj.get('displayName') or obj.get('name') or obj.get('userPrincipalName') or obj.get('UserName') or obj.get('RoleName') or obj.get('SamAccountName') or ident)
        privileged=bool(obj.get('isPrivileged') or obj.get('adminCount')==1 or obj.get('isGlobalAdmin') or obj.get('is_admin') or obj.get('privileged'))
        enabled=obj.get('accountEnabled', obj.get('enabled', obj.get('Enabled', True)))
        enabled=None if enabled is None else bool(enabled)
        principals.append({'external_id':ident,'kind':kind,'name':name,'enabled':enabled,'privileged':privileged,'attributes':_redact(obj)})
    def add_group(obj):
        if not isinstance(obj,dict): return
        ident=_clean(obj.get('id') or obj.get('objectId') or obj.get('sid') or obj.get('arn') or obj.get('GroupId') or obj.get('distinguishedName') or obj.get('GroupName') or obj.get('name'))
        if not ident: return
        groups.append({'external_id':ident,'name':_clean(obj.get('displayName') or obj.get('GroupName') or obj.get('name') or ident),'attributes':_redact(obj)})
        members=obj.get('members') or obj.get('member') or obj.get('Members') or obj.get('Users') or []
        if isinstance(members,list):
            for m in members[:MAX_ITEMS]:
                mid=_clean(m.get('id') or m.get('objectId') or m.get('UserId') or m.get('UserName') or m.get('name') or m.get('distinguishedName') if isinstance(m,dict) else m)
                if mid: relationships.append({'source_type':'principal','source_id':mid,'relation':'member_of','target_type':'group','target_id':ident})
    if p=='active_directory':
        root=safe if isinstance(safe,dict) else {}
        for k in ('users','computers','domain_controllers'):
            for x in root.get(k,[]) if isinstance(root.get(k,[]),list) else []: add_principal(x, 'computer' if k=='computers' else 'domain_controller' if k=='domain_controllers' else 'user')
        for x in root.get('groups',[]) if isinstance(root.get('groups',[]),list) else []: add_group(x)
        for k in ('organizational_units','domains','trusts','group_policies','certificate_templates','delegations'):
            for x in root.get(k,[]) if isinstance(root.get(k,[]),list) else []:
                if isinstance(x,dict):
                    rid=_clean(x.get('id') or x.get('distinguishedName') or x.get('name') or x.get('dnsRoot'))
                    if rid: resources.append({'external_id':rid,'kind':k,'name':_clean(x.get('name') or x.get('dnsRoot') or rid),'attributes':_redact(x)})
        for x in root.get('permissions',[]) if isinstance(root.get('permissions',[]),list) else []:
            if isinstance(x,dict):
                policies.append(_redact(x))
                principal=_clean(x.get('principal') or x.get('identity') or x.get('trustee'))
                resource=_clean(x.get('resource') or x.get('object') or x.get('target'))
                permission=_clean(x.get('permission') or x.get('right') or x.get('access_mask') or 'directory_permission')
                if principal and resource:
                    resources.append({'external_id':resource,'kind':'directory_resource','name':resource,'attributes':{}})
                    relationships.append({'source_type':'principal','source_id':principal,'relation':permission,'target_type':'resource','target_id':resource})
    elif p=='entra_id':
        root=safe if isinstance(safe,dict) else {}
        entra_users=safe if isinstance(safe,list) else root.get('users',root.get('value',[]) if isinstance(root.get('value',[]),list) else [])
        for x in entra_users: add_principal(x,'user')
        for x in root.get('groups',[]): add_group(x)
        for x in root.get('servicePrincipals',[]): add_principal(x,'service_principal')
        for x in root.get('directoryRoles',[]):
            rid=_clean(x.get('id') or x.get('displayName'))
            if rid: resources.append({'external_id':rid,'kind':'directory_role','name':_clean(x.get('displayName') or rid),'attributes':_redact(x)})
        for warning in root.get('collection_warnings',[]) if isinstance(root.get('collection_warnings',[]),list) else []:
            if isinstance(warning,dict): policies.append({'id':'collection_warning:'+_clean(warning.get('collection')),'collection_warning':_redact(warning)})
        for x in root.get('roleAssignments',[]):
            policies.append(_redact(x))
            principal=_clean(x.get('principalId') or x.get('principal_id')) if isinstance(x,dict) else ''
            role=_clean(x.get('roleDefinitionId') or x.get('role_id') or x.get('roleName')) if isinstance(x,dict) else ''
            if principal and role:
                resources.append({'external_id':role,'kind':'directory_role','name':_clean(x.get('roleName') or role),'attributes':_redact(x)})
                relationships.append({'source_type':'principal','source_id':principal,'relation':'assigned_role','target_type':'resource','target_id':role})
    elif p=='aws_iam':
        root=safe if isinstance(safe,dict) else {}
        aws_users=root.get('Users',root.get('UserDetailList',root.get('users',[])))
        aws_roles=root.get('Roles',root.get('RoleDetailList',root.get('roles',[])))
        aws_groups=root.get('Groups',root.get('GroupDetailList',root.get('groups',[])))
        def aws_policy_edges(obj, source_id, source_type='principal'):
            if not isinstance(obj,dict): return
            attached=obj.get('AttachedManagedPolicies',[]) or []
            inline=obj.get('UserPolicyList',obj.get('GroupPolicyList',obj.get('RolePolicyList',[]))) or []
            for policy in attached:
                if not isinstance(policy,dict): continue
                rid=_clean(policy.get('PolicyArn') or policy.get('PolicyName'))
                if rid:
                    resources.append({'external_id':rid,'kind':'iam_policy','name':_clean(policy.get('PolicyName') or rid),'attributes':_redact(policy)})
                    relationships.append({'source_type':source_type,'source_id':source_id,'relation':'attached_policy','target_type':'resource','target_id':rid})
            for policy in inline:
                if not isinstance(policy,dict): continue
                rid=f"inline-policy:{source_id}:{_clean(policy.get('PolicyName') or 'unnamed')}"
                resources.append({'external_id':rid,'kind':'iam_inline_policy','name':_clean(policy.get('PolicyName') or rid),'attributes':_redact(policy)})
                relationships.append({'source_type':source_type,'source_id':source_id,'relation':'inline_policy','target_type':'resource','target_id':rid})
        for x in aws_users:
            add_principal(x,'user'); aws_policy_edges(x,_clean(x.get('UserId') or x.get('UserName')))
        for x in aws_roles:
            add_principal(x,'role'); aws_policy_edges(x,_clean(x.get('Arn') or x.get('RoleId') or x.get('RoleName')))
        for x in aws_groups:
            add_group(x); aws_policy_edges(x,_clean(x.get('GroupId') or x.get('GroupName')),'group')
        for x in root.get('Policies',root.get('policies',[])): policies.append(_redact(x))
        for x in root.get('Resources',[]):
            if isinstance(x,dict):
                rid=_clean(x.get('arn') or x.get('id') or x.get('name'))
                if rid: resources.append({'external_id':rid,'kind':'aws_resource','name':_clean(x.get('name') or rid),'attributes':_redact(x)})
    elif p=='gcp_iam':
        root=safe if isinstance(safe,dict) else {}
        bindings=root.get('bindings',[])
        for b in bindings if isinstance(bindings,list) else []:
            if not isinstance(b,dict): continue
            role=_clean(b.get('role'))
            if role: resources.append({'external_id':role,'kind':'iam_role','name':role,'attributes':_redact(b)})
            for member in b.get('members',[]) if isinstance(b.get('members',[]),list) else []:
                member=_clean(member)
                if not member: continue
                relationships.append({'source_type':'principal','source_id':member,'relation':'granted_role','target_type':'resource','target_id':role})
                principals.append({'external_id':member,'kind':member.split(':',1)[0] if ':' in member else 'principal','name':member,'enabled':True,'privileged':role.lower() in ('roles/owner','roles/editor','roles/iam.securityadmin'),'attributes':{}})
    elif p=='windows_local':
        root=safe if isinstance(safe,dict) else {}
        for x in root.get('users',[]): add_principal(x,'local_user')
        for x in root.get('groups',[]): add_group(x)
        for x in root.get('policies',[]): policies.append(_redact(x))
    else:
        for x in items: add_principal(x, _clean(x.get('kind','principal')) if isinstance(x,dict) else 'principal')
        root=safe if isinstance(safe,dict) else {}
        for x in root.get('groups',[]): add_group(x)
        for x in root.get('resources',[]):
            if isinstance(x,dict):
                rid=_clean(x.get('id') or x.get('name'))
                if rid: resources.append({'external_id':rid,'kind':_clean(x.get('kind','resource')),'name':_clean(x.get('name') or rid),'attributes':_redact(x)})
        for x in root.get('relationships',[]):
            if isinstance(x,dict): relationships.append({k:_clean(x.get(k)) for k in ('source_type','source_id','relation','target_type','target_id')})
        policies.extend(_redact(root.get('policies',[])))
    # Stable de-duplication across pages/exports. Preserve all group members and
    # merge source attributes instead of counting duplicate external identities.
    def dedupe_objects(values, merge_members=False):
        merged={}
        for item in values:
            key=_clean(item.get('external_id'))
            if not key: continue
            if key not in merged: merged[key]=item; continue
            prior=merged[key]
            prior['attributes']={**(prior.get('attributes') or {}),**(item.get('attributes') or {})}
            if merge_members:
                prior['members']=list(dict.fromkeys((prior.get('members') or [])+(item.get('members') or [])))
            for field in ('kind','name','enabled','privileged'):
                if item.get(field) is not None: prior[field]=item[field]
        return list(merged.values())
    principals=dedupe_objects(principals)
    groups=dedupe_objects(groups,True)
    resources=dedupe_objects(resources)
    unique_edges=[]; seen_edges=set()
    for edge in relationships:
        key=tuple(edge.get(k) for k in ('source_type','source_id','relation','target_type','target_id'))
        if key not in seen_edges: seen_edges.add(key); unique_edges.append(edge)
    relationships=unique_edges
    unique_policies=[]; seen_policies=set()
    for policy in policies:
        key=hashlib.sha256(json.dumps(policy,sort_keys=True,default=str).encode()).hexdigest()
        if key not in seen_policies: seen_policies.add(key); unique_policies.append(policy)
    policies=unique_policies
    # Group memberships can reference identities not separately returned; retain relationship evidence.
    for rel in relationships:
        if rel['source_type']=='principal' and rel['source_id'] and not any(x['external_id']==rel['source_id'] for x in principals):
            principals.append({'external_id':rel['source_id'],'kind':'referenced_principal','name':rel['source_id'],'enabled':None,'privileged':False,'attributes':{'source':'relationship_reference'}})
    digest=hashlib.sha256(json.dumps(safe,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    return {'provider':p,'source':_clean(source,200),'payload_sha256':digest,'principals':principals,'groups':groups,'resources':resources,'relationships':relationships,'policies':policies,'raw_redacted':safe}


def analyze_risk(inventory: dict) -> list[dict]:
    findings=[]
    def finding(code,title,severity,confidence,detail,fix,subject='directory'):
        findings.append({'check_id':code,'title':title,'severity':severity,'confidence':confidence,'status':'Suspected','subject':subject,'detail':detail,'remediation':fix,'verification':'Re-run the same read-only inventory and compare the resulting effective membership/policy evidence.'})
    principals=inventory.get('principals',[]); groups=inventory.get('groups',[]); policies=inventory.get('policies',[]); resources=inventory.get('resources',[])
    for p in principals:
        attrs=p.get('attributes') or {}; name=(p.get('name') or '').lower()
        if p.get('privileged'):
            finding('identity.privileged_principal','Privileged identity requires least-privilege review','high','medium',f"{p.get('name')} is marked privileged by source metadata. Confirm necessity, scope, MFA and time-bound elevation.",'Remove standing privilege where unnecessary; use delegated roles, just-in-time elevation and monitored break-glass accounts.',p.get('external_id',''))
        if p.get('enabled') is False and p.get('privileged'):
            finding('identity.disabled_privileged','Disabled privileged identity remains assigned privilege','medium','medium',f"{p.get('name')} is disabled but retains privileged metadata.",'Review stale privileged memberships and remove unnecessary assignments through approved identity administration.',p.get('external_id',''))
        if attrs.get('mfaEnabled') is False or attrs.get('mfa_enabled') is False or attrs.get('MfaEnabled') is False:
            finding('identity.mfa_missing','MFA reported disabled for identity','high','high',f"Source reports MFA disabled for {p.get('name')}.",'Require phishing-resistant MFA for privileged users and strong MFA for all interactive identities.',p.get('external_id',''))
        # Active Directory userAccountControl bits and msDS-SupportedEncryptionTypes
        # are source metadata; flag indicators without claiming exploitability.
        try: uac=int(attrs.get('userAccountControl') or 0)
        except (TypeError,ValueError): uac=0
        if uac & 0x400000:
            finding('identity.kerberos_no_preauth','Kerberos pre-authentication disabled','high','high',f"AD account {p.get('name')} has DONT_REQUIRE_PREAUTH set in userAccountControl.",'Enable Kerberos pre-authentication after compatibility review and rotate the account secret through approved identity administration.',p.get('external_id',''))
        try: enc=int(attrs.get('msDS-SupportedEncryptionTypes') or attrs.get('supportedEncryptionTypes') or 0)
        except (TypeError,ValueError): enc=0
        if enc and enc & 0x7:
            finding('identity.kerberos_legacy_encryption','Kerberos account permits legacy encryption types','high','medium',f"AD account {p.get('name')} advertises DES/RC4 encryption flags in msDS-SupportedEncryptionTypes.",'Migrate dependencies and require AES Kerberos encryption; validate service compatibility before removing legacy types.',p.get('external_id',''))
    for g in groups:
        n=(g.get('name') or '').lower()
        if any(x in n for x in ('domain admins','enterprise admins','schema admins','global administrators','organization management','administrators')):
            finding('identity.sensitive_group','Sensitive administrative group requires membership review','high','medium',f"Group {g.get('name')} is a commonly privileged group. Imported member edges should be reviewed for necessity.",'Restrict membership to named administrators, use separate admin identities, monitor changes and periodically recertify.',g.get('external_id',''))
    for pol in policies:
        if not isinstance(pol,dict): continue
        text=json.dumps(pol).lower()
        if any(k in text for k in ('allow_all','*:*','administratoraccess','roles/owner','domain users','unconstrained delegation')):
            finding('identity.broad_permission','Potentially broad permission or delegation requires validation','high','low','Policy evidence contains a broad permission, owner/admin role, wildcard or delegation indicator. The parser does not prove effective access.','Inspect effective permissions and inheritance; replace wildcard/broad grants with resource-scoped roles and document exceptions.',_clean(pol.get('id') or pol.get('arn') or pol.get('name') or 'policy'))
        if 'mfa' in text and ('false' in text or 'notrequired' in text):
            finding('identity.policy_mfa','Policy evidence may not require MFA','high','low','Policy text includes an MFA-related setting that appears permissive. Validate provider semantics.','Require MFA for interactive and privileged access; test with provider policy evaluation.',_clean(pol.get('id') or pol.get('name') or 'policy'))
    for resource in resources:
        kind=(resource.get('kind') or '').lower(); attrs=resource.get('attributes') or {}; blob=json.dumps(attrs).lower(); subject=resource.get('external_id','')
        if kind in ('iam_policy','iam_inline_policy') and any(x in blob for x in ('administratoraccess','poweruseraccess','\"action\":\"*\"','\"resource\":\"*\"')):
            finding('identity.broad_iam_policy','Broad cloud IAM policy attachment requires review','high','medium',f"Policy {resource.get('name')} appears to contain broad administrator or wildcard permissions.",'Replace broad managed/inline policies with least-privilege actions and resource ARNs; review effective access and permission boundaries.',subject)
        if kind=='trusts':
            weak_sid=attrs.get('sidFilteringEnabled') is False or attrs.get('sid_filtering') is False or 'sidfiltering:false' in blob
            broad=attrs.get('selectiveAuthentication') is False or attrs.get('selective_authentication') is False
            if weak_sid or broad or str(attrs.get('direction') or attrs.get('trustDirection') or '').lower() in ('bidirectional','both','inbound','1','3'):
                finding('identity.risky_trust','Trust relationship requires security review','high','medium',f"Trust {resource.get('name')} reports a potentially broad direction, disabled SID filtering or disabled selective authentication.",'Validate trust direction, SID filtering, selective authentication, name-suffix routing and business necessity; remove or constrain unnecessary trusts.',subject)
        if kind in ('delegations','delegation') and any(x in blob for x in ('unconstrained','trustedfordelegation": true','unconstraineddelegation": true')):
            finding('identity.risky_delegation','Potentially unsafe Kerberos delegation','critical','medium',f"Delegation evidence for {resource.get('name')} contains an unconstrained-delegation indicator.",'Remove unconstrained delegation where possible; prefer resource-based constrained delegation with explicit principals and continuously review service accounts.',subject)
        if kind in ('certificate_templates','certificateservices','adcs') and any(x in blob for x in ('enrolleesuppliessubject": true','anypurpose": true','nosecurityextension": true','enroll: authenticated users')):
            finding('identity.risky_adcs_template','Certificate Services template requires review','high','low',f"Certificate template {resource.get('name')} contains a high-risk enrollment or subject-name indicator.",'Review template EKUs, enrollment ACLs, subject-name supply, manager approval, issuance requirements and CA publication. Remove broad enrollment and unnecessary client-authentication capability.',subject)
    for pol in policies:
        if not isinstance(pol,dict): continue
        text=json.dumps(pol).lower(); subject=_clean(pol.get('id') or pol.get('name') or 'policy')
        admins=pol.get('administrators') or pol.get('Administrators')
        if isinstance(admins,list) and admins:
            finding('identity.local_administrators','Local Administrators membership requires review','high','medium',f"The local host export lists {len(admins)} member(s) of the Administrators group.",'Restrict local administrator membership to managed privileged identities, use LAPS/Windows LAPS for local admin passwords and monitor membership changes.',subject)
        weak_checks=[('identity.ldap_signing','LDAP signing or channel binding may be weak',('ldapserverintegrity": 1','ldap_signing": false','channelbinding": "never"','channel_binding": false'),'Require LDAP signing and channel binding where supported; inventory legacy clients before enforcing.'),('identity.kerberos_legacy','Legacy Kerberos encryption or pre-authentication weakness',('rc4-hmac','des-cbc','dosencryptiontypes": 0','donthaverequiredpreauth": true'),'Disable DES/RC4 where compatible, require Kerberos pre-authentication and rotate affected service credentials through approved administration.'),('identity.password_policy','Password policy may be weak',('minimumpasswordlength": 0','minimumpasswordlength": 6','passwordhistory": 0','lockoutthreshold": 0','minimum password length: 0','minimum password length: 6','lockout threshold: never','minpwdlength": "6"','minpwdlength": "0"'),'Apply current organization password guidance, block compromised passwords, configure appropriate lockout and use MFA; avoid forced periodic changes absent compromise.'),('identity.mfa_policy','Identity policy may not require MFA',('mfa_required": false','requiremfa": false','mfa": "disabled"'),'Require phishing-resistant MFA for administrators and strong MFA for all interactive identities.')]
        for code,title,patterns,fix in weak_checks:
            if any(pattern in text for pattern in patterns): finding(code,title,'high','low',f"Policy {subject} contains a configuration indicator requiring provider-specific validation.",fix,subject)
    if not principals and not groups and not resources:
        finding('identity.empty_inventory','Identity inventory contains no normalized objects','info','high','No users, groups or resources were recognized in the imported dataset.','Import a supported read-only directory or cloud identity export.')
    # deterministic de-duplication
    out=[]; seen=set()
    for f in findings:
        key=(f['check_id'],f['subject'])
        if key not in seen: seen.add(key); out.append(f)
    return out


def connector_catalog() -> dict:
    import shutil, platform
    tools={k:shutil.which(k) for k in ('ldapsearch','pwsh','powershell','az','aws','gcloud')}
    return {'read_only':True,'platform':platform.system(),'connectors':{
      'active_directory':{'tool':'ldapsearch','available':bool(tools['ldapsearch']),'mode':'LDAPS read-only search using current Kerberos GSSAPI ticket; no password collection','live_queries':'LDAPS RootDSE + scoped domain inventory query after exact asset permission'},
      'windows_local':{'tool':'powershell' if tools['pwsh'] or tools['powershell'] else None,'available':bool(tools['pwsh'] or tools['powershell']),'mode':'fixed read-only Get-LocalUser/Get-LocalGroup and local Administrators membership query'},
      'entra_id':{'tool':'az','available':bool(tools['az']),'mode':'Azure CLI read-only directory list operations'},
      'aws_iam':{'tool':'aws','available':bool(tools['aws']),'mode':'AWS IAM list/get operations only'},
      'gcp_iam':{'tool':'gcloud','available':bool(tools['gcloud']),'mode':'Google Cloud get-iam-policy only'}},'tool_paths':tools,'not_supported':['credential collection','password authentication probing','account changes','policy writes','ticket manipulation','password spraying']}


def parse_ldif(text: str) -> list[dict]:
    """Parse bounded LDAP LDIF records; decode base64 values without retaining passwords."""
    import base64
    if len(text.encode('utf-8',errors='replace')) > 8*1024*1024: raise ValueError('LDIF exceeds 8 MB.')
    unfolded=[]
    for line in text.replace('\r\n','\n').split('\n'):
        if line.startswith(' ') and unfolded: unfolded[-1]+=line[1:]
        else: unfolded.append(line)
    records=[]; current={}
    for line in unfolded+['']:
        if not line.strip():
            if current: records.append(current); current={}
            continue
        if line.startswith('#') or ':' not in line: continue
        key,rest=line.split(':',1); binary=rest.startswith(':'); value=rest[1:] if binary else rest
        if value.startswith(' '): value=value[1:]
        if binary:
            try: value=base64.b64decode(value,validate=False).decode('utf-8',errors='replace')
            except Exception: value='[binary value omitted]'
        key=key.lower()
        if SECRET_KEYS.search(key): continue
        current.setdefault(key,[]).append(value[:4000])
        if len(current)>100: raise ValueError('LDIF record has too many attributes.')
        if len(records)>=MAX_ITEMS: raise ValueError('LDIF contains too many records.')
    return records


def normalize_ad_ldif(records: list[dict], domain: str) -> dict:
    """Map a bounded, read-only LDAP search result to the R10 AD export shape."""
    root={'users':[],'groups':[],'computers':[],'domain_controllers':[],'organizational_units':[],'domains':[{'dnsRoot':domain,'name':domain}], 'trusts':[],'group_policies':[],'delegations':[],'certificate_templates':[],'permissions':[],'policies':[]}
    def one(rec,key,default=''):
        vals=rec.get(key.lower(),[]); return vals[0] if vals else default
    for rec in records:
        dn=one(rec,'dn'); classes=[x.lower() for x in rec.get('objectclass',[])]; name=one(rec,'cn') or one(rec,'samaccountname') or dn
        if not dn: continue
        if 'group' in classes:
            root['groups'].append({'id':dn,'name':name,'members':rec.get('member',[])})
        elif 'computer' in classes:
            uac=int(one(rec,'useraccountcontrol','0') or 0)
            obj={'id':dn,'name':name,'dNSHostName':one(rec,'dnshostname'),'userAccountControl':uac,'msDS-SupportedEncryptionTypes':one(rec,'msds-supportedencryptiontypes'),'servicePrincipalNames':rec.get('serviceprincipalname',[])}
            if uac & 8192: root['domain_controllers'].append(obj)
            else: root['computers'].append(obj)
            delegation=rec.get('msds-allowedtodelegateto',[])
            if delegation or (uac & 524288): root['delegations'].append({'id':dn,'name':name,'unconstrainedDelegation':bool(uac & 524288),'allowedToDelegateTo':delegation})
        elif 'user' in classes:
            uac=int(one(rec,'useraccountcontrol','0') or 0)
            root['users'].append({'id':dn,'name':name,'SamAccountName':one(rec,'samaccountname'),'adminCount':int(one(rec,'admincount','0') or 0),'enabled':not bool(uac & 2),'userAccountControl':uac,'msDS-SupportedEncryptionTypes':one(rec,'msds-supportedencryptiontypes'),'servicePrincipalNames':rec.get('serviceprincipalname',[]),'dontRequirePreAuth':bool(uac & 0x400000)})
            delegation=rec.get('msds-allowedtodelegateto',[])
            if delegation or (uac & 524288): root['delegations'].append({'id':dn,'name':name,'unconstrainedDelegation':bool(uac & 524288),'allowedToDelegateTo':delegation})
        elif 'organizationalunit' in classes:
            root['organizational_units'].append({'id':dn,'name':name})
        elif 'trusteddomain' in classes:
            root['trusts'].append({'id':dn,'name':one(rec,'trustpartner',name),'trustDirection':one(rec,'trustdirection'),'trustAttributes':one(rec,'trustattributes')})
        elif 'grouppolicycontainer' in classes:
            root['group_policies'].append({'id':dn,'name':name,'gPCFileSysPath':one(rec,'gpcfilesyspath')})
        elif 'domaindns' in classes or 'domain' in classes:
            root['policies'].append({'id':dn,'name':'Default domain password and Kerberos policy','minPwdLength':one(rec,'minpwdlength'),'pwdHistoryLength':one(rec,'pwdhistorylength'),'lockoutThreshold':one(rec,'lockoutthreshold'),'maxPwdAge':one(rec,'maxpwdage'),'maxPwdFailureTime':one(rec,'maxpwdfailuretime'),'domainFunctionality':one(rec,'msds-behavior-version')})
    return root
