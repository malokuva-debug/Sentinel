"""R17.5 bounded, read-only infrastructure adapters.

All external commands use fixed argument arrays, bounded output/time, no shell,
and caller-supplied exact project/asset authorization. This module never changes
source infrastructure. It returns source-attributed observations only.
"""
from __future__ import annotations
import asyncio, ipaddress, json, os, re, shutil, socket, ssl, subprocess, time
from datetime import datetime, timezone
from typing import Any

MAX_OUTPUT = 4 * 1024 * 1024
MAX_ITEMS = 10000

class AdapterError(RuntimeError):
    pass

def _stamp(): return datetime.now(timezone.utc).isoformat()

def _redact_cli_error(value: str) -> str:
    value=re.sub(r'(?i)(access[_ -]?token|refresh[_ -]?token|client[_ -]?secret|password|secret|authorization)\s*[:=]\s*[^\s,;]+',r'\1=[REDACTED]',value)
    value=re.sub(r'(?i)bearer\s+[A-Za-z0-9._~+/-]+=*','Bearer [REDACTED]',value)
    return value[-4000:]

def bounded_command(argv: list[str], timeout: int = 20, output_limit: int = MAX_OUTPUT, env: dict | None = None) -> dict:
    if not argv or any(not isinstance(x, str) or '\x00' in x for x in argv):
        raise AdapterError('Invalid fixed adapter argument vector.')
    if timeout < 1 or timeout > 120 or output_limit < 1024 or output_limit > MAX_OUTPUT:
        raise AdapterError('Adapter bounds are outside the permitted range.')
    binary = shutil.which(argv[0])
    if not binary: return {'status':'unavailable','reason':f'Required tool {argv[0]} is not installed.','tool':argv[0]}
    for attempt in range(3):
        try:
            p = subprocess.run([binary, *argv[1:]], capture_output=True, timeout=timeout, check=False,
                               shell=False, env=env, text=False)
        except subprocess.TimeoutExpired:
            return {'status':'timeout','tool':argv[0],'reason':f'Command exceeded {timeout}s.','attempts':attempt+1}
        except OSError as exc:
            return {'status':'error','tool':argv[0],'reason':type(exc).__name__,'attempts':attempt+1}
        if len(p.stdout) > output_limit or len(p.stderr) > min(output_limit, 256*1024):
            return {'status':'output_limit','tool':argv[0],'reason':'Command output exceeded configured bound.','attempts':attempt+1}
        stderr=p.stderr.decode('utf-8','replace')
        throttled=bool(re.search(r'(?i)(429|too.?many.?requests|throttl|rate.?limit|resource.?exhausted)',stderr))
        if p.returncode!=0 and throttled and attempt<2:
            time.sleep(0.25*(attempt+1))
            continue
        return {'status':'ok' if p.returncode == 0 else 'error','tool':argv[0], 'returncode':p.returncode,
                'stdout':p.stdout.decode('utf-8','replace'), 'stderr':_redact_cli_error(stderr),'attempts':attempt+1,
                'throttling_retries':attempt if throttled else 0}
    return {'status':'error','tool':argv[0],'reason':'Retry budget exhausted.'}

def resolve_dns(host: str) -> dict:
    """Resolve exact hostname and report A/AAAA results from system resolver."""
    host = host.strip().rstrip('.')
    if not host or len(host)>253 or not re.fullmatch(r'[A-Za-z0-9.-]+',host) or '..' in host:
        raise ValueError('Invalid exact DNS hostname.')
    try: rows = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc: return {'status':'error','error_class':type(exc).__name__,'hostname':host,'observed_at':_stamp(),'source':'system resolver'}
    addrs = sorted({r[4][0].split('%')[0] for r in rows})
    return {'status':'ok' if addrs else 'empty','hostname':host,'addresses':addrs,
            'families':sorted({'IPv6' if ':' in x else 'IPv4' for x in addrs}),
            'observed_at':_stamp(),'source':'system resolver','verification':'resolver response only; DNSSEC not validated'}

async def udp_check(host: str, port: int, timeout: float = 1.0) -> dict:
    """Bounded UDP reachability check; sends an empty datagram only."""
    if type(port) is not int or port not in {53,67,68,69,123,137,161,500,514,520,1194,1701,4500}:
        raise ValueError('UDP port is outside the R17.5 safe service allowlist.')
    if not 0.1 <= timeout <= 2.0: raise ValueError('UDP timeout must be 0.1–2 seconds.')
    from .infrastructure_r8 import safe_addresses
    try: addresses = safe_addresses(host)
    except ValueError as exc: return {'state':'unresolved','error':'target_rejected','reason':str(exc),'protocol':'udp','port':port}
    ip = ipaddress.ip_address(addresses[0])
    family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM); sock.settimeout(timeout)
    try:
        target=(str(ip),port,0,0) if family==socket.AF_INET6 else (str(ip),port)
        sock.sendto(b'',target)
        try: data,_=sock.recvfrom(512)
        except socket.timeout: return {'state':'no_response','protocol':'udp','port':port,'destination':str(ip),'method':'empty datagram; no application credentials or payload'}
        return {'state':'response_received','protocol':'udp','port':port,'destination':str(ip),'response_bytes':min(len(data),512),'method':'empty datagram; response truncated to metadata'}
    except OSError as exc: return {'state':'error','protocol':'udp','port':port,'error_class':type(exc).__name__}
    finally: sock.close()

async def tls_assess(host: str, port: int = 443, timeout: float = 3.0) -> dict:
    """Verify TLS chain/hostname using platform trust store; return certificate metadata."""
    if type(port) is not int or port not in {443,465,636,993,995,2376,5986,8443}:
        raise ValueError('TLS port is outside the R17.5 allowlist.')
    if not 0.5 <= timeout <= 5.0: raise ValueError('TLS timeout must be 0.5–5 seconds.')
    from .infrastructure_r8 import safe_addresses
    try: addresses=safe_addresses(host)
    except ValueError as exc: return {'status':'verification_failed','host':host,'error_class':'TargetRejected','reason':str(exc),'chain_verification':'not verified'}
    ctx=ssl.create_default_context(); ctx.check_hostname=True; ctx.verify_mode=ssl.CERT_REQUIRED
    last=None
    for address in addresses:
        try:
            raw=socket.create_connection((address,port),timeout=timeout)
            with raw:
                with ctx.wrap_socket(raw,server_hostname=host) as conn:
                    cert=conn.getpeercert(); cipher=conn.cipher()
                    return {'status':'verified','host':host,'port':port,'resolved_address':address,'tls_version':conn.version(),
                      'cipher':cipher[0] if cipher else None,'certificate':{'subject':cert.get('subject',()),'issuer':cert.get('issuer',()),'not_before':cert.get('notBefore'),'not_after':cert.get('notAfter'),'subject_alt_name':cert.get('subjectAltName',())[:100]},
                      'chain_verification':'platform trust store and hostname verification passed','observed_at':_stamp(),'source':'SENTINEL R17.5 TLS client'}
        except (OSError,ssl.SSLError) as exc: last=type(exc).__name__
    return {'status':'verification_failed','host':host,'port':port,'error_class':last,'chain_verification':'not verified'}

_CONTAINER_LIMIT=10000

def container_inventory(runtime: str, timeout: int = 20) -> dict:
    if runtime not in {'docker','podman'}: raise ValueError('Unsupported container runtime.')
    version=bounded_command([runtime,'version','--format','{{json .}}'],timeout=timeout,output_limit=512*1024)
    if version['status']!='ok': return {'status':version['status'],'runtime':runtime,'stage':'version','reason':version.get('reason') or version.get('stderr')}
    listing=bounded_command([runtime,'ps','--all','--no-trunc','--format','{{json .}}'],timeout=timeout,output_limit=MAX_OUTPUT)
    if listing['status']!='ok': return {'status':listing['status'],'runtime':runtime,'stage':'inventory','reason':listing.get('reason') or listing.get('stderr')}
    rows=[]
    for line in listing['stdout'].splitlines():
        if len(rows)>=MAX_ITEMS: break
        try: row=json.loads(line)
        except json.JSONDecodeError: continue
        cid=str(row.get('ID') or row.get('Id') or '')
        if cid: rows.append((cid,row))
    selected=rows[:500]
    if not selected: return {'status':'ok','runtime':runtime,'version':version['stdout'][:10000],'container_count':0,'containers':[],'truncated':False,'source':'live read-only runtime CLI','observed_at':_stamp()}
    inspect=bounded_command([runtime,'inspect',*[cid for cid,_ in selected]],timeout=min(timeout,45),output_limit=MAX_OUTPUT)
    if inspect['status']!='ok': return {'status':inspect['status'],'runtime':runtime,'stage':'inspect','reason':inspect.get('reason') or inspect.get('stderr'),'listed_count':len(rows)}
    try: inspected=json.loads(inspect['stdout'])
    except Exception: return {'status':'error','runtime':runtime,'stage':'inspect','reason':'Runtime inspect returned invalid JSON.'}
    by_id={str(x.get('Id') or ''):x for x in inspected if isinstance(x,dict)}
    image_ids=sorted({str(x.get('Image') or '') for x in inspected if isinstance(x,dict) and x.get('Image')})[:500]
    image_result=bounded_command([runtime,'image','inspect',*image_ids],timeout=min(timeout,45),output_limit=MAX_OUTPUT) if image_ids else {'status':'ok','stdout':'[]'}
    image_map={}
    if image_result.get('status')=='ok':
        try:
            for img in json.loads(image_result.get('stdout') or '[]'):
                if isinstance(img,dict): image_map[str(img.get('Id') or '')]={'id':img.get('Id'),'repo_tags':img.get('RepoTags') or [],'repo_digests':img.get('RepoDigests') or [],'created':img.get('Created'),'os':img.get('Os'),'architecture':img.get('Architecture'),'size_bytes':img.get('Size')}
        except Exception: image_map={}
    containers=[]
    for cid,row in selected:
        obj=by_id.get(cid) or next((x for key,x in by_id.items() if key.startswith(cid)),None)
        if not obj: continue
        cfg=obj.get('Config') or {}; host=obj.get('HostConfig') or {}; net=obj.get('NetworkSettings') or {}
        mounts=obj.get('Mounts') or []; ports=net.get('Ports') or {}
        containers.append({'id':cid,'name':row.get('Names') or obj.get('Name'),'image':cfg.get('Image'),'image_id':obj.get('Image'),
          'created':obj.get('Created'),'state':(obj.get('State') or {}).get('Status'),'image_metadata':image_map.get(str(obj.get('Image') or ''),{'status':'unavailable'}),'privileged':bool(host.get('Privileged')),
          'host_pid':bool(host.get('PidMode')=='host'),'host_network':bool(host.get('NetworkMode')=='host'),
          'cap_add':host.get('CapAdd') or [],'security_opt':host.get('SecurityOpt') or [],
          'mounts':[{'source':m.get('Source'),'destination':m.get('Destination'),'mode':m.get('Mode'),'rw':m.get('RW')} for m in mounts[:100]],
          'ports':ports,'restart_policy':(host.get('RestartPolicy') or {}).get('Name')})
    return {'status':'ok','runtime':runtime,'version':version['stdout'][:10000],'container_count':len(containers),'containers':containers,
            'truncated':len(rows)>len(selected),'listed_count':len(rows),'source':'live read-only runtime CLI','observed_at':_stamp(),
            'image_metadata_status':image_result.get('status'),'limitations':['Inventory is capped at 500 containers per run.','Image vulnerability analysis is not performed.','Runtime socket/API access is equivalent to privileged host access; operator context must be reviewed.']}

def kubernetes_inventory(timeout: int = 25, context: str | None = None) -> dict:
    if context is not None and (not isinstance(context,str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}',context)):
        raise ValueError('Invalid exact Kubernetes context name.')
    base=['kubectl'] + (['--context',context] if context else [])
    ver=bounded_command(base+['version','--output=json'],timeout=timeout,output_limit=512*1024)
    if ver['status']!='ok': return {'status':ver['status'],'stage':'version','reason':ver.get('reason') or ver.get('stderr')}
    out={}
    queries={'namespaces':['get','namespaces','-o','json'],'pods':['get','pods','--all-namespaces','-o','json'],
             'deployments':['get','deployments','--all-namespaces','-o','json'],'services':['get','services','--all-namespaces','-o','json'],
             'rbac_roles':['get','roles,rolebindings,clusterroles,clusterrolebindings','--all-namespaces','-o','json'],
             'network_policies':['get','networkpolicies','--all-namespaces','-o','json']}
    for key,args in queries.items():
        r=bounded_command(base+args+['--chunk-size=500'],timeout=timeout,output_limit=MAX_OUTPUT)
        if r['status']!='ok': return {'status':r['status'],'stage':key,'reason':r.get('reason') or r.get('stderr')}
        try: payload=json.loads(r['stdout'])
        except Exception: return {'status':'error','stage':key,'reason':'kubectl returned invalid JSON'}
        items=payload.get('items',[]) if isinstance(payload,dict) else []
        out[key]=items[:_CONTAINER_LIMIT]
    return {'status':'ok','context':context,'version':json.loads(ver['stdout']),'inventory':out,
            'counts':{k:len(v) for k,v in out.items()},'source':'live read-only kubectl queries','observed_at':_stamp(),
            'limitations':['RBAC rules are inventoried, not evaluated into effective permissions.','Secrets are not queried.']}

CLOUD_READONLY_COMMANDS={
 'aws_ec2':['aws','ec2','describe-instances','--output','json'],
 'azure_vms':['az','vm','list','--output','json'],
 'gcp_compute':['gcloud','compute','instances','list','--format=json'],
}
def cloud_inventory(provider: str, scope: str | None = None, timeout: int = 30) -> dict:
    """Read-only inventory via operator's existing official CLI session."""
    if provider not in CLOUD_READONLY_COMMANDS: raise ValueError('Unsupported cloud inventory provider.')
    argv=list(CLOUD_READONLY_COMMANDS[provider])
    if provider=='gcp_compute' and scope:
        if not re.fullmatch(r'[a-z][a-z0-9-]{4,28}[a-z0-9]',scope): raise ValueError('Invalid exact GCP project ID.')
        argv.extend(['--project',scope])
    if provider=='aws_ec2' and scope:
        if not re.fullmatch(r'\d{12}',scope): raise ValueError('Invalid exact AWS account ID.')
        who=bounded_command(['aws','sts','get-caller-identity','--output','json'],timeout=12,output_limit=128*1024)
        if who['status']!='ok': return {'status':who['status'],'stage':'identity','reason':who.get('stderr') or who.get('reason')}
        try: account=json.loads(who['stdout']).get('Account')
        except Exception: account=None
        if account!=scope: return {'status':'identity_mismatch','expected_account':scope}
    if provider=='azure_vms' and scope:
        if not re.fullmatch(r'[0-9a-fA-F-]{36}',scope): raise ValueError('Azure scope must be an exact tenant GUID.')
        who=bounded_command(['az','account','show','--query','tenantId','--output','tsv'],timeout=12,output_limit=128*1024)
        if who['status']!='ok' or who['stdout'].strip().casefold()!=scope.casefold(): return {'status':'identity_mismatch','expected_tenant':scope}
    r=bounded_command(argv,timeout=timeout,output_limit=MAX_OUTPUT)
    if r['status']!='ok': return {'status':r['status'],'provider':provider,'reason':r.get('stderr') or r.get('reason')}
    try: data=json.loads(r['stdout'])
    except Exception: return {'status':'error','provider':provider,'reason':'Cloud CLI returned invalid JSON.'}
    items=data if isinstance(data,list) else data.get('value',[])
    if provider=='aws_ec2' and isinstance(data,dict): items=[instance for reservation in data.get('Reservations',[]) for instance in reservation.get('Instances',[])]
    return {'status':'ok','provider':provider,'scope':scope,'items':items[:_CONTAINER_LIMIT] if isinstance(items,list) else [],
            'count':len(items) if isinstance(items,list) else None,'source':'official cloud CLI using existing operator session',
            'credential_handling':'SENTINEL does not collect or persist cloud credentials','observed_at':_stamp()}
