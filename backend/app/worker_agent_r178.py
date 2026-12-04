"""Reference SENTINEL R17.8 remote worker agent.

Only performs approved safe HTTP methods and TCP connect/TLS metadata checks.
No shell, plugin, exploit, packet injection, or arbitrary command execution.
"""
from __future__ import annotations
import argparse, asyncio, ipaddress, json, os, socket, ssl
from urllib.parse import urlsplit
import httpx

SUPPORTED={'r7.safe_http_request','r8.tcp_assessment'}
TLS_PORTS={443,465,636,853,993,995,8443}
MAX_HTTP_RESPONSE=1024*1024

def _target_host(asset:dict)->str:
    value=str(asset.get('identifier','')).strip()
    if not value: raise ValueError('Worker lease has no exact authorized asset identifier.')
    parsed=urlsplit(value if '://' in value else '//'+value)
    if not parsed.hostname: raise ValueError('Asset identifier is not a valid host.')
    return parsed.hostname.rstrip('.').encode('idna').decode('ascii').lower()

def _resolve_pinned_sync(host:str)->list[str]:
    answers=socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)
    addresses=sorted({x[4][0] for x in answers})
    if not addresses: raise OSError('Target did not resolve.')
    for address in addresses:
        ip=ipaddress.ip_address(address)
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
            raise PermissionError('Worker refuses loopback, link-local, multicast, unspecified or reserved destinations.')
    return addresses

async def _resolve_pinned(host:str)->list[str]:
    return await asyncio.to_thread(_resolve_pinned_sync,host)

async def tcp_connect_assessment(lease:dict)->dict:
    asset=lease.get('asset') or {}; host=_target_host(asset); payload=lease.get('payload') or {}
    ports=payload.get('ports')
    if not isinstance(ports,list) or not 1<=len(ports)<=100 or any(type(p) is not int or not 1<=p<=65535 for p in ports):
        raise ValueError('TCP worker accepts 1–100 explicit integer ports only.')
    addresses=await _resolve_pinned(host); results=[]
    for port in sorted(set(ports)):
        observation=None; last_error=None
        for ip in addresses:
            writer=None
            try:
                context=ssl.create_default_context() if port in TLS_PORTS else None
                _,writer=await asyncio.wait_for(asyncio.open_connection(ip,port,ssl=context,server_hostname=host if context else None),timeout=1.5)
                tls=None
                if writer.get_extra_info('ssl_object'):
                    obj=writer.get_extra_info('ssl_object'); cert=obj.getpeercert()
                    tls={'version':obj.version(),'cipher':obj.cipher()[0] if obj.cipher() else None,'subject':cert.get('subject',[]),'issuer':cert.get('issuer',[]),'not_after':cert.get('notAfter')}
                observation={'port':port,'state':'open','resolved_address':ip,'tls':tls,'method':'TCP connect/TLS handshake only; no application payload sent'}; break
            except ssl.SSLError as exc:
                observation={'port':port,'state':'open_tls_error','resolved_address':ip,'error_class':type(exc).__name__,'method':'TCP/TLS metadata only'}; break
            except (OSError,asyncio.TimeoutError) as exc: last_error=type(exc).__name__
            finally:
                if writer:
                    writer.close()
                    try: await writer.wait_closed()
                    except Exception: pass
        if observation is None: observation={'port':port,'state':'closed_or_filtered','error_class':last_error,'method':'TCP connect only'}
        results.append(observation)
    return {'target':host,'resolved_addresses_pinned':addresses,'observations':results,'verification':'untrusted_remote_observation'}

async def safe_http_request(lease:dict)->dict:
    asset=lease.get('asset') or {}; host=_target_host(asset); payload=lease.get('payload') or {}
    method=str(payload.get('method','GET')).upper(); url=payload.get('url')
    if method not in ('GET','HEAD','OPTIONS') or not isinstance(url,str) or len(url)>2048: raise ValueError('Only bounded GET, HEAD or OPTIONS requests are allowed.')
    p=urlsplit(url)
    if p.scheme not in ('http','https') or not p.hostname or p.hostname.rstrip('.').encode('idna').decode('ascii').lower()!=host or p.username or p.password or p.fragment or any(ord(c)<32 for c in url):
        raise PermissionError('HTTP URL host must exactly match the authorized asset; redirects and credentials are not followed.')
    port=p.port or (443 if p.scheme=='https' else 80)
    if port not in (80,443): raise PermissionError('Worker HTTP adapter supports only ports 80 and 443.')
    headers=payload.get('headers') or {}
    if not isinstance(headers,dict) or len(headers)>20: raise ValueError('HTTP headers exceed worker limits.')
    for key,value in headers.items():
        if not isinstance(key,str) or not isinstance(value,str) or not key.replace('-','').isalnum() or any(c in key+value for c in '\r\n') or len(value)>2048: raise ValueError('Invalid HTTP header.')
    addresses=await _resolve_pinned(host); path=p.path or '/'
    if p.query: path+='?'+p.query
    context=ssl.create_default_context() if p.scheme=='https' else None
    last=None
    for ip in addresses:
        writer=None
        try:
            reader,writer=await asyncio.wait_for(asyncio.open_connection(ip,port,ssl=context,server_hostname=host if context else None),timeout=8)
            request_headers={'Host':host,'Connection':'close','User-Agent':'SENTINEL-R17.8-Worker',**headers}
            wire=f'{method} {path} HTTP/1.1\r\n'+''.join(f'{k}: {v}\r\n' for k,v in request_headers.items())+'\r\n'
            writer.write(wire.encode('ascii') if all(ord(c)<128 for c in wire) else wire.encode('utf-8')); await writer.drain()
            header_blob=await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'),timeout=8)
            if len(header_blob)>32768: raise ValueError('HTTP response headers exceed 32 KiB.')
            lines=header_blob.decode('iso-8859-1','replace').split('\r\n'); status_parts=lines[0].split()
            if len(status_parts)<2 or not status_parts[1].isdigit(): raise ValueError('Invalid HTTP status line.')
            response_headers={}
            for line in lines[1:]:
                if ':' in line:
                    k,v=line.split(':',1); key=k.strip().lower()
                    if key in ('content-type','content-length','location','server','date','last-modified','etag','allow'): response_headers[key]=v.strip()[:512]
            body=await asyncio.wait_for(reader.read(MAX_HTTP_RESPONSE+1),timeout=8) if method!='HEAD' else b''
            body=body[:MAX_HTTP_RESPONSE]
            return {'method':method,'url':url,'status_code':int(status_parts[1]),'headers':response_headers,'body_preview':body.decode('utf-8','replace')[:4000],'body_bytes_captured':len(body),'truncated':len(body)>=MAX_HTTP_RESPONSE,'resolved_address':ip,'redirect_followed':False,'verification':'untrusted_remote_observation'}
        except Exception as exc: last=exc
        finally:
            if writer:
                writer.close()
                try: await writer.wait_closed()
                except Exception: pass
    raise OSError(f'Safe HTTP request failed: {type(last).__name__ if last else "network_error"}')

async def execute_claimed_job(lease:dict)->dict:
    kind=lease.get('job_type')
    if kind not in SUPPORTED: raise PermissionError('Worker agent refuses unregistered job type.')
    if not isinstance(lease.get('asset'),dict) or lease.get('asset',{}).get('scope_status')!='authorized' or lease.get('asset',{}).get('relationship')!='in_scope':
        raise PermissionError('Worker lease does not include a currently authorized in-scope asset.')
    from .recon_r5 import project_scope_allows
    try: project_scope_allows(lease.get('approved_scope') or [],lease['asset']['identifier'],lease['asset'].get('asset_type','host'))
    except Exception as exc: raise PermissionError('Worker lease asset does not match its explicit approved scope.') from exc
    expiry=lease.get('authorization_expires')
    if expiry:
        from datetime import date
        if date.fromisoformat(str(expiry)[:10])<date.today(): raise PermissionError('Project authorization expired before worker execution.')
    if kind=='r8.tcp_assessment': return await tcp_connect_assessment(lease)
    return await safe_http_request(lease)

class SentinelWorkerAgent:
    def __init__(self,base_url:str,token:str,certificate:str,private_key:str,ca_bundle:str,worker_id:str):
        if not base_url.startswith('https://'): raise ValueError('Remote worker transport requires HTTPS with mutual TLS.')
        if not token: raise ValueError('SENTINEL_WORKER_TOKEN is required.')
        self.base_url=base_url.rstrip('/'); self.worker_id=worker_id
        self.client=httpx.AsyncClient(base_url=self.base_url,verify=ca_bundle,cert=(certificate,private_key),headers={'Authorization':'Bearer '+token},timeout=20,follow_redirects=False)
    async def run_once(self)->bool:
        beat=await self.client.post('/api/r17.8/workers/heartbeat')
        beat.raise_for_status()
        claim=await self.client.post('/api/r17.8/workers/claim'); claim.raise_for_status(); lease=claim.json()
        if not lease.get('job_id'): return False
        headers={'X-Sentinel-Lease':lease['lease_token']}
        async def renew():
            while True:
                await asyncio.sleep(60)
                response=await self.client.post(f"/api/r17.8/workers/leases/{lease['lease_id']}/heartbeat",headers=headers)
                response.raise_for_status()
        execution=asyncio.create_task(execute_claimed_job(lease))
        renewal=asyncio.create_task(renew())
        try:
            done,_=await asyncio.wait((execution,renewal),return_when=asyncio.FIRST_COMPLETED)
            if execution in done:
                try: result=execution.result()
                except Exception as exc: result={'worker_error_class':type(exc).__name__,'verification':'untrusted_worker_error'}
            else:
                execution.cancel(); await asyncio.gather(execution,return_exceptions=True)
                renewal.result()
                result={'worker_error_class':'lease_renewal_failed','verification':'untrusted_worker_error'}
        finally:
            renewal.cancel(); await asyncio.gather(renewal,return_exceptions=True)
        response=await self.client.post(f"/api/r17.8/workers/leases/{lease['lease_id']}/complete",headers=headers,json={'result':result})
        response.raise_for_status(); return True
    async def close(self): await self.client.aclose()

async def _run_cli(args):
    token=os.getenv('SENTINEL_WORKER_TOKEN','')
    agent=SentinelWorkerAgent(args.url,token,args.cert,args.key,args.ca,args.worker_id)
    try:
        while True:
            did_work=await agent.run_once()
            if not did_work: await asyncio.sleep(args.poll_seconds)
    finally: await agent.close()

def main():
    parser=argparse.ArgumentParser(description='SENTINEL R17.8 authenticated remote worker')
    parser.add_argument('--url',required=True);parser.add_argument('--worker-id',required=True);parser.add_argument('--cert',required=True);parser.add_argument('--key',required=True);parser.add_argument('--ca',required=True);parser.add_argument('--poll-seconds',type=float,default=3.0)
    args=parser.parse_args()
    if not 1<=args.poll_seconds<=60: parser.error('--poll-seconds must be 1–60')
    asyncio.run(_run_cli(args))

if __name__=='__main__': main()
