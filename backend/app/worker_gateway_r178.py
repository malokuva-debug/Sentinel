"""Minimal mTLS-only gateway for remote R17.8 workers.

The main SENTINEL API stays loopback-only. This gateway exposes only worker
heartbeat/claim/lease endpoints and forwards verified client-certificate
fingerprints over a loopback channel authenticated with a shared HMAC secret.
"""
from __future__ import annotations
import argparse, asyncio, hashlib, hmac, os, re, ssl, time
import httpx
from .automation_r178 import worker_proxy_signature

_ALLOWED=re.compile(r"^/api/r17\.8/workers/(heartbeat|claim|leases/[1-9][0-9]*/(heartbeat|complete))$")
MAX_BODY=256*1024
MAX_HEADERS=32*1024

class WorkerGateway:
    def __init__(self,api_url:str,proxy_secret:str):
        if not api_url.startswith('http://127.0.0.1:') and not api_url.startswith('http://localhost:'):
            raise ValueError('Worker gateway may forward only to a loopback SENTINEL API.')
        if len(proxy_secret)<32: raise ValueError('SENTINEL_WORKER_PROXY_SECRET must contain at least 32 characters.')
        self.api_url=api_url.rstrip('/');self.secret=proxy_secret
        self.client=httpx.AsyncClient(base_url=self.api_url,trust_env=False,timeout=20,follow_redirects=False)
        self.semaphore=asyncio.Semaphore(128)

    async def handle(self,reader:asyncio.StreamReader,writer:asyncio.StreamWriter):
        async with self.semaphore:
            try:
                ssl_obj=writer.get_extra_info('ssl_object')
                cert_der=ssl_obj.getpeercert(binary_form=True) if ssl_obj else None
                if not cert_der: await self._respond(writer,403,b'{"detail":"mTLS client certificate required"}'); return
                fingerprint=hashlib.sha256(cert_der).hexdigest()
                line=await asyncio.wait_for(reader.readline(),timeout=5)
                if len(line)>8192: await self._respond(writer,413,b''); return
                parts=line.decode('ascii','strict').strip().split(' ')
                if len(parts)!=3 or parts[0] not in ('GET','POST') or not parts[2].startswith('HTTP/1.'):
                    await self._respond(writer,400,b''); return
                method,path,_=parts
                if not _ALLOWED.fullmatch(path): await self._respond(writer,404,b'{"detail":"worker gateway route not found"}'); return
                headers={}; consumed=0
                while True:
                    item=await asyncio.wait_for(reader.readline(),timeout=5); consumed+=len(item)
                    if consumed>MAX_HEADERS: await self._respond(writer,413,b''); return
                    if item in (b'\r\n',b'\n'): break
                    if b':' not in item: await self._respond(writer,400,b''); return
                    k,v=item.decode('iso-8859-1').split(':',1); key=k.strip().lower()
                    if key in headers: await self._respond(writer,400,b''); return
                    headers[key]=v.strip()
                if 'transfer-encoding' in headers: await self._respond(writer,400,b'{"detail":"chunked transfer is not accepted"}'); return
                try: size=int(headers.get('content-length','0'))
                except ValueError: await self._respond(writer,400,b''); return
                if size<0 or size>MAX_BODY: await self._respond(writer,413,b''); return
                body=await asyncio.wait_for(reader.readexactly(size),timeout=10) if size else b''
                ts=int(time.time()); signature=worker_proxy_signature(self.secret,fingerprint,ts,path)
                forwarded={}
                for key in ('authorization','x-sentinel-lease','content-type','idempotency-key'):
                    if key in headers: forwarded[key]=headers[key]
                forwarded.update({'X-Sentinel-Verified-Client-Cert':fingerprint,'X-Sentinel-Proxy-Timestamp':str(ts),'X-Sentinel-Proxy-Signature':signature})
                response=await self.client.request(method,path,content=body,headers=forwarded)
                safe_headers={k:v for k,v in response.headers.items() if k.lower() in ('content-type','content-length','cache-control')}
                safe_headers['connection']='close'
                payload=response.content[:MAX_BODY]
                safe_headers['content-length']=str(len(payload))
                head=f"HTTP/1.1 {response.status_code} {response.reason_phrase}\r\n"+''.join(f'{k}: {v}\r\n' for k,v in safe_headers.items())+'\r\n'
                writer.write(head.encode('ascii','replace')+payload);await writer.drain()
            except (asyncio.IncompleteReadError,asyncio.TimeoutError):
                pass
            except Exception:
                try: await self._respond(writer,502,b'{"detail":"worker gateway forwarding failure"}')
                except Exception: pass
            finally:
                writer.close()
                try: await writer.wait_closed()
                except Exception: pass

    async def _respond(self,writer,status,body):
        reason={400:'Bad Request',403:'Forbidden',404:'Not Found',413:'Payload Too Large',502:'Bad Gateway'}.get(status,'Error')
        writer.write(f'HTTP/1.1 {status} {reason}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n'.encode()+body)
        await writer.drain()

    async def close(self): await self.client.aclose()

async def serve(args):
    context=ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(args.cert,args.key);context.load_verify_locations(args.client_ca)
    context.verify_mode=ssl.CERT_REQUIRED;context.minimum_version=ssl.TLSVersion.TLSv1_2
    gateway=WorkerGateway(args.api_url,os.getenv('SENTINEL_WORKER_PROXY_SECRET',''))
    server=await asyncio.start_server(gateway.handle,args.host,args.port,ssl=context,limit=MAX_HEADERS+8192)
    async with server:
        try: await server.serve_forever()
        finally: await gateway.close()

def main():
    parser=argparse.ArgumentParser(description='SENTINEL R17.8 mTLS worker gateway')
    parser.add_argument('--host',default='0.0.0.0');parser.add_argument('--port',type=int,default=8443)
    parser.add_argument('--cert',required=True);parser.add_argument('--key',required=True);parser.add_argument('--client-ca',required=True)
    parser.add_argument('--api-url',default='http://127.0.0.1:8765')
    args=parser.parse_args()
    if not 1<=args.port<=65535: parser.error('--port must be 1–65535')
    asyncio.run(serve(args))

if __name__=='__main__': main()
