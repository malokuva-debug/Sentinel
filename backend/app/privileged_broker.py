"""Optional root broker. Exposes only fixed APT packages from trusted distro repos."""
import asyncio,json,os,shutil,signal,subprocess,syslog
from pathlib import Path
SOCKET=os.getenv('SENTINEL_PRIVILEGED_SOCKET','/run/sentinel-privileged/broker.sock')
ALLOWED={'nmap','whatweb','subfinder','httpx-toolkit','wafw00f','nuclei','iw','bluez','docker.io','podman'}
TRUSTED_SUFFIXES=('.kali.org','.kali.download','.debian.org','.ubuntu.com')
MAX_LINE=4096; MAX_OUTPUT=2*1024*1024

def _log(priority,message):
 try: syslog.syslog(priority,message)
 except OSError: print(message,file=__import__('sys').stderr,flush=True)

def repositories_are_trusted():
 paths=[Path('/etc/apt/sources.list'),*Path('/etc/apt/sources.list.d').glob('*.list'),*Path('/etc/apt/sources.list.d').glob('*.sources')]
 found=[]
 import re
 for path in paths:
  if not path.is_file(): continue
  for line in path.read_text(errors='ignore').splitlines():
   if line.lstrip().startswith('#'): continue
   for host in re.findall(r'https?://([^/\s]+)',line): found.append(host.split(':',1)[0].lower())
 return bool(found) and all(any(h==suffix[1:] or h.endswith(suffix) for suffix in TRUSTED_SUFFIXES) for h in found)

async def kill_group(proc):
 try: os.killpg(proc.pid,signal.SIGTERM)
 except ProcessLookupError: pass
 if proc.returncode is None:
  try: await asyncio.wait_for(proc.wait(),2)
  except asyncio.TimeoutError: pass
 # Kill remaining descendants even if the process-group leader has exited.
 try: os.killpg(proc.pid,signal.SIGKILL)
 except ProcessLookupError: pass
 if proc.returncode is None: await proc.wait()

def validate_request(req):
 operation=req.get('operation')
 if operation=='refresh_repositories': return operation,'refresh',[]
 if operation!='install_packages': raise ValueError('Operation not allowlisted')
 action=req.get('action','install'); pkgs=req.get('packages')
 if action not in ('install','update'): raise ValueError('Action not allowlisted')
 if not isinstance(pkgs,list) or not pkgs or len(pkgs)>20 or any(not isinstance(x,str) or x not in ALLOWED for x in pkgs) or len(set(pkgs))!=len(pkgs): raise ValueError('Package list contains an unapproved package')
 return operation,action,pkgs

async def handle(reader,writer):
 proc=None
 try:
  raw=await asyncio.wait_for(reader.readline(),timeout=3)
  if len(raw)>MAX_LINE: raise ValueError('Request too large')
  req=json.loads(raw)
  operation,action,pkgs=validate_request(req)
  import struct,socket
  sock=writer.get_extra_info('socket'); peer_uid=peer_gid=peer_pid=-1
  if sock:
   try: peer_pid,peer_uid,peer_gid=struct.unpack('3i',sock.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize('3i')))
   except OSError: pass
  _log(syslog.LOG_AUTHPRIV|syslog.LOG_NOTICE,f'SENTINEL privileged request operation={operation} peer_pid={peer_pid} peer_uid={peer_uid} peer_gid={peer_gid} packages={pkgs}')
  if not repositories_are_trusted(): raise RuntimeError('APT sources include an untrusted or unrecognized repository. No privileged package operation was run.')
  apt=shutil.which('apt-get')
  if not apt: raise RuntimeError('apt-get unavailable')
  args=[apt,'update'] if action=='refresh' else [apt,'install','-y','--no-install-recommends']
  if action=='update': args.append('--only-upgrade')
  proc=await asyncio.create_subprocess_exec(*args,*pkgs,stdin=asyncio.subprocess.DEVNULL,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.STDOUT,start_new_session=True,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','DEBIAN_FRONTEND':'noninteractive','LANG':'C'})
  total=0; chunks=[]; output_task=asyncio.create_task(proc.stdout.read(8192)); control_task=asyncio.create_task(reader.readline())
  async def pump():
   nonlocal total,output_task,control_task
   while True:
    done,_=await asyncio.wait({output_task,control_task},return_when=asyncio.FIRST_COMPLETED)
    if control_task in done:
     control=control_task.result()
     if not control or json.loads(control).get('operation')=='cancel':
      await kill_group(proc); raise RuntimeError('Package operation cancelled by API operator.')
     control_task=asyncio.create_task(reader.readline())
    if output_task in done:
     chunk=output_task.result()
     if not chunk: break
     total+=len(chunk)
     if total>MAX_OUTPUT: await kill_group(proc); raise RuntimeError('APT output limit exceeded; process terminated.')
     chunks.append(chunk)
     writer.write((json.dumps({'type':'output','text':chunk.decode(errors='replace')})+'\n').encode()); await writer.drain()
     output_task=asyncio.create_task(proc.stdout.read(8192))
   await proc.wait()
   if not control_task.done():
    control_task.cancel()
    await asyncio.gather(control_task,return_exceptions=True)
  await asyncio.wait_for(pump(),timeout=600)
  out=b''.join(chunks).decode(errors='replace')
  result={'type':'result','ok':proc.returncode==0,'returncode':proc.returncode,'output':out}
  if proc.returncode: result['error']='APT installation failed'
  _log(syslog.LOG_AUTHPRIV|syslog.LOG_NOTICE,f'SENTINEL privileged complete operation={operation} action={action} packages={pkgs} rc={proc.returncode}')
  writer.write((json.dumps(result)+'\n').encode())
 except Exception as e:
  _log(syslog.LOG_AUTHPRIV|syslog.LOG_ERR,f'SENTINEL privileged failure error={type(e).__name__}:{str(e)[:250]}')
  if proc is not None: await kill_group(proc)
  try: writer.write((json.dumps({'type':'result','ok':False,'error':str(e)[:500]})+'\n').encode())
  except Exception: pass
 finally:
  try: await writer.drain()
  finally: writer.close(); await writer.wait_closed()
async def main():
 if os.geteuid()!=0: raise SystemExit('Privileged broker must run as root via its systemd unit.')
 p=Path(SOCKET); p.parent.mkdir(parents=True,exist_ok=True); p.unlink(missing_ok=True)
 server=await asyncio.start_unix_server(handle,path=SOCKET,limit=MAX_LINE+1)
 os.chmod(SOCKET,0o660)
 async with server: await server.serve_forever()
if __name__=='__main__': asyncio.run(main())
