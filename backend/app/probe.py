"""Synchronous shell-free probes with strict time/output bounds and group cleanup."""
from __future__ import annotations
import os, selectors, shutil, signal, subprocess, time

class ProbeTimeout(RuntimeError): pass
class ProbeOutputLimit(RuntimeError): pass

def _terminate(proc):
 try: os.killpg(proc.pid,signal.SIGTERM)
 except ProcessLookupError: pass
 try: proc.wait(timeout=0.5)
 except subprocess.TimeoutExpired: pass
 try: os.killpg(proc.pid,signal.SIGKILL)
 except ProcessLookupError: pass
 if proc.poll() is None:
  try: proc.wait(timeout=1)
  except subprocess.TimeoutExpired: pass

def bounded_probe(argv,timeout=3.0,max_output_bytes=8192):
 if not isinstance(argv,(list,tuple)) or not argv or len(argv)>32: raise ValueError('Probe command must be a bounded argument array.')
 args=[str(x) for x in argv]
 if any(not x or '\x00' in x or len(x)>4096 for x in args): raise ValueError('Invalid probe argument.')
 path=args[0]
 if not os.path.isabs(path): path=shutil.which(path) or ''
 if not path or not os.path.isfile(path) or not os.access(path,os.X_OK): raise FileNotFoundError(path or args[0])
 args[0]=path
 if timeout<=0 or timeout>10 or max_output_bytes<128 or max_output_bytes>65536: raise ValueError('Probe limits out of range.')
 env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C'}
 for key in ('HOME','TMPDIR'):
  if key in os.environ: env[key]=os.environ[key]
 proc=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=env,start_new_session=True,close_fds=True)
 chunks=[]; total=0; deadline=time.monotonic()+timeout
 selector=selectors.DefaultSelector(); selector.register(proc.stdout,selectors.EVENT_READ)
 try:
  while True:
   remaining=deadline-time.monotonic()
   if remaining<=0: raise ProbeTimeout(f'Probe timed out after {timeout:g}s')
   events=selector.select(remaining)
   if not events: raise ProbeTimeout(f'Probe timed out after {timeout:g}s')
   chunk=os.read(proc.stdout.fileno(),min(4096,max_output_bytes+1-total))
   if not chunk: break
   total+=len(chunk)
   if total>max_output_bytes: raise ProbeOutputLimit(f'Probe output exceeded {max_output_bytes} bytes')
   chunks.append(chunk)
  remaining=deadline-time.monotonic()
  if remaining<=0: raise ProbeTimeout(f'Probe timed out after {timeout:g}s')
  try: rc=proc.wait(timeout=remaining)
  except subprocess.TimeoutExpired as exc: raise ProbeTimeout(f'Probe timed out after {timeout:g}s') from exc
  return b''.join(chunks).decode('utf-8',errors='replace'),rc
 except BaseException:
  _terminate(proc)
  raise
 finally:
  selector.close()
  if proc.stdout: proc.stdout.close()
