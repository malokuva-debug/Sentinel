"""Client for the separately installed, narrow Unix-socket package broker."""
import asyncio,json,os
SOCKET=os.getenv('SENTINEL_PRIVILEGED_SOCKET','/run/sentinel-privileged/broker.sock')
async def _request(payload:dict,on_output=None)->dict:
 reader,writer=await asyncio.wait_for(asyncio.open_unix_connection(SOCKET),timeout=2)
 try:
  writer.write((json.dumps(payload)+'\n').encode()); await writer.drain()
  while True:
   raw=await asyncio.wait_for(reader.readline(),timeout=900)
   if not raw or len(raw)>65536: raise RuntimeError('Privileged broker returned an invalid response')
   item=json.loads(raw)
   if item.get('type')=='output':
    if on_output: await on_output(item.get('text',''))
    continue
   if item.get('type')=='result':
    if not item.get('ok'): raise RuntimeError(item.get('error','Privileged operation failed'))
    return item
   raise RuntimeError('Unknown privileged broker response')
 except asyncio.CancelledError:
  # Broker watches this control line and terminates the apt process group.
  try:
   writer.write(b'{"operation":"cancel"}\n'); await asyncio.wait_for(writer.drain(),timeout=0.25)
  except Exception: pass
  raise
 finally:
  writer.close()
  try: await writer.wait_closed()
  except Exception: pass

async def install_packages(packages:list[str],action:str='install',on_output=None)->dict:
 if not isinstance(packages,list) or not packages or len(packages)>20: raise ValueError('Invalid package list')
 return await _request({'operation':'install_packages','packages':packages,'action':action},on_output)

async def refresh_repositories(on_output=None)->dict:
 return await _request({'operation':'refresh_repositories'},on_output)
