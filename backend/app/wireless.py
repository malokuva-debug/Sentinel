"""Conservative wireless inventory and human-approved Bluetooth operations."""
from __future__ import annotations
import asyncio, json, re, shutil

MAC_RE = re.compile(r'^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$')

def normalize_mac(value: str) -> str:
    value=(value or '').strip()
    if not MAC_RE.fullmatch(value): raise ValueError('A valid Bluetooth MAC address is required.')
    return value.upper()

def split_nmcli(line: str) -> list[str]:
    fields=[]; current=[]; escaped=False
    for char in line:
        if escaped:
            current.append(char); escaped=False
        elif char=='\\': escaped=True
        elif char==':':
            fields.append(''.join(current)); current=[]
        else: current.append(char)
    if escaped: current.append('\\')
    fields.append(''.join(current))
    return fields

async def command(argv: list[str], timeout: int = 20) -> tuple[int, str]:
    proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        proc.kill(); await proc.wait(); return 124, f'Timed out after {timeout}s'
    return proc.returncode or 0, out.decode(errors='replace')[-12000:]

def adapters() -> dict:
    result = {'wifi': [], 'bluetooth': {'available': bool(shutil.which('bluetoothctl')), 'controllers': []}}
    if shutil.which('iw'):
        import subprocess
        p = subprocess.run(['iw', 'dev'], capture_output=True, text=True, timeout=5)
        current = None
        for line in p.stdout.splitlines():
            t=line.strip()
            if t.startswith('Interface '):
                current={'interface':t.split(None,1)[1]}; result['wifi'].append(current)
            elif current and t.startswith('type '): current['type']=t.split(None,1)[1]
    if shutil.which('bluetoothctl'):
        import subprocess
        p=subprocess.run(['bluetoothctl','list'],capture_output=True,text=True,timeout=5)
        result['bluetooth']['controllers']=[x.strip() for x in p.stdout.splitlines() if x.strip().startswith('Controller ')]
    return result

async def wifi_inventory() -> dict:
    if not shutil.which('nmcli'):
        return {'status':'unavailable','reason':'NetworkManager nmcli is not installed'}
    rc,out=await command(['nmcli','-t','--escape','yes','-f','IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY','dev','wifi','list','--rescan','no'])
    observations=[]
    for line in out.splitlines():
        c=split_nmcli(line)
        if len(c)>=8:
            observations.append({'in_use':c[0]=='*','ssid':c[1],'bssid':c[2],'channel':c[3],'frequency':c[4],'rate':c[5],'signal':c[6],'security':':'.join(c[7:])})
    return {'status':'ok' if rc==0 else 'error','observations':observations,'mode':'cached-passive-observations','note':'Uses NetworkManager cache; does not associate, authenticate, inject frames or capture credentials.'}

async def bluetooth_discover(seconds: int=10, controller: str | None=None) -> dict:
    if not shutil.which('bluetoothctl'):
        return {'status':'unavailable','reason':'bluetoothctl is not installed'}
    if not controller or not MAC_RE.fullmatch(controller):
        return {'status':'error','reason':'An exact approved Bluetooth controller MAC is required for active discovery.'}
    # Keep select/scan/devices/scan-off in one bluetoothctl process so the
    # selected controller context cannot silently fall back between commands.
    proc = await asyncio.create_subprocess_exec('bluetoothctl', stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
    try:
        proc.stdin.write(f'select {controller.upper()}\nscan on\n'.encode())
        await proc.stdin.drain()
        await asyncio.sleep(seconds)
        proc.stdin.write(b'devices\nscan off\nquit\n')
        await proc.stdin.drain(); proc.stdin.close()
        out,_=await asyncio.wait_for(proc.communicate(),timeout=15)
    except asyncio.TimeoutError:
        # Best-effort stop request is sent to the same selected controller session.
        try:
            if proc.stdin and not proc.stdin.is_closing():
                proc.stdin.write(b'scan off\nquit\n'); await proc.stdin.drain(); proc.stdin.close()
            await asyncio.wait_for(proc.wait(),timeout=4)
        except Exception:
            try: proc.kill()
            except ProcessLookupError: pass
            await proc.wait()
        return {'status':'timeout','reason':'BlueZ discovery timed out; a scan-off command was attempted on the selected controller.'}
    except Exception:
        try:
            if proc.stdin and not proc.stdin.is_closing():
                proc.stdin.write(b'scan off\nquit\n'); await proc.stdin.drain(); proc.stdin.close()
        except Exception: pass
        try: proc.kill()
        except ProcessLookupError: pass
        await proc.wait()
        raise
    output=out.decode(errors='replace')[-20000:]
    if 'selected' not in output.lower():
        return {'status':'error','reason':'BlueZ did not confirm selection of the approved controller; discovery result discarded.'}
    devices=[]
    for line in output.splitlines():
        m=re.search(r'(?:^|\s)Device\s+((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})\s*(.*)$',line.strip())
        if m: devices.append({'address':m.group(1).upper(),'name':m.group(2)})
    # De-duplicate device addresses while preserving the latest observed name.
    unique={x['address']:x for x in devices}
    return {'status':'ok' if proc.returncode==0 else 'needs_attention','controller':controller.upper(),'observations':list(unique.values()),'note':'Bounded discovery through the exact selected BlueZ controller; no pairing, connection, trust or service interaction.'}

async def bluetooth_action(address: str, action: str) -> dict:
    address=normalize_mac(address)
    if action not in ('pair','connect','info'): raise ValueError('Unsupported Bluetooth operation.')
    if not shutil.which('bluetoothctl'): raise RuntimeError('bluetoothctl is not installed.')
    if action=='info':
        rc,out=await command(['bluetoothctl','info',address.upper()],12)
    else:
        # Pairing/connect only to exact, independently approved asset. The OS Bluetooth
        # agent handles any passkey/PIN prompt; SENTINEL never captures or bypasses it.
        rc,out=await command(['bluetoothctl',action,address.upper()],65)
    return {'status':'ok' if rc==0 and ('successful' in out.lower() or action=='info') else 'needs_attention','action':action,'address':address.upper(),'output':out,'note':'No trust flag, automatic reconnect, pairing-code bypass or service write is performed.'}
