"""SENTINEL R9 read-only wireless/hardware capability and evidence helpers.

Capability claims are evidence-qualified. This module never changes radio state,
starts monitor mode, injects frames, pairs/connects, writes GATT values, clones tags,
or transmits SDR signals.
"""
from __future__ import annotations
import json, os, re, shutil, subprocess, tempfile, hashlib, pathlib
from typing import Any

MAX_CAPTURE_BYTES = 32 * 1024 * 1024
MAX_INVENTORY_ITEMS = 5000


def run(argv: list[str], timeout: int = 8, limit: int = 200_000) -> dict[str, Any]:
    if not argv or not shutil.which(argv[0]):
        return {'status':'unavailable','reason':f'{argv[0] if argv else "command"} not installed'}
    try:
        p=subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, shell=False)
        return {'status':'ok' if p.returncode==0 else 'error','returncode':p.returncode,'stdout':(p.stdout or '')[:limit],'stderr':(p.stderr or '')[:4000]}
    except subprocess.TimeoutExpired:
        return {'status':'timeout','reason':f'Command exceeded {timeout}s'}
    except OSError as e:
        return {'status':'error','reason':str(e)[:500]}


def _read(path: str) -> str | None:
    try: return pathlib.Path(path).read_text(errors='replace').strip()
    except OSError: return None


def hardware_inventory() -> dict[str, Any]:
    """Inventory present devices; distinguish host/driver report from verified function."""
    result={'wifi_adapters':[],'bluetooth_controllers':[],'usb_devices':[],'sdr_devices':[],'nfc_rfid_readers':[], 'tools':{}, 'limitations':[]}
    if os.path.isdir('/sys/class/net'):
        for iface in sorted(os.listdir('/sys/class/net')):
            base=f'/sys/class/net/{iface}'
            if not os.path.exists(base+'/wireless'): continue
            dev=os.path.realpath(base+'/device')
            vendor=_read(dev+'/vendor'); device=_read(dev+'/device'); driver=os.path.basename(os.path.realpath(dev+'/driver')) if os.path.exists(dev+'/driver') else None
            result['wifi_adapters'].append({'interface':iface,'operstate':_read(base+'/operstate'),'mac':_read(base+'/address'),'vendor_id':vendor,'device_id':device,'driver':driver,'chipset':'unknown','monitor_mode':{'status':'unknown','basis':'not safely verified'},'packet_injection':{'status':'unknown','basis':'not tested; active injection prohibited'},'antenna':'not detectable from standard OS inventory'})
    # PCI model names are an OS enumeration label, not a functional chipset certification.
    pci=run(['lspci','-nn'],timeout=5,limit=100000)
    if pci['status']=='ok':
        for item in result['wifi_adapters']:
            if item.get('vendor_id') and item.get('device_id'):
                vendor=item['vendor_id'].lower().replace('0x',''); device=item['device_id'].lower().replace('0x','')
                match=next((line.strip() for line in pci['stdout'].splitlines() if f'[{vendor}:{device}]' in line.lower() and ('network controller' in line.lower() or 'wireless' in line.lower())),None)
                if match:
                    item['chipset_reported']=match[:300]
                    item['chipset_source']='lspci OS hardware description'
                    item['chipset_verification']='enumerated label; not a functional driver certification'
    phy=run(['iw','list'],timeout=8,limit=100000)
    if phy['status']=='ok':
        # Capabilities reported by the installed driver, not a functional test.
        text=phy['stdout']; modes=[]
        m=re.search(r'Supported interface modes:\s*(.*?)(?:\n\s*Band|\n\s*valid interface|\Z)',text,re.S)
        if m: modes=re.findall(r'\*\s*(\S+)',m.group(1))
        for item in result['wifi_adapters']:
            item['monitor_mode']={'status':'driver_reports_supported' if 'monitor' in modes else 'driver_does_not_report_support' if modes else 'unknown','basis':'iw list driver capability report; no mode change attempted'}
    elif result['wifi_adapters']:
        result['limitations'].append('iw list unavailable; monitor-mode support is unknown.')
    for name in ('iw','nmcli','bluetoothctl','lsusb','lspci','tshark','wireshark','dumpcap','rtl_sdr','rtl_test','SoapySDRUtil','hackrf_info','uhd_find_devices','nfc-list'):
        result['tools'][name]={'available':bool(shutil.which(name)),'path':shutil.which(name)}
    bt=run(['bluetoothctl','list'],timeout=5)
    if bt['status']=='ok':
        for line in bt['stdout'].splitlines():
            m=re.match(r'Controller\s+([0-9A-Fa-f:]{17})\s*(.*)',line.strip())
            if m: result['bluetooth_controllers'].append({'address':m.group(1).upper(),'name':m.group(2),'source':'BlueZ bluetoothctl list'})
    usb=run(['lsusb'],timeout=5)
    if usb['status']=='ok':
        for line in usb['stdout'].splitlines()[:MAX_INVENTORY_ITEMS]:
            m=re.search(r'ID\s+([0-9a-fA-F]{4}):([0-9a-fA-F]{4})\s+(.*)$',line)
            if m:
                item={'vendor_id':m.group(1).lower(),'product_id':m.group(2).lower(),'description':m.group(3)[:200],'source':'lsusb'}
                result['usb_devices'].append(item)
                desc=item['description'].lower()
                if any(x in desc for x in ('hackrf','rtl283','airspy','bladeRF','usrp','lime')): result['sdr_devices'].append({**item,'support':'device enumerated only; driver and receive path not verified'})
                if any(x in desc for x in ('nfc','rfid','acr122','pn532','proxmark','smart card')): result['nfc_rfid_readers'].append({**item,'support':'device enumerated only; reader protocol not verified'})
    result['summary']={'wifi_count':len(result['wifi_adapters']),'bluetooth_controller_count':len(result['bluetooth_controllers']),'usb_count':len(result['usb_devices']),'sdr_candidate_count':len(result['sdr_devices']),'nfc_candidate_count':len(result['nfc_rfid_readers'])}
    result['limitations'].extend(['PCI chipset labels are reported from lspci when available; vendor/device IDs alone are not treated as a verified chipset or capability.','Packet injection is never tested; status remains unknown.','USB enumeration does not prove driver, antenna, SDR, NFC or RFID functionality.','No hardware was switched into monitor mode and no radio transmission was initiated.'])
    return result


def wifi_inventory() -> dict[str, Any]:
    """Cached NetworkManager observations only; no rescan/association."""
    if not shutil.which('nmcli'): return {'status':'unavailable','observations':[],'reason':'nmcli unavailable'}
    r=run(['nmcli','-t','--escape','yes','-f','IN-USE,SSID,BSSID,CHAN,FREQ,RATE,SIGNAL,SECURITY','dev','wifi','list','--rescan','no'],timeout=8,limit=500000)
    if r['status']!='ok': return {'status':r['status'],'observations':[],'reason':r.get('reason') or r.get('stderr')}
    from .wireless import split_nmcli
    # Read driver survey counters only; no scan is triggered. These counters are
    # interface/channel-specific and may be unavailable or stale.
    utilization={}
    iwdev=run(['iw','dev'],timeout=5,limit=20000)
    if iwdev['status']=='ok':
        interfaces=re.findall(r'^\s*Interface\s+(\S+)',iwdev['stdout'],re.M)
        for iface in interfaces[:16]:
            survey=run(['iw','dev',iface,'survey','dump'],timeout=5,limit=20000)
            if survey['status']!='ok': continue
            freq=None; active=None; busy=None
            def save_survey():
                if freq and active and busy is not None and active>0:
                    utilization[freq]=round(min(100.0,max(0.0,busy*100.0/active)),1)
            for ln in survey['stdout'].splitlines():
                fm=re.search(r'frequency:\s*(\d+)\s*MHz',ln)
                if fm:
                    save_survey(); freq=fm.group(1); active=None; busy=None
                am=re.search(r'channel active time:\s*(\d+)',ln)
                if am: active=int(am.group(1))
                bm=re.search(r'channel busy time:\s*(\d+)',ln)
                if bm: busy=int(bm.group(1))
            save_survey()
    observations=[]
    for line in r['stdout'].splitlines():
        c=split_nmcli(line)
        if len(c)<8: continue
        security=':'.join(c[7:]); sec_upper=security.upper()
        auth='enterprise (advertised)' if ('802.1X' in sec_upper or 'EAP' in sec_upper) else 'personal (advertised)' if 'PSK' in sec_upper else 'legacy WEP' if 'WEP' in sec_upper else 'open/none advertised' if sec_upper in ('','--','NONE','OPEN') else 'unknown'
        encryption=next((x for x in ('GCMP-256','GCMP','CCMP-256','CCMP','TKIP','WEP') if x in sec_upper),'unknown')
        observations.append({'in_use':c[0]=='*','ssid':c[1][:256],'bssid':c[2].upper(),'channel':c[3],'frequency':c[4],'rate':c[5],'signal':c[6],'security':security,'encryption':encryption,'authentication_mode':auth,'channel_utilization':f"{utilization[c[4].split()[0]]}%" if c[4].split() and c[4].split()[0] in utilization else 'unknown'})
    return {'status':'ok','mode':'cached_passive_observation','observations':observations,'count':len(observations),'note':'No rescan, association, authentication, frame injection or credential collection.'}


def bluetooth_services(address: str) -> dict[str, Any]:
    if not re.fullmatch(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}',address.upper()): raise ValueError('Invalid Bluetooth MAC.')
    r=run(['bluetoothctl','info',address.upper()],timeout=12)
    if r['status']!='ok': return r
    uuids=re.findall(r'\sUUID:\s*([0-9a-fA-F-]{8,})\s*\(([^)]*)\)',r['stdout'])
    props={}
    for line in r['stdout'].splitlines():
        m=re.match(r'\s*(Name|Alias|Class|Icon|Paired|Bonded|Trusted|Blocked|Connected|ServicesResolved|ManufacturerData|ServiceData):\s*(.*)',line)
        if m: props[m.group(1)]=m.group(2)[:500]
    return {'status':'ok','address':address.upper(),'properties':props,'advertised_services':[{'uuid':u,'name':n} for u,n in uuids],'source':'BlueZ bluetoothctl info','gatt':'Full GATT discovery requires a separately verified BlueZ D-Bus adapter; not inferred from advertised UUIDs.'}


def analyze_capture(data: bytes, filename: str) -> dict[str, Any]:
    if not data or len(data)>MAX_CAPTURE_BYTES: raise ValueError('Capture must be between 1 byte and 32 MiB.')
    # Accept classic pcap or pcapng magic only. tshark parses offline files, never captures.
    if data[:4] not in (b'\xd4\xc3\xb2\xa1',b'\xa1\xb2\xc3\xd4',b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d',b'\x0a\x0d\x0d\x0a'):
        raise ValueError('File does not have a recognized PCAP/PCAPNG signature.')
    if not shutil.which('tshark'): return {'status':'unavailable','reason':'tshark is not installed; file signature accepted but protocol analysis not performed','sha256':hashlib.sha256(data).hexdigest(),'bytes':len(data),'filename':pathlib.Path(filename).name[:200]}
    with tempfile.NamedTemporaryFile(prefix='sentinel-r9-',suffix='.pcapng',delete=False) as f: f.write(data); path=f.name
    try:
        summary=run(['tshark','-r',path,'-q','-z','io,phs'],timeout=45,limit=120000)
        stats=run(['tshark','-r',path,'-q','-z','io,stat,1'],timeout=45,limit=50000)
        count=run(['tshark','-r',path,'-T','fields','-e','frame.number'],timeout=45,limit=200000)
        frames=sum(1 for x in count.get('stdout','').splitlines() if x.strip().isdigit()) if count['status']=='ok' else None
        return {'status':'ok' if summary['status']=='ok' else summary['status'],'filename':pathlib.Path(filename).name[:200],'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'frame_count':frames,'protocol_hierarchy':summary.get('stdout',''),'io_statistics':stats.get('stdout',''),'analysis':'Offline file parsing only. No live capture, credential extraction, decryption or injection.'}
    finally:
        try: os.unlink(path)
        except OSError: pass



def analyze_iq_u8(data: bytes, sample_rate_hz: int, center_frequency_hz: int) -> dict[str, Any]:
    """Bounded FFT of unsigned 8-bit interleaved I/Q samples (e.g. RTL-SDR raw IQ)."""
    import cmath, math
    if not isinstance(sample_rate_hz,int) or not 1 <= sample_rate_hz <= 20_000_000:
        raise ValueError('Sample rate must be an integer from 1 to 20,000,000 samples/s.')
    if not isinstance(center_frequency_hz,int) or not 0 <= center_frequency_hz <= 6_000_000_000:
        raise ValueError('Center frequency must be an integer from 0 to 6 GHz.')
    if len(data)<512 or len(data)>2*1024*1024 or len(data)%2:
        raise ValueError('IQ file must contain 256–1,048,576 interleaved unsigned 8-bit I/Q pairs.')
    n=256; complex_count=len(data)//2; blocks=min(complex_count//n,256); powers=[0.0]*n
    for block in range(blocks):
        values=[]; offset=block*n*2
        for i in range(n):
            re_i=(data[offset+2*i]-127.5)/127.5; im_i=(data[offset+2*i+1]-127.5)/127.5
            window=0.5-0.5*math.cos(2*math.pi*i/(n-1))
            values.append(complex(re_i,im_i)*window)
        j=0
        for i in range(1,n):
            bit=n>>1
            while j & bit: j ^= bit; bit >>= 1
            j ^= bit
            if i<j: values[i],values[j]=values[j],values[i]
        length=2
        while length<=n:
            root=cmath.exp(-2j*math.pi/length)
            for start in range(0,n,length):
                w=1+0j
                for k in range(length//2):
                    u=values[start+k]; v=values[start+k+length//2]*w
                    values[start+k]=u+v; values[start+k+length//2]=u-v; w*=root
            length*=2
        for k in range(n):
            shifted=(k+n//2)%n
            powers[k]+=(abs(values[shifted])/n)**2
    bins=[]
    for k in range(n):
        power=powers[k]/max(1,blocks)
        db=10*math.log10(max(power,1e-12))
        freq=center_frequency_hz + (k-n//2)*(sample_rate_hz/n)
        bins.append({'frequency_hz':round(freq,2),'power_dbfs':round(db,2)})
    peak=max(bins,key=lambda x:x['power_dbfs'])
    return {'status':'ok','format':'unsigned_8bit_interleaved_IQ','sample_rate_hz':sample_rate_hz,'center_frequency_hz':center_frequency_hz,'samples_analyzed':n*blocks,'fft_size':n,'averaged_blocks':blocks,'spectrum_bins':bins,'peak_frequency_hz':peak['frequency_hz'],'peak_power_dbfs':peak['power_dbfs'],'analysis':'FFT of imported/received IQ samples only; no RF transmission occurred.'}


def capture_rtl_sdr(serial: str, sample_rate_hz: int, center_frequency_hz: int) -> dict[str, Any]:
    """One bounded receive-only RTL-SDR capture. Caller must enforce exact device permission."""
    if not re.fullmatch(r'[A-Za-z0-9._:-]{1,64}',serial or ''):
        raise ValueError('RTL-SDR serial must be 1–64 safe identifier characters.')
    if not 250_000 <= sample_rate_hz <= 2_400_000:
        raise ValueError('RTL-SDR sample rate must be between 250 kS/s and 2.4 MS/s.')
    if not 24_000_000 <= center_frequency_hz <= 1_766_000_000:
        raise ValueError('RTL-SDR center frequency must be between 24 MHz and 1.766 GHz.')
    if not shutil.which('rtl_sdr'):
        return {'status':'unavailable','reason':'rtl_sdr utility is not installed; no receiver was opened.'}
    argv=['rtl_sdr','-d',serial,'-f',str(center_frequency_hz),'-s',str(sample_rate_hz),'-n','65536','-']
    try:
        p=subprocess.run(argv,capture_output=True,timeout=20,check=False,shell=False)
    except subprocess.TimeoutExpired:
        return {'status':'timeout','reason':'RTL-SDR receive operation exceeded 20 seconds.'}
    except OSError as e:
        return {'status':'error','reason':str(e)[:500]}
    if p.returncode!=0:
        return {'status':'error','reason':(p.stderr or b'RTL-SDR device unavailable').decode(errors='replace')[-2000:]}
    if len(p.stdout)<512:
        return {'status':'error','reason':'RTL-SDR returned insufficient IQ samples.'}
    spectrum=analyze_iq_u8(p.stdout[:2*1024*1024],sample_rate_hz,center_frequency_hz)
    return {'status':'ok','device_serial':serial,'capture_bytes':len(p.stdout),'receive_only':True,'spectrum':spectrum,'note':'One bounded RTL-SDR receive operation; no transmit or radio configuration persistence.'}


def sdr_status() -> dict[str, Any]:
    return {'status':'receive_only_capability_inventory','devices':hardware_inventory()['sdr_devices'],'available_tools':{x:bool(shutil.which(x)) for x in ('rtl_sdr','rtl_test','SoapySDRUtil','hackrf_info','uhd_find_devices')},'spectrum':'Offline I/Q FFT is supported; bounded live receive-only RTL-SDR capture is available only when rtl_sdr is installed and the exact device is approved.','transmit':'Disabled'}


def firmware_and_driver_inventory() -> dict[str, Any]:
    """Read Linux sysfs device/driver/firmware metadata; never reload drivers."""
    devices=[]
    for iface in sorted(os.listdir('/sys/class/net')) if os.path.isdir('/sys/class/net') else []:
        base=f'/sys/class/net/{iface}'
        if not os.path.exists(base+'/wireless'): continue
        dev=os.path.realpath(base+'/device')
        module=os.path.realpath(dev+'/driver/module') if os.path.exists(dev+'/driver/module') else None
        modalias=_read(dev+'/modalias')
        firmware=[]
        fwdir=dev+'/firmware'
        if os.path.isdir(fwdir):
            try: firmware=sorted(os.listdir(fwdir))[:100]
            except OSError: pass
        devices.append({'interface':iface,'modalias':modalias,'driver':os.path.basename(os.path.realpath(dev+'/driver')) if os.path.exists(dev+'/driver') else None,'driver_module':os.path.basename(module) if module else None,'driver_version':_read(module+'/version') if module else None,'firmware_files_reported':firmware,'firmware_version':'not exposed by standard sysfs; see driver diagnostics','source':'Linux sysfs','verification':'OS-reported metadata; not firmware authenticity validation'})
    return {'status':'ok','platform':'linux','devices':devices,'limitations':['Firmware version is driver/vendor-specific and often unavailable through sysfs.','No driver reload, firmware update or radio state change is performed.']}


def validate_capture_metadata(data: bytes, filename: str) -> dict[str, Any]:
    """Validate pcap/pcapng container headers and return provenance metadata only."""
    if not data or len(data)>MAX_CAPTURE_BYTES: raise ValueError('Capture must be between 1 byte and 32 MiB.')
    magic=data[:4]
    formats={b'\xd4\xc3\xb2\xa1':('pcap','little'),b'\xa1\xb2\xc3\xd4':('pcap','big'),b'\x4d\x3c\xb2\xa1':('pcap-nsec','little'),b'\xa1\xb2\x3c\x4d':('pcap-nsec','big'),b'\x0a\x0d\x0d\x0a':('pcapng','section-defined')}
    if magic not in formats: raise ValueError('Unrecognized capture signature.')
    fmt,order=formats[magic]; out={'status':'validated_header','format':fmt,'filename':pathlib.Path(filename).name[:200],'bytes':len(data),'sha256':hashlib.sha256(data).hexdigest(),'truncated_or_malformed':False,'blocks':None}
    if fmt in ('pcap','pcap-nsec'):
        if len(data)<24: out['truncated_or_malformed']=True
        elif int.from_bytes(data[4:6],order) != 2 or int.from_bytes(data[6:8],order) not in (0,1,2,3,4): out['truncated_or_malformed']=True
    if fmt=='pcapng':
        if len(data)<28: out['truncated_or_malformed']=True
        else:
            bom=data[8:12]
            endian='little' if bom==b'\x4d\x3c\x2b\x1a' else 'big' if bom==b'\x1a\x2b\x3c\x4d' else None
            out['byte_order']=endian
            if not endian: out['truncated_or_malformed']=True
            else:
                block_len=int.from_bytes(data[4:8],endian)
                out['section_header_block_length']=block_len
                if block_len<28 or block_len>len(data) or block_len%4: out['truncated_or_malformed']=True
    out['analysis_note']='Header and bounded metadata validation only; no packet transmission or credential extraction.'
    return out


def bluetooth_gatt_inventory(address: str) -> dict[str, Any]:
    """Inspect already-resolved BlueZ GATT object tree; does not connect or pair."""
    if not re.fullmatch(r'(?:[0-9A-F]{2}:){5}[0-9A-F]{2}',address.upper()): raise ValueError('Invalid Bluetooth MAC.')
    info=bluetooth_services(address)
    if info.get('status')!='ok': return info
    if info.get('properties',{}).get('Connected')!='yes' or info.get('properties',{}).get('ServicesResolved')!='yes':
        return {'status':'not_available','address':address.upper(),'advertised_services':info.get('advertised_services',[]),'gatt_services':[],'reason':'Device is not already connected with services resolved; SENTINEL will not initiate pairing or connection.'}
    # BlueZ object tree is read-only and only enumerates objects already present.
    root=None
    for hci in sorted(os.listdir('/sys/class/bluetooth')) if os.path.isdir('/sys/class/bluetooth') else []:
        root=f'/org/bluez/{hci}/dev_{address.upper().replace(":","_")}'
        break
    if not root or not shutil.which('busctl'):
        return {'status':'unavailable','address':address.upper(),'advertised_services':info.get('advertised_services',[]),'gatt_services':[],'reason':'BlueZ D-Bus inspection unavailable.'}
    tree=run(['busctl','--system','--no-pager','tree','org.bluez',root],timeout=8,limit=50000)
    if tree['status']!='ok': return {'status':tree['status'],'address':address.upper(),'gatt_services':[],'reason':tree.get('stderr') or tree.get('reason')}
    paths=re.findall(re.escape(root)+r'/service[0-9A-Fa-f]+',tree['stdout'])[:256]
    services=[]
    for path in paths:
        props=run(['busctl','--system','--no-pager','get-property','org.bluez',path,'org.bluez.GattService1','UUID'],timeout=4,limit=2000)
        primary=run(['busctl','--system','--no-pager','get-property','org.bluez',path,'org.bluez.GattService1','Primary'],timeout=4,limit=2000)
        services.append({'object_path':path,'uuid':props.get('stdout','').strip(),'primary':primary.get('stdout','').strip(),'source':'existing BlueZ D-Bus object'})
    return {'status':'ok','address':address.upper(),'gatt_services':services,'characteristic_values_read':False,'writes_performed':False,'connection_initiated':False,'source':'BlueZ D-Bus read-only object enumeration'}
