"""R8 read-only infrastructure inventory helpers.

Network checks perform bounded TCP connection observations only. No protocol login,
service commands, credential attempts, state changes, or exploit payloads are sent.
"""
from __future__ import annotations
import asyncio, ipaddress, platform, shutil, socket, ssl, os, re, subprocess, json
from datetime import datetime, timezone

PORT_SERVICES = {
 20:('ftp-data','ftp'),21:('ftp','ftp'),22:('ssh','ssh'),23:('telnet','telnet'),25:('smtp','smtp'),
 53:('dns','dns'),80:('http','http'),110:('pop3','mail'),111:('rpcbind','rpc'),123:('ntp','ntp'),
 135:('msrpc','windows'),139:('netbios','smb'),143:('imap','mail'),161:('snmp','snmp'),
 389:('ldap','directory'),443:('https','https'),445:('smb','smb'),465:('smtps','mail'),
 500:('ipsec-ike','vpn'),514:('syslog','logging'),587:('smtp-submission','mail'),
 636:('ldaps','directory'),993:('imaps','mail'),995:('pop3s','mail'),1194:('openvpn','vpn'),
 1433:('mssql','database'),1521:('oracle','database'),1701:('l2tp','vpn'),1723:('pptp','vpn'),
 2049:('nfs','nfs'),2375:('docker-api-plaintext','container'),2376:('docker-api-tls','container'),
 3306:('mysql-mariadb','database'),3389:('rdp','remote-access'),5432:('postgresql','database'),
 5900:('vnc','remote-access'),5985:('winrm-http','windows'),5986:('winrm-https','windows'),
 6379:('redis','database'),6443:('kubernetes-api','kubernetes'),8000:('http-alt','http'),
 8080:('http-proxy-alt','http'),8443:('https-alt','https'),9000:('service-alt','other'),
 9200:('elasticsearch','database'),27017:('mongodb','database')
}
ALLOWED_PORTS=set(PORT_SERVICES)
TLS_PORTS={443,465,636,993,995,2376,5986,8443}

ADAPTERS = {
 'linux_audit': {'platforms':['Linux'],'mode':'local read-only configuration inspection','writes':False},
 'windows_audit': {'platforms':['Windows'],'mode':'fixed read-only PowerShell inventory','writes':False},
 'docker': {'binary':'docker','mode':'read-only inventory; socket access is privileged','writes':False,'requires_reviewer_gate':True},
 'podman': {'binary':'podman','mode':'read-only inventory','writes':False},
 'kubectl': {'binary':'kubectl','mode':'read-only cluster inventory; context must be reviewed','writes':False,'requires_reviewer_gate':True},
 'helm': {'binary':'helm','mode':'read-only release inventory','writes':False},
 'aws': {'binary':'aws','mode':'read-only IAM/resource queries only','writes':False,'requires_explicit_cloud_profile':True},
 'azure': {'binary':'az','mode':'read-only account/resource queries only','writes':False,'requires_explicit_cloud_profile':True},
 'gcp': {'binary':'gcloud','mode':'read-only project/resource queries only','writes':False,'requires_explicit_cloud_profile':True},
 'greenbone': {'binary':'gvm-cli','mode':'read-only report import; task execution requires separate approval','writes':False},
}

def adapter_status():
    out={}
    for name, spec in ADAPTERS.items():
        binary=spec.get('binary')
        out[name]={**spec,'available':bool(binary and shutil.which(binary)) if binary else platform.system() in spec['platforms'], 'path':shutil.which(binary) if binary else None}
    return out

def validate_ports(ports):
    if not isinstance(ports,list) or not 1<=len(ports)<=32: raise ValueError('Select between 1 and 32 approved service ports.')
    if any(type(p) is not int or p not in ALLOWED_PORTS for p in ports): raise ValueError('One or more ports are not in the R8 safe service inventory allowlist.')
    if len(set(ports))!=len(ports): raise ValueError('Duplicate ports are not accepted.')
    return sorted(ports)

def classify_port(port):
    name,category=PORT_SERVICES.get(port,('unknown','other'))
    return {'service_name':name,'category':category,'tls_expected':port in TLS_PORTS}

def safe_addresses(host):
    try: infos=socket.getaddrinfo(host,None,type=socket.SOCK_STREAM)
    except OSError as exc: raise ValueError('DNS resolution failed for the exact registered asset.') from exc
    addresses=sorted({x[4][0] for x in infos})
    if not addresses: raise ValueError('No address records returned.')
    for raw in addresses:
        ip=ipaddress.ip_address(raw.split('%')[0])
        if ip.is_unspecified or ip.is_multicast or ip.is_link_local or ip.is_loopback:
            raise ValueError('Target resolves to loopback, link-local, multicast or unspecified address space.')
        if ip.is_reserved: raise ValueError('Target resolves to reserved address space.')
        if str(ip) in {'169.254.169.254','100.100.100.200'}: raise ValueError('Cloud metadata endpoint addresses are prohibited.')
    return addresses

async def observe_tcp(host, port, timeout=1.25):
    addresses=safe_addresses(host)
    last_error=None
    for ip in addresses:
        writer=None
        try:
            ctx=ssl.create_default_context() if port in TLS_PORTS else None
            reader,writer=await asyncio.wait_for(asyncio.open_connection(ip,port,ssl=ctx,server_hostname=host if ctx else None),timeout=timeout)
            tls=None
            if writer.get_extra_info('ssl_object'):
                obj=writer.get_extra_info('ssl_object'); cert=obj.getpeercert()
                tls={'version':obj.version(),'cipher':obj.cipher()[0] if obj.cipher() else None,
                     'subject':cert.get('subject',[]),'issuer':cert.get('issuer',[]),'not_after':cert.get('notAfter')}
            return {'host':host,'port':port,'state':'open','resolved_address':ip,'tls':tls,'observed_at':datetime.now(timezone.utc).isoformat(),'method':'TCP connect only; no application payload sent'}
        except ssl.SSLError as exc:
            return {'host':host,'port':port,'state':'open_tls_error','error_class':type(exc).__name__,'observed_at':datetime.now(timezone.utc).isoformat(),'method':'TCP/TLS handshake observation; no application payload sent'}
        except (OSError,asyncio.TimeoutError) as exc:
            last_error=type(exc).__name__
        finally:
            if writer:
                writer.close()
                try: await writer.wait_closed()
                except Exception: pass
    return {'host':host,'port':port,'state':'closed_or_filtered','error_class':last_error,'observed_at':datetime.now(timezone.utc).isoformat(),'method':'TCP connect only; no application payload sent'}

def local_linux_audit():
    """Return selected configuration posture, never raw secrets or complete config files."""
    if platform.system()!='Linux': raise RuntimeError('Linux host audit is only available on Linux.')
    findings=[]
    ssh='/etc/ssh/sshd_config'
    if os.path.isfile(ssh):
        try:
            with open(ssh,encoding='utf-8',errors='replace') as handle: lines=handle.read().splitlines()
            active={}
            for line in lines:
                s=line.strip()
                if not s or s.startswith('#'): continue
                parts=s.split(None,1)
                if len(parts)==2: active[parts[0].lower()]=parts[1].strip()
            root=active.get('permitrootlogin','default').lower(); password=active.get('passwordauthentication','default').lower()
            findings.append({'check':'ssh_permit_root_login','status':'review' if root in ('yes','without-password','prohibit-password') else 'not_explicitly_enabled','value':root,'severity':'medium' if root=='yes' else 'info'})
            findings.append({'check':'ssh_password_authentication','status':'review' if password=='yes' else 'not_explicitly_enabled','value':password,'severity':'medium' if password=='yes' else 'info'})
            mode=os.stat(ssh).st_mode & 0o777
            findings.append({'check':'sshd_config_permissions','status':'review' if mode & 0o022 else 'ok','mode':oct(mode),'severity':'medium' if mode & 0o022 else 'info'})
        except OSError: findings.append({'check':'sshd_config','status':'unreadable','severity':'info'})
    else: findings.append({'check':'sshd_config','status':'not_present','severity':'info'})
    sudo='/etc/sudoers'
    if os.path.isfile(sudo):
        try:
            mode=os.stat(sudo).st_mode & 0o777
            findings.append({'check':'sudoers_permissions','status':'review' if mode & 0o022 else 'ok','mode':oct(mode),'severity':'high' if mode & 0o022 else 'info'})
        except OSError: findings.append({'check':'sudoers_permissions','status':'unreadable','severity':'info'})
        try:
            with open(sudo,encoding='utf-8',errors='replace') as handle: sudo_lines=handle.read().splitlines()
            nopasswd=sum(1 for line in sudo_lines if line.strip() and not line.lstrip().startswith('#') and 'NOPASSWD:' in line.upper())
            findings.append({'check':'sudo_nopasswd_rules','status':'review' if nopasswd else 'not_detected','count':nopasswd,'severity':'medium' if nopasswd else 'info'})
        except OSError: pass
    # Fixed, read-only local inventory commands; never interpolate asset/user input.
    command_results={}
    probes=[('running_services',['systemctl','list-units','--type=service','--state=running','--no-legend']),
            ('firewall_ufw',['ufw','status']),('firewall_firewalld',['firewall-cmd','--state']),
            ('packages_dpkg',['dpkg-query','-W','-f=${binary:Package}\n']),
            ('packages_rpm',['rpm','-qa','--qf','%{NAME}\n'])]
    for label,argv in probes:
        if not shutil.which(argv[0]): continue
        try:
            proc=subprocess.run(argv,capture_output=True,text=True,timeout=4,shell=False,check=False)
            output=proc.stdout[:131072]
            if label=='running_services': command_results[label]={'count':len([x for x in output.splitlines() if x.strip()]),'status':'collected' if proc.returncode==0 else 'unavailable'}
            elif label.startswith('firewall_ufw'):
                active='Status: active' in output
                command_results['firewall']={'status':'active' if active else ('inactive' if 'Status: inactive' in output else 'unknown'),'source':'ufw'}
            elif label=='firewall_firewalld' and proc.returncode==0:
                command_results['firewall']={'status':'active' if output.strip().lower()=='running' else 'inactive','source':'firewalld'}
            elif label.startswith('packages_') and proc.returncode==0:
                command_results['packages']={'manager':'dpkg' if label.endswith('dpkg') else 'rpm','count':len([x for x in output.splitlines() if x.strip()])}
        except (OSError,subprocess.TimeoutExpired): command_results[label]={'status':'unavailable'}
    if 'running_services' in command_results: findings.append({'check':'running_service_inventory','status':command_results['running_services']['status'],'count':command_results['running_services']['count'],'severity':'info'})
    if 'firewall' in command_results: findings.append({'check':'host_firewall_state','status':'observed','value':command_results['firewall']['status'],'source':command_results['firewall']['source'],'severity':'info' if command_results['firewall']['status']=='active' else 'medium'})
    if 'packages' in command_results: findings.append({'check':'installed_package_inventory','status':'collected','manager':command_results['packages']['manager'],'count':command_results['packages']['count'],'severity':'info'})
    for key,path in [('kernel_kptr_restrict','/proc/sys/kernel/kptr_restrict'),('kernel_dmesg_restrict','/proc/sys/kernel/dmesg_restrict'),('aslr','/proc/sys/kernel/randomize_va_space')]:
        try:
            with open(path,encoding='ascii') as handle: value=handle.read().strip()
            good=value in ('1','2') if key!='aslr' else value=='2'
            findings.append({'check':key,'status':'ok' if good else 'review','value':value,'severity':'info' if good else 'medium'})
        except OSError: findings.append({'check':key,'status':'unavailable','severity':'info'})
    for path,name in [('/var/log/auth.log','auth_log_file'),('/var/log/secure','secure_log_file'),('/var/log/journal','systemd_journal')]:
        findings.append({'check':name,'status':'present' if os.path.exists(path) else 'not_detected','severity':'info'})
    return {'platform':'Linux','mode':'read-only','findings':findings,'inventory':command_results,'raw_configuration_stored':False,'limitations':['Does not enumerate every service, package, firewall rule or sudo include.','No privileged reads are attempted.','Manual review is required for distribution-specific defaults.']}


def local_windows_audit():
    """Fixed read-only PowerShell inventory; no user-supplied command fragments."""
    if platform.system()!='Windows': raise RuntimeError('Windows host audit is only available on Windows.')
    script = r"""$ErrorActionPreference='Stop'; $fw=Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction; $smb=Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,EncryptData,RequireSecuritySignature; $rdp=(Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections; $admins=Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object Name,ObjectClass,PrincipalSource; $users=Get-LocalUser -ErrorAction SilentlyContinue | Select-Object Name,Enabled,LastLogon; $shares=Get-SmbShare -ErrorAction SilentlyContinue | Select-Object Name,Path,EncryptData,FolderEnumerationMode; $services=Get-Service | Where-Object {$_.Name -match 'RemoteRegistry|TermService|WinRM|LanmanServer'} | Select-Object Name,Status,StartType; [pscustomobject]@{firewall=$fw;smb=$smb;rdp_disabled=$rdp;administrators=$admins;local_users=$users;shares=$shares;remote_services=$services} | ConvertTo-Json -Depth 5 -Compress"""
    try:
        proc=subprocess.run(['powershell.exe','-NoLogo','-NoProfile','-NonInteractive','-Command',script],capture_output=True,text=True,timeout=20,shell=False,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc: raise RuntimeError(f'PowerShell read-only audit unavailable: {type(exc).__name__}') from exc
    if proc.returncode!=0: raise RuntimeError('PowerShell read-only audit failed; verify the local account has read permissions.')
    if len(proc.stdout.encode('utf-8'))>512_000: raise RuntimeError('Windows audit output exceeded the safe limit.')
    try: data=json.loads(proc.stdout)
    except json.JSONDecodeError as exc: raise RuntimeError('Windows audit returned invalid JSON.') from exc
    findings=[]
    firewall=data.get('firewall') or []
    if isinstance(firewall,dict): firewall=[firewall]
    for fw in firewall:
        if fw and not fw.get('Enabled',False): findings.append({'check':f"firewall_{fw.get('Name','unknown')}",'status':'review','severity':'high','value':'disabled'})
    smb=data.get('smb') or {}
    if smb.get('EnableSMB1Protocol') is True: findings.append({'check':'smb1_enabled','status':'review','severity':'high','value':True})
    if smb.get('RequireSecuritySignature') is False: findings.append({'check':'smb_signing_not_required','status':'review','severity':'medium','value':False})
    if data.get('rdp_disabled')==0: findings.append({'check':'rdp_enabled','status':'review','severity':'medium','value':True})
    for svc in data.get('remote_services') or []:
        if svc.get('Status')=='Running': findings.append({'check':f"service_{svc.get('Name')}",'status':'review','severity':'info','value':'running'})
    return {'platform':'Windows','mode':'read-only','findings':findings,'inventory':{'firewall_profiles':firewall,'smb':smb,'rdp_disabled':data.get('rdp_disabled'),'administrators':data.get('administrators'),'local_users':data.get('local_users'),'shares':data.get('shares'),'remote_services':data.get('remote_services')},'limitations':['PowerShell and local Windows administration cmdlets must be available.','Inventory output contains local group member names; review before sharing.','No policy or service configuration is changed.']}
