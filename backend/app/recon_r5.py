"""R5 project-scoped asset inventory and change tracking.
Discovery in this milestone is inventory/import/manual registration only. Active probes
are deliberately not implemented here; future adapters must re-check project scope.
"""
import ipaddress, json, re
from fastapi import HTTPException
from .db import rows, execute, audit
from .scope import ScopeError

ASSET_TYPES={'domain','subdomain','ipv4','ipv6','cidr','host','service','website','web','api','certificate','cloud_resource','container','database','network_device','identity_domain','cloud_tenant','cloud_account','cloud_project','windows_host'}

def canonical_asset(asset_type:str, identifier:str):
    asset_type={'web':'website','identity_domain':'domain','windows_host':'host'}.get(asset_type,asset_type)
    if asset_type not in ASSET_TYPES: raise ValueError('Unsupported asset type.')
    value=identifier.strip()
    if not value or len(value)>253 or any(ord(c)<32 for c in value): raise ValueError('Invalid asset identifier.')
    if asset_type in ('ipv4','ipv6','cidr'):
        parsed=ipaddress.ip_network(value,strict=False) if asset_type=='cidr' else ipaddress.ip_address(value)
        if parsed.is_multicast or parsed.is_unspecified: raise ValueError('Multicast and unspecified addresses are not accepted.')
        if asset_type=='cidr' and parsed.num_addresses>65536: raise ValueError('CIDR too large for inventory; maximum 65,536 addresses.')
        if asset_type=='ipv4' and parsed.version!=4 or asset_type=='ipv6' and parsed.version!=6: raise ValueError('Address family mismatch.')
        return str(parsed)
    if asset_type in ('domain','subdomain','host','website','api'):
        host=value.lower().rstrip('.')
        if host.startswith('*.') or '/' in host or ':' in host: raise ValueError('Wildcards, paths and ports are not accepted as hostname identifiers.')
        try: ipaddress.ip_address(host)
        except ValueError:
            if len(host)>253 or not all(1<=len(label)<=63 and re.fullmatch(r'[a-z0-9](?:[a-z0-9-]*[a-z0-9])?',label) for label in host.split('.')): raise ValueError('Invalid DNS hostname.')
        return host
    return value


def project_scope_allows(scope, identifier, asset_type):
    value=canonical_asset(asset_type,identifier)
    for entry in scope:
        entry=str(entry).strip()
        try:
            network=ipaddress.ip_network(entry,strict=False)
            if asset_type in ('ipv4','ipv6','host','network_device'):
                try:
                    ip=ipaddress.ip_address(value)
                    if ip.version==network.version and ip in network: return value
                except ValueError: pass
            elif asset_type=='cidr':
                net=ipaddress.ip_network(value,strict=False)
                if net.version==network.version and net.subnet_of(network): return value
        except ValueError:
            if value.lower()==entry.lower().rstrip('.') and asset_type!='cidr': return value
            # Exact domain only; no implicit wildcard/subdomain expansion.
    raise ValueError('Asset is outside the project scope. Exact domain entries or contained IP/CIDR ranges required.')

async def get_project(project_id):
    found=await rows('SELECT * FROM assessment_projects WHERE id=?',(project_id,))
    if not found: raise HTTPException(404,'Project not found.')
    project=found[0]
    for key in ('operators','scope','exclusions'):
        try: project[key]=json.loads(project[key])
        except Exception: project[key]=[]
    return project

async def project_assets(project_id):
    return await rows('SELECT a.*,pa.relationship FROM project_assets pa JOIN assets a ON a.id=pa.asset_id WHERE pa.project_id=? ORDER BY a.asset_type,a.identifier',(project_id,))
