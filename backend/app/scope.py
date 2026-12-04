import ipaddress, socket
from urllib.parse import urlparse

class ScopeError(ValueError): pass

def normalize_target(raw: str):
    raw=raw.strip()
    if not raw: raise ScopeError('Target URL is required')
    if '://' not in raw: raw='https://' + raw
    p=urlparse(raw)
    if p.scheme not in ('http','https') or not p.hostname: raise ScopeError('Only valid HTTP/HTTPS URLs are supported')
    if p.username or p.password: raise ScopeError('Credentials in target URLs are prohibited')
    if p.port and not (1 <= p.port <= 65535): raise ScopeError('Invalid port')
    if p.hostname.endswith('.') : host=p.hostname[:-1]
    else: host=p.hostname
    if any(c in host for c in ('*','/','\\','@')): raise ScopeError('Wildcards and path-like hostnames are prohibited')
    try:
        ip=ipaddress.ip_address(host)
        if ip.is_multicast or ip.is_unspecified: raise ScopeError('Invalid target IP')
    except ValueError:
        if len(host)>253 or not all(label and len(label)<=63 and label[0]!='-' and label[-1]!='-' for label in host.split('.')): raise ScopeError('Invalid hostname')
    path=p.path or '/'
    normalized=f'{p.scheme}://{host}' + (f':{p.port}' if p.port else '') + path
    if p.query: normalized += '?'+p.query
    return normalized, host

def validate_authorization(statement: str):
    s=(statement or '').strip()
    if len(s)<35: raise ScopeError('Enter an authorization statement of at least 35 characters confirming ownership or written permission.')
    return s
