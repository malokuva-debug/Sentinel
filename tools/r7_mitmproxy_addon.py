"""Optional mitmproxy-to-SENTINEL capture bridge.

Configure SENTINEL_PROXY_PROJECT_ID and SENTINEL_PROXY_ASSET_MAP as JSON
(hostname -> SENTINEL asset_id). Only exact host matches are forwarded to the
loopback API. Capture is redacted before leaving the proxy process.
"""
import json, os, re, urllib.request
from urllib.parse import urlsplit

PROJECT=os.getenv('SENTINEL_PROXY_PROJECT_ID','')
ASSETS=json.loads(os.getenv('SENTINEL_PROXY_ASSET_MAP','{}'))
API=os.getenv('SENTINEL_PROXY_API','http://127.0.0.1:8765/api').rstrip('/')
SECRET=re.compile(r'(?i)(authorization|cookie|set-cookie|x-api-key|x-auth-token)')
TOKEN=re.compile(r'(?i)((?:access|refresh|id)_token|api[_-]?key|password|secret)(["\']?\s*[:=]\s*["\']?)[^"\'\s&,}]+')

def headers_safe(headers):
    out={}
    for k,v in headers.items(): out[str(k)[:200]]='[REDACTED]' if SECRET.search(str(k)) else str(v)[:4000]
    return out

def body_safe(raw):
    value=raw[:64000].decode('utf-8',errors='replace') if isinstance(raw,bytes) else str(raw)[:64000]
    return TOKEN.sub(r'\1\2[REDACTED]',value)

class SentinelCapture:
    def response(self,flow):
        if not PROJECT: return
        host=(flow.request.host or '').lower().rstrip('.')
        if host not in ASSETS: return
        url=flow.request.pretty_url
        if urlsplit(url).hostname!=host: return
        payload={'asset_id':int(ASSETS[host]),'method':flow.request.method,'url':url,
          'request_headers':headers_safe(flow.request.headers), 'request_body':body_safe(flow.request.raw_content or b''),
          'status_code':flow.response.status_code,'response_headers':headers_safe(flow.response.headers),
          'response_body':body_safe(flow.response.raw_content or b''),'duration_ms':int((flow.response.timestamp_end-flow.request.timestamp_start)*1000) if flow.response.timestamp_end and flow.request.timestamp_start else None}
        req=urllib.request.Request(f'{API}/r7/projects/{int(PROJECT)}/proxy/capture',data=json.dumps(payload).encode(),headers={'Content-Type':'application/json'},method='POST')
        try:
            with urllib.request.urlopen(req,timeout=2) as response: response.read(1024)
        except Exception:
            # Proxying must never fail open into a different destination; only capture is skipped.
            pass
addons=[SentinelCapture()]
