"""R17.8 secure automation primitives: plugin contracts, worker TLS and outbound hooks."""
from __future__ import annotations
import asyncio, base64, hashlib, hmac, json, os, re, shutil, signal, socket, subprocess, tempfile, time, math
from pathlib import Path
from typing import Any

SDK_VERSION = "1.0.0"
API_VERSION = "17.8"
PLUGIN_ID = re.compile(r"^[a-z][a-z0-9_.-]{2,63}$")
SEMVER = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$")
ALLOWED_PERMISSIONS = {"project.read", "asset.read", "finding.read", "evidence.metadata.read"}
ALLOWED_CAPABILITIES = {"discovery", "inventory", "vulnerability_assessment", "web_assessment", "infrastructure_assessment", "code_analysis", "evidence_collection", "report_generation"}

class PluginContractError(ValueError): pass

def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def validate_plugin_manifest(m: dict) -> dict:
    if not isinstance(m, dict): raise PluginContractError("Manifest must be an object.")
    required = {"id", "version", "api_version", "sdk_version", "key_id", "package_sha256", "entrypoint", "capabilities", "permissions", "input_schema", "output_schema", "signature"}
    if not required.issubset(m): raise PluginContractError("Manifest is missing required SDK fields.")
    if not PLUGIN_ID.fullmatch(str(m["id"])) or not SEMVER.fullmatch(str(m["version"])): raise PluginContractError("Plugin ID or semantic version is invalid.")
    if m["api_version"] != API_VERSION or m["sdk_version"] != SDK_VERSION: raise PluginContractError("Plugin SDK/API version is incompatible.")
    if not isinstance(m["entrypoint"], str) or not re.fullmatch(r"[A-Za-z0-9_./-]{1,180}", m["entrypoint"]) or ".." in Path(m["entrypoint"]).parts or m["entrypoint"].startswith("/"):
        raise PluginContractError("Entrypoint must be a relative path without traversal.")
    caps, perms = m["capabilities"], m["permissions"]
    if not isinstance(caps, list) or not caps or len(caps) > 16 or not set(caps) <= ALLOWED_CAPABILITIES: raise PluginContractError("Unsupported plugin capabilities.")
    if not isinstance(perms, list) or len(perms) > 16 or not set(perms) <= ALLOWED_PERMISSIONS: raise PluginContractError("Unsupported plugin permissions.")
    if not re.fullmatch(r"[a-f0-9]{64}",str(m["package_sha256"])): raise PluginContractError("package_sha256 must be a lowercase SHA-256 digest.")
    for name in ("input_schema", "output_schema"):
        schema=m[name]
        if not isinstance(schema,dict) or schema.get("type")!="object" or len(canonical_json(schema))>8192: raise PluginContractError(f"{name} must be a bounded object schema.")
        _validate_schema(schema,0,top_level=True)
    return m

def _validate_schema(schema:dict,depth:int,top_level:bool=False)->None:
    if depth>4 or not isinstance(schema,dict): raise PluginContractError("Plugin schema nesting exceeds policy.")
    allowed={"type","properties","required","additionalProperties","maxLength","maxItems","items","enum"}
    if set(schema)-allowed: raise PluginContractError("Plugin schema contains an unsupported keyword.")
    kind=schema.get("type")
    if kind not in ("object","string","integer","number","boolean","array"): raise PluginContractError("Unsupported plugin schema type.")
    if kind!="object" and any(k in schema for k in ("properties","required","additionalProperties")): raise PluginContractError("Object keywords are valid only for object schemas.")
    if kind!="array" and any(k in schema for k in ("items","maxItems")): raise PluginContractError("Array keywords are valid only for array schemas.")
    if kind!="string" and "maxLength" in schema: raise PluginContractError("maxLength is valid only for string schemas.")
    if kind=="object":
        if schema.get("additionalProperties",False) is not False: raise PluginContractError("Plugin objects must reject additional properties.")
        props=schema.get("properties",{})
        if not isinstance(props,dict) or len(props)>64: raise PluginContractError("Plugin object properties exceed policy.")
        for prop,rule in props.items():
            if not isinstance(prop,str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}",prop): raise PluginContractError("Plugin property name is invalid.")
            _validate_schema(rule,depth+1)
        required=schema.get("required",[])
        if not isinstance(required,list) or len(required)>64 or not set(required)<=set(props): raise PluginContractError("Plugin schema required list is invalid.")
        if top_level and set(schema)-{"type","properties","required","additionalProperties"}: raise PluginContractError("Top-level plugin schema has unsupported keywords.")
    elif kind=="array":
        maximum=schema.get("maxItems",100)
        if type(maximum) is not int or not 0<=maximum<=500 or not isinstance(schema.get("items"),dict): raise PluginContractError("Plugin arrays require bounded maxItems and an item schema.")
        _validate_schema(schema["items"],depth+1)
    elif kind=="string":
        maximum=schema.get("maxLength",4096)
        if type(maximum) is not int or not 0<=maximum<=8192: raise PluginContractError("Plugin string maxLength is invalid.")
    if "enum" in schema:
        values=schema["enum"]
        if not isinstance(values,list) or not 1<=len(values)<=64 or any(isinstance(v,(dict,list)) for v in values): raise PluginContractError("Plugin enum must contain 1–64 scalar values.")

def _validate_value(value:Any,schema:dict,path:str)->None:
    kind=schema["type"]
    if kind=="object":
        if not isinstance(value,dict) or set(value)-set(schema.get("properties",{})) or any(k not in value for k in schema.get("required",[])): raise PluginContractError(f"Plugin object {path} violates its schema.")
        for key,item in value.items(): _validate_value(item,schema["properties"][key],f"{path}.{key}")
    elif kind=="array":
        if not isinstance(value,list) or len(value)>schema.get("maxItems",100): raise PluginContractError(f"Plugin array {path} violates its schema.")
        for index,item in enumerate(value): _validate_value(item,schema["items"],f"{path}[{index}]")
    elif kind=="string":
        if not isinstance(value,str) or len(value)>schema.get("maxLength",4096): raise PluginContractError(f"Plugin string {path} violates its schema.")
    elif kind=="integer":
        if type(value) is not int: raise PluginContractError(f"Plugin integer {path} violates its schema.")
    elif kind=="number":
        if type(value) not in (int,float) or not math.isfinite(float(value)): raise PluginContractError(f"Plugin number {path} violates its schema.")
    elif kind=="boolean":
        if type(value) is not bool: raise PluginContractError(f"Plugin boolean {path} violates its schema.")
    if "enum" in schema and value not in schema["enum"]: raise PluginContractError(f"Plugin value {path} is not in its declared enum.")

def validate_object_instance(value:dict,schema:dict)->None:
    _validate_value(value,schema,"$")

def verify_ed25519_manifest(m: dict, public_key_b64: str) -> bool:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        key=Ed25519PublicKey.from_public_bytes(base64.b64decode(public_key_b64, validate=True))
        signature=base64.b64decode(m["signature"], validate=True)
        unsigned={k:v for k,v in m.items() if k!="signature"}
        key.verify(signature, canonical_json(unsigned)); return True
    except Exception: return False

def cert_fingerprint_from_asgi(scope: dict) -> str | None:
    """Read only ASGI TLS extension client cert; no forwarded header trust."""
    tls=scope.get("extensions",{}).get("tls")
    if not isinstance(tls,dict): return None
    chain=tls.get("client_cert_chain")
    if not isinstance(chain,list) or not chain: return None
    cert=chain[0]
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        if isinstance(cert,str): cert=cert.encode()
        parsed=x509.load_pem_x509_certificate(cert)
        return parsed.fingerprint(hashes.SHA256()).hex()
    except Exception: return None

def validate_webhook_destination(url: str) -> list[str]:
    from urllib.parse import urlsplit
    if "\r" in url or "\n" in url: raise ValueError("Invalid webhook URL characters.")
    p=urlsplit(url)
    try: port=p.port
    except ValueError as exc: raise ValueError("Webhook port is invalid.") from exc
    if p.scheme!="https" or not p.hostname or p.username or p.password or port not in (None,443) or p.fragment or any(ord(c)<32 for c in (p.path+p.query)):
        raise ValueError("Outbound webhook destination must be HTTPS on port 443 without credentials or fragment.")
    try: host=p.hostname.encode('idna').decode('ascii').lower()
    except UnicodeError as exc: raise ValueError("Webhook hostname is invalid.") from exc
    if not re.fullmatch(r"[A-Za-z0-9.:-]{1,253}",host): raise ValueError("Webhook hostname contains unsafe characters.")
    try: answers=socket.getaddrinfo(host,443,type=socket.SOCK_STREAM)
    except OSError as exc: raise ValueError("Webhook hostname did not resolve safely.") from exc
    ips=sorted({x[4][0] for x in answers})
    import ipaddress
    if not ips or any(not ipaddress.ip_address(ip).is_global for ip in ips): raise ValueError("Webhook destination resolves to a non-public address.")
    return ips

def signed_webhook(secret: str, timestamp: int, event_id: str, body: bytes) -> str:
    msg=str(timestamp).encode()+b"."+event_id.encode()+b"."+body
    return "sha256="+hmac.new(secret.encode(),msg,hashlib.sha256).hexdigest()

async def run_plugin_sandbox(plugin_root: str, entrypoint: str, input_data: dict, *, timeout: int=30, memory_mb: int=256, cpu_seconds: int=20) -> dict:
    """Execute only inside bubblewrap. Fail closed; never fall back to host execution."""
    bwrap=shutil.which("bwrap")
    if not bwrap: return {"status":"sandbox_unavailable","executed":False,"reason":"bubblewrap is not installed; plugin was not executed."}
    root=Path(plugin_root).resolve(); target=(root/entrypoint).resolve()
    try: target.relative_to(root)
    except ValueError: raise PermissionError("Plugin entrypoint escaped its package root.")
    if not target.is_file(): raise FileNotFoundError("Plugin entrypoint is missing.")
    if not 1<=timeout<=120 or not 64<=memory_mb<=1024 or not 1<=cpu_seconds<=90: raise ValueError("Sandbox limits outside policy.")
    with tempfile.TemporaryDirectory(prefix="sentinel-plugin-") as td:
        input_path=Path(td)/"input.json"
        input_path.write_bytes(canonical_json(input_data)); os.chmod(input_path,0o400)
        argv=[bwrap,"--die-with-parent","--new-session","--unshare-all","--unshare-net","--ro-bind","/usr","/usr","--ro-bind","/bin","/bin","--ro-bind","/lib","/lib","--ro-bind","/lib64","/lib64","--ro-bind",str(root),"/plugin","--ro-bind",str(input_path),"/input.json","--size","4194304","--tmpfs","/work","--proc","/proc","--dev","/dev","--size","4194304","--tmpfs","/tmp","--chdir","/work","--",str(Path('/plugin')/entrypoint),"--input","/input.json"]
        def limits():
            import resource
            resource.setrlimit(resource.RLIMIT_CPU,(cpu_seconds,cpu_seconds+1)); resource.setrlimit(resource.RLIMIT_AS,(memory_mb*1024*1024,memory_mb*1024*1024)); resource.setrlimit(resource.RLIMIT_FSIZE,(2*1024*1024,2*1024*1024)); resource.setrlimit(resource.RLIMIT_NOFILE,(32,32)); resource.setrlimit(resource.RLIMIT_NPROC,(16,16)); resource.setrlimit(resource.RLIMIT_CORE,(0,0))
        proc=await _async_subprocess(argv,timeout,limits)
        if proc["returncode"]!=0: return {"status":"crashed","executed":True,"returncode":proc["returncode"],"stderr":proc["stderr"][:2000]}
        try: out=json.loads(proc["stdout"])
        except Exception: return {"status":"invalid_output","executed":True,"reason":"Plugin stdout must contain one JSON object and no other text."}
        if not isinstance(out,dict): return {"status":"invalid_output","executed":True,"reason":"Plugin output must be an object."}
        return {"status":"completed","executed":True,"output":out,"stderr":proc["stderr"][:2000]}

async def _async_subprocess(argv, timeout, preexec):
    import asyncio
    proc=await asyncio.create_subprocess_exec(*argv,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.PIPE,preexec_fn=preexec,start_new_session=True,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','HOME':'/tmp','LC_ALL':'C.UTF-8'})
    async def collect(stream,limit):
        data=bytearray()
        while True:
            chunk=await stream.read(65536)
            if not chunk: return bytes(data)
            if len(data)+len(chunk)>limit: raise OverflowError('Plugin output exceeded its bounded pipe limit.')
            data.extend(chunk)
    out_task=asyncio.create_task(collect(proc.stdout,2*1024*1024))
    err_task=asyncio.create_task(collect(proc.stderr,64*1024))
    try:
        out,err=await asyncio.wait_for(asyncio.gather(out_task,err_task),timeout=timeout)
    except asyncio.TimeoutError:
        try: os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError: pass
        await proc.wait(); await asyncio.gather(out_task,err_task,return_exceptions=True)
        return {"returncode":-signal.SIGKILL,"stdout":"","stderr":"execution timeout"}
    except OverflowError:
        try: os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError: pass
        await proc.wait(); await asyncio.gather(out_task,err_task,return_exceptions=True)
        return {"returncode":-signal.SIGKILL,"stdout":"","stderr":"output limit exceeded"}
    except asyncio.CancelledError:
        try: os.killpg(proc.pid,signal.SIGKILL)
        except ProcessLookupError: pass
        await proc.wait(); await asyncio.gather(out_task,err_task,return_exceptions=True); raise
    return {"returncode":proc.returncode,"stdout":out.decode("utf-8","replace"),"stderr":err.decode("utf-8","replace")}

async def deliver_signed_https(url: str, body: bytes, headers: dict[str,str], timeout: int=10) -> int:
    """Pinned-IP HTTPS POST; redirects disabled; never sends to private/link-local targets."""
    import asyncio, ssl
    from urllib.parse import urlsplit
    ips=await asyncio.to_thread(validate_webhook_destination,url); p=urlsplit(url); host=p.hostname.encode('idna').decode('ascii').lower()
    host_header=f'[{host}]' if ':' in host else host
    path=p.path or "/"
    if p.query: path += "?"+p.query
    context=ssl.create_default_context(); last=None
    for ip in ips:
        writer=None
        try:
            reader,writer=await asyncio.wait_for(asyncio.open_connection(ip,443,ssl=context,server_hostname=host),timeout=timeout)
            base={"Host":host_header,"Content-Type":"application/json","Content-Length":str(len(body)),"Connection":"close",**headers}
            request=f"POST {path} HTTP/1.1\r\n"+"".join(f"{k}: {v}\r\n" for k,v in base.items())+"\r\n"
            writer.write(request.encode("ascii")+body); await writer.drain()
            status_line=await asyncio.wait_for(reader.readline(),timeout=timeout)
            parts=status_line.decode("ascii","replace").split()
            if len(parts)<2 or not parts[1].isdigit(): raise OSError("Invalid webhook HTTP response.")
            return int(parts[1])
        except Exception as exc: last=exc
        finally:
            if writer:
                writer.close()
                try: await writer.wait_closed()
                except Exception: pass
    raise OSError(f"Webhook delivery failed: {type(last).__name__ if last else 'network_error'}")

def worker_proxy_signature(secret: str, fingerprint: str, timestamp: int, path: str) -> str:
    message=f"{fingerprint}.{timestamp}.{path}".encode()
    return hmac.new(secret.encode(),message,hashlib.sha256).hexdigest()
