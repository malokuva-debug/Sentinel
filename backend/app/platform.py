"""Runtime capability detection; read-only and safe to call without privileges."""
from __future__ import annotations
import os, platform, shutil, socket, subprocess, sys, glob, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from .config import DATA_DIR
from .probe import bounded_probe, ProbeTimeout, ProbeOutputLimit

TOOL_CHECKS = {
    "nmap": ("nmap", ["--version"]),
    "subfinder": ("subfinder", ["-version"]),
    "whatweb": ("whatweb", ["--version"]),
    "httpx": ("httpx", ["-version"]),
    "wafw00f": ("wafw00f", ["--version"]),
    "testssl": ("testssl.sh", ["--version"]),
    "zap": ("zap-baseline.py", ["-h"]),
    "nuclei": ("nuclei", ["-version"]),
    "bluetoothctl": ("bluetoothctl", ["--version"]),
    "nmcli": ("nmcli", ["--version"]),
    "iw": ("iw", ["--version"]),
    "ollama": ("ollama", ["--version"]),
}


def _read_os_release() -> dict[str, str]:
    result: dict[str, str] = {}
    try:
        for line in Path('/etc/os-release').read_text(errors='replace').splitlines():
            if '=' in line and not line.startswith('#'):
                k, v = line.split('=', 1)
                result[k] = v.strip().strip('"').strip("'")
    except OSError:
        pass
    return result


def _memory() -> dict[str, int | None]:
    values: dict[str, int | None] = {"total_mb": None, "available_mb": None}
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            key, raw = line.split(':', 1)
            if key in ('MemTotal', 'MemAvailable'):
                values['total_mb' if key == 'MemTotal' else 'available_mb'] = int(raw.strip().split()[0]) // 1024
    except (OSError, ValueError, IndexError):
        pass
    return values


def _gpu_inventory() -> list[dict[str, str]]:
    gpus: list[dict[str, str]] = []
    nvidia = shutil.which('nvidia-smi')
    if nvidia:
        try:
            output,returncode=bounded_probe([nvidia, '--query-gpu=name,memory.total,driver_version', '--format=csv,noheader'],timeout=3,max_output_bytes=8192)
            if returncode == 0:
                for line in output.splitlines():
                    parts = [x.strip() for x in line.split(',', 2)]
                    if parts and parts[0]:
                        gpus.append({"vendor": "NVIDIA", "name": parts[0], "memory": parts[1] if len(parts)>1 else "unknown", "driver": parts[2] if len(parts)>2 else "unknown"})
        except (OSError, ProbeTimeout, ProbeOutputLimit):
            pass
    if not gpus:
        drm = Path('/sys/class/drm')
        if drm.exists():
            for card in sorted(drm.glob('card[0-9]')):
                vendor = card / 'device/vendor'
                device = card / 'device/device'
                try:
                    vid = vendor.read_text().strip()
                    gpus.append({"vendor_id": vid, "device_id": device.read_text().strip() if device.exists() else "unknown", "name": "PCI display adapter"})
                except OSError:
                    continue
    return gpus


def _tool_status(name: str, binary: str, args: list[str]) -> dict[str, Any]:
    path = shutil.which(binary)
    result: dict[str, Any] = {"binary": binary, "available": bool(path), "path": path, "version": None, "status": "missing" if not path else "installed_version_unknown"}
    if not path:
        return result
    try:
        text,returncode = bounded_probe([path, *args],timeout=3,max_output_bytes=8192)
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        result.update({"version": first[:240] or None, "status": "installed" if returncode in (0,1) else "version_check_failed"})
    except ProbeTimeout:
        result["status"] = "version_check_timeout"
    except ProbeOutputLimit:
        result["status"] = "version_output_limit"
    except OSError as exc:
        result["status"] = "execution_error"
        result["error"] = str(exc)[:200]
    return result



def _tool_inventory() -> dict[str, dict[str, Any]]:
    # Bound aggregate latency while keeping each probe independently time-limited.
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {name: pool.submit(_tool_status, name, binary, args) for name, (binary, args) in TOOL_CHECKS.items()}
        return {name: future.result() for name, future in futures.items()}

def _network_capability() -> dict[str, str]:
    # DNS-only probe; does not contact a remote host or transmit assessment data.
    try:
        socket.getaddrinfo('pypi.org', 443, type=socket.SOCK_STREAM)
        return {"status": "dns_available", "method": "DNS resolution only", "destination": "pypi.org"}
    except (OSError, socket.gaierror):
        return {"status": "dns_unavailable_or_blocked", "method": "DNS resolution only", "destination": "pypi.org"}


def _desktop_environment() -> dict[str, Any]:
    raw=' '.join(os.environ.get(k,'') for k in ('XDG_CURRENT_DESKTOP','XDG_SESSION_DESKTOP','DESKTOP_SESSION')).strip().lower()
    choices=[]
    for key,label in [('xfce','Xfce'),('gnome','GNOME'),('kde','KDE Plasma'),('plasma','KDE Plasma'),('lxqt','LXQt'),('mate','MATE'),('cinnamon','Cinnamon')]:
        if key in raw and label not in choices: choices.append(label)
    return {'detected':choices[0] if choices else ('headless/unknown' if not raw else raw[:120]),'environment':raw or None}

def _runtime_dependencies() -> dict[str, Any]:
    checks={}
    for name,cmd in {'node':'node','npm':'npm','pipx':'pipx','docker':'docker','podman':'podman','ollama':'ollama','pip':'pip3'}.items():
        path=shutil.which(cmd); version=None
        if path:
            try:
                output,_=bounded_probe([path,'--version'],timeout=2,max_output_bytes=8192)
                version=output.strip().splitlines()[0][:160] if output.strip() else None
            except (OSError,ProbeTimeout,ProbeOutputLimit): pass
        checks[name]={'available':bool(path),'path':path,'version':version}
    return checks

def _interfaces() -> dict[str, Any]:
    names=[]
    try: names=sorted(os.listdir('/sys/class/net'))
    except OSError: pass
    wifi=[]; bluetooth=[]
    for name in names:
        if os.path.exists(f'/sys/class/net/{name}/wireless') or glob.glob(f'/sys/class/ieee80211/*/device/net/{name}'):
            wifi.append({'interface':name,'operstate':_read_text(f'/sys/class/net/{name}/operstate')})
    for path in glob.glob('/sys/class/bluetooth/hci*'):
        bluetooth.append({'controller':os.path.basename(path)})
    return {'network':names,'wifi':wifi,'bluetooth':bluetooth}

def _read_text(path: str) -> str|None:
    try:return Path(path).read_text().strip()
    except OSError:return None

def _repository_health() -> dict[str, Any]:
    sources=[]
    for p in ['/etc/apt/sources.list','/etc/apt/sources.list.d']:
        if os.path.isfile(p): sources.append(p)
        elif os.path.isdir(p): sources.extend(str(x) for x in Path(p).glob('*.list')) ; sources.extend(str(x) for x in Path(p).glob('*.sources'))
    kali=any('kali' in Path(p).read_text(errors='ignore').lower() for p in sources if Path(p).is_file())
    lists=Path('/var/lib/apt/lists')
    age_hours=None
    try:
        latest=max(x.stat().st_mtime for x in lists.iterdir() if x.is_file())
        age_hours=round((time.time()-latest)/3600,1)
    except (OSError,ValueError): pass
    return {'manager':'apt' if shutil.which('apt-get') else None,'sources_found':len(sources),'kali_source_detected':kali,'cache_age_hours':age_hours,'status':'configured_cache_recent' if age_hours is not None and age_hours<72 else 'configured_cache_stale_or_empty' if sources else 'sources_missing','note':'Read-only inspection; apt update was not run.'}

def _is_kali_rolling(distro_id: str, release: dict[str,str], source_text: str='') -> bool:
    return bool(distro_id=='kali' and ('rolling' in release.get('VERSION_CODENAME','').lower() or 'kali-rolling' in source_text.lower()))

def detect_runtime() -> dict[str, Any]:
    release = _read_os_release()
    distro_id = release.get('ID', 'unknown').lower()
    arch = platform.machine().lower()
    package_manager = next((name for name in ('apt-get', 'apt', 'dnf', 'yum', 'pacman', 'zypper') if shutil.which(name)), None)
    try:
        disk = shutil.disk_usage(DATA_DIR)
        disk_info = {"total_gb": round(disk.total / 1024**3, 2), "free_gb": round(disk.free / 1024**3, 2)}
    except OSError:
        disk_info = {"total_gb": None, "free_gb": None}
    version_id=release.get('VERSION_ID')
    source_files=[Path('/etc/apt/sources.list'),*Path('/etc/apt/sources.list.d').glob('*.list'),*Path('/etc/apt/sources.list.d').glob('*.sources')]
    source_text=' '.join(p.read_text(errors='ignore').lower() for p in source_files if p.is_file())
    rolling=_is_kali_rolling(distro_id,release,source_text)
    cpu_model=platform.processor() or next((line.split(':',1)[1].strip() for line in Path('/proc/cpuinfo').read_text(errors='ignore').splitlines() if line.lower().startswith(('model name','hardware'))), 'unknown') if Path('/proc/cpuinfo').exists() else (platform.processor() or 'unknown')
    try: load_average=list(os.getloadavg())
    except (AttributeError,OSError): load_average=None
    return {
        "os": {"id": distro_id, "name": release.get('PRETTY_NAME', platform.platform()), "version_id": release.get('VERSION_ID'), "version_codename": release.get('VERSION_CODENAME'), "is_kali": distro_id == 'kali' or 'kali' in release.get('ID_LIKE', '').lower(), "is_debian_family": distro_id in ('debian','kali','ubuntu','linuxmint') or 'debian' in release.get('ID_LIKE','').lower(), "kali_rolling":rolling, "release_track":'kali-rolling' if rolling else release.get('VERSION_CODENAME')},
        "desktop":_desktop_environment(),
        "runtime_dependencies":_runtime_dependencies(),
        "interfaces":_interfaces(),
        "repositories":_repository_health(),
        "kernel": platform.release(),
        "architecture": {"machine": arch, "supported_tier": "primary" if arch in ('x86_64', 'amd64') else "supported_when_dependencies_allow" if arch in ('aarch64', 'arm64') else "unverified"},
        "package_manager": package_manager,
        "python": {"version": platform.python_version(), "executable": sys.executable, "implementation": platform.python_implementation(), "virtual_environment": sys.prefix != getattr(sys,'base_prefix',sys.prefix)},
        "permissions": {"is_root": os.geteuid() == 0 if hasattr(os, 'geteuid') else False, "sudo_available": bool(shutil.which('sudo')), "can_write_data_directory": os.access(DATA_DIR, os.W_OK), "data_directory":str(DATA_DIR)},
        "network": _network_capability(),
        "memory": _memory(),
        "disk": disk_info,
        "hardware": {"cpu": cpu_model, "logical_cores": os.cpu_count(), "load_average_1_5_15": load_average, "gpus": _gpu_inventory()},
        "tools": _tool_inventory(),
        "detected_at": __import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),
    }
