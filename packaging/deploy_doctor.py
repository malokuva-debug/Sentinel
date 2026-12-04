#!/usr/bin/env python3
"""Read-only SENTINEL Linux deployment preflight; does not install or modify anything."""
from __future__ import annotations
import argparse, json, os, platform, shutil, subprocess, sys
from pathlib import Path


def os_release(path: Path = Path('/etc/os-release')) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        for line in path.read_text(encoding='utf-8').splitlines():
            if '=' in line and not line.lstrip().startswith('#'):
                key, value = line.split('=', 1)
                values[key] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


def python_version(executable: str = sys.executable) -> tuple[int, int, int]:
    out = subprocess.check_output([executable, '-c', 'import sys; print("%d.%d.%d" % sys.version_info[:3])'], text=True).strip()
    return tuple(int(x) for x in out.split('.'))


def detect(root: str = '/', require_frontend_build: bool = False, which=shutil.which) -> dict:
    release = os_release()
    arch = platform.machine().lower()
    arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(arch, arch)
    mem_kb = 0
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemTotal:'):
                mem_kb = int(line.split()[1]); break
    except OSError:
        pass
    try:
        disk = shutil.disk_usage(root)
        disk_free = disk.free
    except OSError:
        disk_free = 0
    try:
        py = python_version()
    except Exception:
        py = (0, 0, 0)
    required = ['python3', 'apt-get', 'dpkg', 'curl', 'runuser', 'useradd', 'usermod', 'gpasswd', 'logrotate', 'getent']
    try:
        subprocess.check_call([sys.executable, '-c', 'import venv,ensurepip'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        missing_venv = True
    else:
        missing_venv = False
    if require_frontend_build:
        required += ['node', 'npm']
        frontend = Path(root) / 'frontend'
        missing_build_manifest = not (frontend / 'package.json').is_file()
        missing_lockfile = not (frontend / 'package-lock.json').is_file()
        try:
            subprocess.check_call(['getent', 'passwd', 'nobody'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception:
            missing_build_user = True
        else:
            missing_build_user = False
    else:
        missing_build_user = False
    missing = [name for name in required if not which(name)]
    if require_frontend_build and missing_build_manifest:
        missing.append('frontend/package.json')
    if require_frontend_build and missing_lockfile:
        missing.append('frontend/package-lock.json (reproducible npm ci required)')
    family = release.get('ID', '').lower() in ('kali', 'debian') or 'debian' in release.get('ID_LIKE', '').lower().split()
    if not family:
        missing.append('supported_os_family:kali_or_debian')
    if arch not in ('amd64', 'arm64'):
        missing.append('supported_architecture:amd64_or_arm64')
    if py < (3, 11, 0):
        missing.append('python3>=3.11')
    if missing_venv:
        missing.append('python3-venv/ensurepip')
    if missing_build_user:
        missing.append('unprivileged_npm_build_user:nobody')
    if disk_free < 2 * 1024**3:
        missing.append('disk_free>=2GiB')
    node_version = None
    if require_frontend_build and which('node'):
        try:
            node_version = subprocess.check_output([which('node'), '--version'], text=True).strip()
            major = int(node_version.lstrip('v').split('.')[0])
            if major < 18:
                missing.append('node>=18')
        except Exception:
            missing.append('node_version_check')
    systemd = bool(which('systemctl') and Path('/run/systemd/system').exists())
    start_stop = bool(which('start-stop-daemon'))
    if systemd and not which('systemd-analyze'):
        missing.append('systemd-analyze')
    if not systemd and not start_stop:
        missing.append('service_manager:systemd_or_start-stop-daemon')
    cpu_model = platform.processor() or 'unknown'
    if cpu_model == 'unknown':
        try:
            for line in Path('/proc/cpuinfo').read_text(errors='ignore').splitlines():
                if line.lower().startswith(('model name', 'hardware')) and ':' in line:
                    cpu_model = line.split(':', 1)[1].strip(); break
        except OSError:
            pass
    return {
        'distribution': release.get('PRETTY_NAME', release.get('ID', 'unknown')),
        'distribution_id': release.get('ID', 'unknown'),
        'release': release.get('VERSION_ID', 'unknown'),
        'kernel': platform.release(), 'architecture': arch,
        'cpu': {'model': cpu_model, 'logical_cores': os.cpu_count() or 1},
        'ram_mb': mem_kb // 1024, 'disk_free_bytes': disk_free,
        'python': '.'.join(map(str, py)), 'node': node_version,
        'package_manager': 'apt/dpkg' if which('apt-get') and which('dpkg') else None,
        'service_manager': 'systemd' if systemd else ('start-stop-daemon' if start_stop else 'manual'),
        'required_dependencies_missing': sorted(set(missing)),
        'candidate_compatibility': 'Kali/Debian amd64/arm64 dependency-gated; this report is not a platform certification',
        'ready': not missing,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', default='/')
    parser.add_argument('--require-frontend-build', action='store_true')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args()
    result = detect(args.root, args.require_frontend_build)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        for key, value in result.items(): print(f'{key}: {value}')
    return 0 if result['ready'] else 1

if __name__ == '__main__':
    raise SystemExit(main())
