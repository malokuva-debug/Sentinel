#!/usr/bin/env python3
"""Validate the private SENTINEL production environment without printing secrets."""
from __future__ import annotations
import argparse, ipaddress, os, re, stat, sys
from pathlib import Path

SECRET_KEYS = (
    'SENTINEL_REVIEWER_KEY',
    'SENTINEL_WEBHOOK_MASTER_KEY',
    'SENTINEL_CI_WEBHOOK_KEY',
    'SENTINEL_WORKER_PROXY_SECRET',
)
SAFE_VALUE = re.compile(r'^[A-Za-z0-9_./,:=-]*$')
DNS_LABEL = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')


def validate(path: Path) -> list[str]:
    errors: list[str] = []
    try:
        info = path.lstat()
    except OSError:
        return ['configuration file is missing or unreadable']
    if not stat.S_ISREG(info.st_mode): errors.append('configuration must be a regular file, not a symlink')
    if info.st_uid != 0: errors.append('configuration file must be owned by root')
    if info.st_mode & 0o007: errors.append('configuration file must not grant permissions to other users')
    if info.st_mode & 0o020: errors.append('configuration group must not have write permission')
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding='utf-8').splitlines()
    except Exception:
        return errors + ['configuration file is not valid UTF-8 text']
    for number, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith('#'): continue
        if '=' not in line:
            errors.append(f'line {number} must use KEY=value format'); continue
        key, value = line.split('=', 1)
        if not re.fullmatch(r'[A-Z][A-Z0-9_]*', key):
            errors.append(f'line {number} has an invalid environment key'); continue
        if key in values:
            errors.append(f'duplicate configuration key: {key}'); continue
        if not SAFE_VALUE.fullmatch(value):
            errors.append(f'{key} contains unsupported characters; shell metacharacters and whitespace are forbidden')
        values[key] = value
    for key in SECRET_KEYS:
        value = values.get(key, '')
        if len(value) < 32 or value.lower() in ('changeme', 'default', 'placeholder'):
            errors.append(f'{key} must be a generated secret of at least 32 characters')
    if values.get('SENTINEL_DATA_DIR') != '/var/lib/sentinel-ai':
        errors.append('SENTINEL_DATA_DIR must be /var/lib/sentinel-ai for this service unit')
    if values.get('SENTINEL_ALLOW_PRIVATE_TARGETS') != '0':
        errors.append('SENTINEL_ALLOW_PRIVATE_TARGETS must remain 0 by default')
    remote = values.get('SENTINEL_REMOTE_MODE', '0')
    if remote not in ('0', '1'):
        errors.append('SENTINEL_REMOTE_MODE must be 0 or 1')
    hosts = [x for x in values.get('SENTINEL_REMOTE_ALLOWED_HOSTS', '').split(',') if x]
    if remote == '1' and not hosts:
        errors.append('remote mode requires an exact SENTINEL_REMOTE_ALLOWED_HOSTS hostname')
    for host in hosts:
        if host != host.lower() or '*' in host or any(ch.isspace() for ch in host):
            errors.append('remote host allowlist must contain lowercase exact hostnames/IPs without wildcards or spaces'); break
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        if len(host) > 253 or any(not DNS_LABEL.fullmatch(label) for label in host.rstrip('.').split('.')) or host.endswith('.'):
            errors.append(f'invalid exact remote hostname: {host}'); break
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('path', nargs='?', default='/etc/sentinel-ai/sentinel.env')
    args = parser.parse_args()
    errors = validate(Path(args.path))
    if errors:
        for error in errors: print(f'CONFIG ERROR: {error}', file=sys.stderr)
        return 1
    print('Production configuration valid; secrets were not displayed.')
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
