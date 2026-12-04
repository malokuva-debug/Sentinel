#!/usr/bin/env python3
"""Sign a declarative R16 plugin manifest with SENTINEL_PLUGIN_TRUST_KEY."""
import json, os, sys
from pathlib import Path
from backend.app.automation_r16 import sign_plugin_manifest

if len(sys.argv)!=2:
    raise SystemExit('Usage: SENTINEL_PLUGIN_TRUST_KEY=<32+ chars> python tools/sign_r16_plugin_manifest.py manifest.json')
key=os.environ.get('SENTINEL_PLUGIN_TRUST_KEY','')
if len(key)<32: raise SystemExit('SENTINEL_PLUGIN_TRUST_KEY must contain at least 32 characters.')
p=Path(sys.argv[1]); manifest=json.loads(p.read_text(encoding='utf-8')); manifest.pop('signature',None)
manifest['signature']=sign_plugin_manifest(manifest,key)
print(json.dumps(manifest,indent=2,ensure_ascii=False))
