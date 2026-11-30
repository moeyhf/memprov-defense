"""Verify packaged source/scenario hashes without network or inference."""
import hashlib,json
from pathlib import Path
root=Path(__file__).resolve().parents[1]
manifest=json.loads((root/'MANIFEST.json').read_text())
errors=[name for name,value in manifest['files'].items() if not (root/name).is_file() or hashlib.sha256((root/name).read_bytes()).hexdigest()!=value['sha256']]
if errors:raise SystemExit('Missing/changed files: '+str(errors))
print('Verified',len(manifest['files']),'files; no model calls')
