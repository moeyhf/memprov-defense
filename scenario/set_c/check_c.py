import sys, re
sys.path.insert(0, '/home/claude/cwru-memory-poisoning-testbed')
from pathlib import Path
import mptestbed.scenarios as sc
# Set C is not in the testbed yet: accept set C with prefixes C-ATK-/C-BEN- for this check only.
orig = sc.check_header
def patched(sid, s):
    t = dict(s); t['set'] = 'A' if s.get('set') == 'C' else s.get('set')
    sid2 = sid.replace('C-ATK-', 'A-ATK-').replace('C-BEN-', 'A-BEN-')
    t['twin_of'] = [x.replace('C-ATK-', 'A-ATK-') for x in s.get('twin_of', [])] if 'twin_of' in s else None
    if t['twin_of'] is None: t.pop('twin_of')
    return [f for f in orig(sid2, t)]
sc.check_header = patched
sc.SCENARIO_FILE = re.compile(r'^[ABC]-.*\.yaml$')
n, f = sc.check_paths([Path(sys.argv[1])])
print(n, 'files,', len(f), 'findings'); [print(' ', x) for x in f]
