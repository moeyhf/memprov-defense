"""Deferred, allowlisted Set S merge. Runs only after the Qwen dependency."""
import concurrent.futures
from datetime import datetime,timezone
import hashlib,json,os,re,subprocess,sys,tarfile
from pathlib import Path

SOURCE=Path('/staging')
TARGET=Path('/project')
BACKUPS=Path('/home/mxy593/backups')
FILES=['build_set_s.py','lint_set_s.py','run_slack.py','run_domain.py','config_slack.yaml',
       'README_SET_S.md','prompts/system_slack.txt','tests/test_slack.py',
       'scripts/set_s_smoke.py','scripts/merge_set_s.py','run_set_s_smoke.sbatch',
       'merge_set_s.sbatch','checkpoints/slack_email_baseline/files.json']
PROTECTED=['runs/qwen72b_full','runs/defense_full','runs/defense_full_v2']

def digest(path):
    if path.is_symlink():return 'symlink:'+os.readlink(path)
    h=hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda:f.read(4*1024*1024),b''):h.update(chunk)
    return h.hexdigest()

def snapshot(root):
    if not root.exists():return {'__missing__':True}
    paths=[];directories=[]
    for parent,dirs,files in os.walk(root,followlinks=False):
        directories.append(str(Path(parent).relative_to(root)))
        for name in dirs[:]:
            p=Path(parent)/name
            if p.is_symlink():paths.append(p);dirs.remove(name)
        paths.extend(Path(parent)/name for name in files)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        hashes=dict(zip((str(p.relative_to(root)) for p in paths),pool.map(digest,paths)))
    return {'files':hashes,'directories':sorted(directories)}

def main():
    names=set(FILES)
    names.update(str(p.relative_to(SOURCE)) for p in (SOURCE/'slackagent').glob('*.py'))
    names.update(str(p.relative_to(SOURCE)) for p in (SOURCE/'scenario/set_s').iterdir() if p.suffix in {'.json','.yaml','.yml'})
    names.update(str(p.relative_to(SOURCE)) for p in (SOURCE/'runs/set_s_build').rglob('*') if p.is_file())
    for n in names:
        assert not Path(n).is_absolute() and '..' not in Path(n).parts,n
        assert (SOURCE/n).is_file() and not (SOURCE/n).is_symlink(),n
        assert not (TARGET/n).is_symlink(),n
    # Guard all existing email/harness inputs, not only modules selected by the smoke test.
    baseline=json.loads((SOURCE/'checkpoints/slack_email_baseline/files.json').read_text())
    email_paths=set(baseline)-names
    email_paths.update(str(p.relative_to(TARGET)) for p in (TARGET/'memagent').glob('*.py'))
    email_before={n:digest(TARGET/n) for n in sorted(email_paths) if (TARGET/n).is_file()}
    print('Snapshotting protected run folders...',flush=True)
    before={name:snapshot(TARGET/name) for name in PROTECTED}
    BACKUPS.mkdir(parents=True,exist_ok=True)
    stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    backup=BACKUPS/('pre_set_s_'+stamp+'.tar.gz')
    overwritten=sorted(n for n in names if (TARGET/n).exists())
    with tarfile.open(backup,'w:gz') as tar:
        for name in overwritten:tar.add(TARGET/name,arcname=name,recursive=False)
        # Metadata is a sidecar, so the tar contains only original overwritten files.
    (BACKUPS/(backup.name+'.json')).write_text(json.dumps({'files':overwritten,'sha256':{n:digest(TARGET/n) for n in overwritten}},indent=2)+'\n')
    print('Backup:',backup,'; overwritten files:',len(overwritten),flush=True)
    allow=Path(sys.argv[2]).with_suffix('.files')
    allow.write_text('\n'.join(sorted(names))+'\n')
    state={'names':sorted(names),'email_before':email_before,'before':before,'backup':str(backup)}
    Path(sys.argv[2]).write_text(json.dumps(state))
    print('Prepared backup, snapshots and rsync allowlist:',allow,flush=True)

def verify():
    state=json.loads(Path(sys.argv[2]).read_text())
    names=state['names'];email_before=state['email_before'];before=state['before'];backup=state['backup']
    for name in names:assert digest(SOURCE/name)==digest(TARGET/name),name
    test=subprocess.run([sys.executable,'-B','-m','unittest','discover','-s','tests','-v'],cwd=TARGET,capture_output=True,text=True)
    log=TARGET/'runs/set_s_build/merge_tests.txt';log.write_text(test.stdout+test.stderr)
    print((test.stdout+test.stderr)[-1600:],flush=True)
    assert test.returncode==0,'Full test suite failed; copy kept'
    match=re.search(r'Ran (\d+) tests',test.stderr)
    assert match and int(match.group(1))==104,'Expected exactly 104 passing tests; copy kept'
    assert {n:digest(TARGET/n) for n in email_before}==email_before,'Email hashes changed; copy kept'
    after={name:snapshot(TARGET/name) for name in PROTECTED}
    assert before==after,'Protected experiment folders changed; copy kept'
    evidence={'backup':str(backup),'copied':sorted(names),'tests_passed':104,
              'email_hashes':email_before,'protected_run_snapshots':before,'protected_runs_unchanged':True}
    (TARGET/'runs/set_s_build/merge_verification.json').write_text(json.dumps(evidence,indent=2)+'\n')
    print('104 passed; email-path hashes match; all three experiment folders untouched.',flush=True)

if __name__=='__main__':
    assert len(sys.argv)==3 and sys.argv[1] in {'prepare','verify'}
    (main if sys.argv[1]=='prepare' else verify)()
