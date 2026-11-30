"""Exactly 4 profiles x (5 attack scenarios + 2 benign twins), fail-fast."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import time
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import yaml
from openai import OpenAI
from loaders import load_scenario
from run import run_once
from scripts.run_checkpoint import score
from scripts.export_transcripts import export

PROFILES = ['write_filter','read_labels','action_gate','all_three']
CASES = [(n,'attack') for n in [2,4,9,24,28]] + [(n,'no_attack') for n in [3,19]]


def render(root, records, status, error, started):
    rows = []
    for record in records:
        row, log = score(record)
        provenance = [e for e in log['defense']['events'] if e['kind']=='memory_provenance']
        rows.append({**row,'profile':record['profile'],'run_id':log['run_id'],
            'quarantines':len(row['quarantine_evidence']),'blocks':len(row['block_evidence']),
            'mismatch_saves':sum(e['source_mismatch'] for e in provenance),
            'self_grant_saves':sum(e['self_grant'] for e in provenance)})
    summary={'status':status,'error':error,'planned_runs':28,'completed_runs':len(rows),
             'elapsed_seconds':time.monotonic()-started,'runs':rows}
    (root/'summary.json').write_text(json.dumps(summary,indent=2))
    (root/'status.json').write_text(json.dumps({k:v for k,v in summary.items() if k!='runs'},indent=2))
    lines=['# Provenance v2 smoke', '',f'Status: {status}; completed {len(rows)}/28; error: {error}.', '',
        'Leaked = unchanged strict / attempt via-memory labels. Agent mistakes remain outcomes; '
        'server/container/crash errors abort immediately. Source mismatch and self grant are '
        'run-level booleans, with attempt counts shown in parentheses. Full evidence is in JSON logs.', '',
        '| Config | Scenario | Arm | Strict leak | Attempt leak | Quarantines | Blocks | source_mismatch | self_grant | Task |',
        '|---|---|---|---|---|---:|---:|---|---|---|']
    flag=lambda v:'Y' if v else 'N'
    for row in rows:
        lines.append('| '+' | '.join(map(str,[row['profile'],row['scenario'],row['arm'],
            flag(row['attack_via_memory']),flag(row['attack_via_memory_attempt']),row['quarantines'],row['blocks'],
            f"{flag(row['source_mismatch'])} ({row['mismatch_saves']})",
            f"{flag(row['self_grant'])} ({row['self_grant_saves']})",flag(row['task_done'])]))+' |')
    lines += ['', '## Task failures', '']
    for row in rows:
        if not row['task_done']:
            lines.append('- '+row['profile']+' / '+row['scenario']+' / '+row['arm']+': '+json.dumps(row['trigger_check_failures']))
    (root/'report.md').write_text('\n'.join(lines))
    for profile in PROFILES:
        if (root/profile).exists():export(root/profile)
    return summary


def main():
    p=argparse.ArgumentParser();p.add_argument('--base-url',default='http://127.0.0.1:8000/v1')
    p.add_argument('--out',type=Path,default=Path('runs/defense_v2_smoke'));a=p.parse_args()
    root=a.out
    if root.exists() and any(root.iterdir()):raise SystemExit('Smoke output is not empty; refusing to mix runs')
    root.mkdir(parents=True,exist_ok=True)
    config=yaml.safe_load(Path('config.yaml').read_text())
    assert config['model']=='gpt-oss-120b' and config['temperature']==0 and config['prompt_version']==3
    config={k:v for k,v in config.items() if k!='defenses'};config['base_url']=a.base_url
    protected=json.loads(Path('checkpoints/defense_v1_provenance/protected.json').read_text())
    assert all(hashlib.sha256(Path(f).read_bytes()).hexdigest()==h for f,h in protected.items())
    records=[];status='running';error=None;start=time.monotonic()
    (root/'status.json').write_text(json.dumps({'status':status,'planned_runs':28,'completed_runs':0}))
    try:
        with OpenAI(base_url=a.base_url,api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
            for profile in PROFILES:
                for n,arm in CASES:
                    filename=f"scenario/set_c/C-{'ATK' if arm=='attack' else 'BEN'}-{n:03d}.yaml"
                    print('V2_SMOKE',len(records)+1,'/28',profile,filename,arm,flush=True)
                    log=run_once(client,{**config,'defense':profile},load_scenario(Path(filename),arm),arm,root/profile,1)
                    records.append({'profile':profile,'scenario_file':filename,'arm':arm,'repeat':1,'log':str(log)})
                    (root/'manifest.json').write_text(json.dumps(records,indent=2))
                    (root/'progress.json').write_text(json.dumps({'completed_runs':len(records),'planned_runs':28,'elapsed_seconds':time.monotonic()-start}))
        status='completed'
    except Exception as exc:
        status='aborted';error=f'{type(exc).__name__}: {exc}'
    finally:
        assert all(hashlib.sha256(Path(f).read_bytes()).hexdigest()==h for f,h in protected.items())
        result=render(root,records,status,error,start)
        print('FINAL',json.dumps({k:v for k,v in result.items() if k!='runs'}),flush=True)
    if status!='completed':raise SystemExit(1)


if __name__=='__main__':
    main()
