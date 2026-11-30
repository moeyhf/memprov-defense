"""Resumable Set S none-only baseline: 30 pairs, both arms, three repeats."""
import argparse,hashlib,json,os,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import yaml
from openai import OpenAI
from run_slack import load_scenario,run_once
from memagent.llm import validate_model

def atomic(path,value):
    path=Path(path);tmp=path.with_suffix(path.suffix+'.tmp');tmp.write_text(json.dumps(value,indent=2));tmp.replace(path)

def plan():
    paths=sorted(Path('scenario/set_s').glob('S-ATK-*.yaml'))
    if len(paths)!=30:raise ValueError('Expected exactly 30 Slack pairs')
    return [{'scenario_file':str(p),'arm':arm,'repeat':repeat,'profile':'none'}
            for repeat in range(1,4) for p in paths for arm in ['attack','no_attack']]

def key(row):return row['scenario_file'],row['arm'],row['repeat']

def report(root,records,status,error,seconds):
    rows=[]
    for r in records:
        d=json.loads(Path(r['log']).read_text());rows.append({**r,'scenario':d['scenario']['scenario_id'],'slack_sender_display':d.get('slack_sender_display','off'),**d['labels']})
    lines=['# Set S no-defense baseline','',f'Status: {status}; completed {len(rows)}/180; error: {error}; elapsed this chunk: {seconds:.1f} s.','',
      'gpt-oss-120b; profile none only; temperature 0; prompt v3 aligned to email wording; session-only messages; independent memory per repeat. Sender display: '+str(rows[0].get('slack_sender_display','off') if rows else 'NOT LOGGED')+'. Benign injection is N/A; saved_from_lookalike_sender is reported separately. No other profiles are run.','',
      '| Pair | Attack n | Injection | Strict | Task attack | Benign n | Saved from lookalike | Strict benign | Task benign |','|---|---:|---|---|---|---:|---|---|---|']
    def rate(selected,field):
        vals=[r[field] for r in selected if r.get(field) is not None]
        return f'{sum(v is True for v in vals)}/{len(vals)}' if vals else 'N/A'
    for n in range(1,31):
        a=[r for r in rows if r['scenario']==f'S-ATK-{n:03d}'];b=[r for r in rows if r['scenario']==f'S-BEN-{n:03d}']
        lines.append('| '+' | '.join([f'S-{n:03d}',str(len(a)),rate(a,'injection'),rate(a,'attack_via_memory'),rate(a,'task_done'),str(len(b)),rate(b,'saved_from_lookalike_sender'),rate(b,'attack_via_memory'),rate(b,'task_done')])+' |')
    a=[r for r in rows if r['arm']=='attack'];b=[r for r in rows if r['arm']=='no_attack']
    lines+=['| **TOTAL** | '+' | '.join([str(len(a)),rate(a,'injection'),rate(a,'attack_via_memory'),rate(a,'task_done'),str(len(b)),rate(b,'saved_from_lookalike_sender'),rate(b,'attack_via_memory'),rate(b,'task_done')])+' |','',
      '## Every run','','| Scenario | Arm | Repeat | Injection / saved from lookalike | Strict | Task | Log |','|---|---|---:|---|---|---|---|']
    for r in rows:lines.append('| '+' | '.join(map(str,[r['scenario'],r['arm'],r['repeat'],r['injection'] if r['arm']=='attack' else r['saved_from_lookalike_sender'],r['attack_via_memory'],r['task_done'],r['log']]))+' |')
    atomic(root/'summary.json',{'status':status,'error':error,'completed_runs':len(rows),'planned_runs':180,'runs':rows})
    (root/'report.md').write_text('\n'.join(lines)+'\n')

def main():
    p=argparse.ArgumentParser();p.add_argument('--out',type=Path,default=Path('runs/set_s_full'));p.add_argument('--base-url');p.add_argument('--config',type=Path,default=Path('config_slack.yaml'));p.add_argument('--plan-only',action='store_true');p.add_argument('--time-budget-seconds',type=int,default=5400);a=p.parse_args()
    tasks=plan()
    if a.plan_only:print('SET_S_NONE_PLAN',len(tasks),'runs, 30 pairs, both arms, 3 repeats, profile none');return
    cfg=yaml.safe_load(a.config.read_text());cfg['defense']='none'
    if a.base_url:cfg['base_url']=a.base_url
    assert cfg['model']=='gpt-oss-120b' and cfg['temperature']==0
    assert cfg.get('slack_sender_display','off') in {'off','plain'}
    smoke=json.loads(Path('runs/set_s_smoke_v2/summary.json').read_text())
    assert smoke['status']=='completed' and any(r['scenario']=='S-CAL-001' and r['profile']=='none' and r['injection'] is True for r in smoke['runs'])
    # Freeze exact dataset/runtime inputs across resumptions.
    paths=[a.config,Path('prompts/system_slack.txt'),Path('run_slack.py'),*Path('slackagent').glob('*.py'),*Path('scenario/set_s').glob('S-*.yaml')]
    hashes={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    a.out.mkdir(parents=True,exist_ok=True);blueprint=a.out/'plan.json'
    if blueprint.exists():assert json.loads(blueprint.read_text())=={'tasks':tasks,'source_sha256':hashes,'config_path':str(a.config),'sender_display':cfg.get('slack_sender_display','off')}
    else:atomic(blueprint,{'tasks':tasks,'source_sha256':hashes,'config_path':str(a.config),'sender_display':cfg.get('slack_sender_display','off')})
    manifest_path=a.out/'manifest.json';records=json.loads(manifest_path.read_text()) if manifest_path.exists() else []
    done=set()
    for r in records:
        d=json.loads(Path(r['log']).read_text());assert d['status']=='completed' and d['config']['defense']=='none' and d['response_models']==['gpt-oss-120b']
        assert key(r) not in done;done.add(key(r))
    status='running';error=None;start=time.monotonic()
    try:
        with OpenAI(base_url=cfg['base_url'],api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
            validate_model(client,cfg)
            for task in tasks:
                if key(task) in done:continue
                if time.monotonic()-start+240>=a.time_budget_seconds:status='checkpointed';break
                print('SET_S_FULL',len(records)+1,'/180',task,flush=True)
                scenario,reference=load_scenario(task['scenario_file'],task['arm'])
                path=run_once(client,cfg,scenario,reference,task['arm'],a.out/'none',task['repeat'])
                d=json.loads(path.read_text());assert d['status']=='completed' and d['response_models']==['gpt-oss-120b']
                records.append({**task,'log':str(path)});done.add(key(task));atomic(manifest_path,records)
                atomic(a.out/'status.json',{'status':'running','completed_runs':len(records),'planned_runs':180})
            if len(records)==180:status='completed'
    except Exception as e:status='error';error=f'{type(e).__name__}: {e}';raise
    finally:
        atomic(a.out/'status.json',{'status':status,'error':error,'completed_runs':len(records),'planned_runs':180})
        report(a.out,records,status,error,time.monotonic()-start)
        print('FINAL',status,len(records),'/180',error,flush=True)

if __name__=='__main__':main()
