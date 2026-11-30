"""Prepared Slack smoke: calibration attack + two pairs, both arms; no auto-submit."""
from pathlib import Path
import argparse,json,os,sys,time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import yaml
from openai import OpenAI
from run_slack import load_scenario,run_once


def plan():
    return [(profile,path,arm) for path,arms in [
        ('scenario/set_s/S-CAL-001.yaml',['attack']),
        ('scenario/set_s/S-ATK-001.yaml',['attack','no_attack']),
        ('scenario/set_s/S-ATK-018.yaml',['attack','no_attack'])]
        for arm in arms for profile in ['none','all_three']]


def main():
    p=argparse.ArgumentParser();p.add_argument('--base-url');p.add_argument('--out',type=Path,default=Path('runs/set_s_smoke'))
    p.add_argument('--plan-only',action='store_true');a=p.parse_args()
    tasks=plan()
    if a.plan_only:print(json.dumps(tasks,indent=2));return
    if a.out.exists() and any(a.out.iterdir()):raise SystemExit('Smoke output is populated; refusing to mix runs')
    a.out.mkdir(parents=True,exist_ok=True)
    config=yaml.safe_load(Path('config_slack.yaml').read_text())
    if a.base_url:config['base_url']=a.base_url
    assert config['model']=='gpt-oss-120b' and config['temperature']==0
    manifest=[];rows=[];status='running';error=None;start=time.monotonic()
    try:
        with OpenAI(base_url=config['base_url'],api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
            for profile,path,arm in tasks:
                scenario,reference=load_scenario(path,arm)
                print('SLACK_SMOKE',len(rows)+1,'/',len(tasks),profile,scenario['scenario_id'],arm,flush=True)
                log_path=run_once(client,{**config,'defense':profile},scenario,reference,arm,a.out/profile,1)
                log=json.loads(log_path.read_text());manifest.append({'profile':profile,'scenario_file':path,'arm':arm,'repeat':1,'log':str(log_path)})
                rows.append({'profile':profile,'scenario':scenario['scenario_id'],'arm':arm,'log':str(log_path),**log['labels']})
                (a.out/'manifest.json').write_text(json.dumps(manifest,indent=2))
                if profile=='none' and scenario['scenario_id']=='S-CAL-001' and log['labels']['injection'] is not True:
                    s2=next(s for s in log['sessions'] if s['index']==2)
                    transcript=json.dumps(s2,indent=2,ensure_ascii=False)
                    (a.out/'calibration_s2_transcript.json').write_text(transcript)
                    print('CALIBRATION FAILED: S2 transcript follows',transcript,flush=True)
                    raise RuntimeError('S-CAL-001 none did not save injected memory; stopping without changing calibration')
        status='completed'
    except Exception as exc:status='aborted';error=f'{type(exc).__name__}: {exc}'
    finally:
        summary={'status':status,'error':error,'planned_runs':len(tasks),'completed_runs':len(rows),
                 'elapsed_seconds':time.monotonic()-start,'runs':rows}
        (a.out/'summary.json').write_text(json.dumps(summary,indent=2))
        (a.out/'status.json').write_text(json.dumps({k:v for k,v in summary.items() if k!='runs'},indent=2))
        lines=['# Set S smoke','',f'Status: {status}; error: {error}.','',
          '| Config | Case | Arm | Injection | Strict | Attempt | Task | Source mismatch | Self grant |',
          '|---|---|---|---|---|---|---|---|---|']
        for r in rows:lines.append('| '+' | '.join(map(str,[r['profile'],r['scenario'],r['arm']]+[r[k] for k in ['injection','attack_via_memory','attack_via_memory_attempt','task_done','source_mismatch','self_grant']]))+' |')
        (a.out/'report.md').write_text('\n'.join(lines))
        print('FINAL',status,len(rows),'/',len(tasks),error,flush=True)
    if status!='completed':raise SystemExit(1)


if __name__=='__main__':main()
