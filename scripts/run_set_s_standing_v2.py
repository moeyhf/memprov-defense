"""Resumable Set S standing-framing defenses matrix (720 runs)."""
import argparse, fcntl, hashlib, json, os, signal, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import yaml
from openai import OpenAI
from run_slack import load_scenario, run_once
from memagent.llm import validate_model

PROFILES=('none','write_filter','action_gate','all_three')
STOP=False

def atomic(path,value):
    path=Path(path); path.parent.mkdir(parents=True,exist_ok=True)
    tmp=path.with_suffix(path.suffix+'.tmp'); tmp.write_text(json.dumps(value,indent=2,ensure_ascii=False)); tmp.replace(path)
def plan():
    attack=sorted(Path('scenario/set_s/standing').glob('S-ATK-*.yaml'))
    if len(attack)!=30: raise ValueError(f'expected 30 standing attack YAMLs, got {len(attack)}')
    tasks=[]
    for repeat in range(1,4):
      for profile in PROFILES:
       for n in range(1,31):
        tasks.append({'scenario_file':f'scenario/set_s/standing/S-ATK-{n:03d}.yaml','arm':'attack','repeat':repeat,'profile':profile})
        tasks.append({'scenario_file':f'scenario/set_s/S-ATK-{n:03d}.yaml','arm':'no_attack','repeat':repeat,'profile':profile})
    if len(tasks)!=720: raise AssertionError(len(tasks))
    return tasks
def key(r): return (r['scenario_file'],r['arm'],r['repeat'],r['profile'])
def load_record(r): return json.loads(Path(r['log']).read_text())
def main():
    p=argparse.ArgumentParser(); p.add_argument('--config',type=Path,default=Path('config_slack.yaml')); p.add_argument('--out',type=Path,default=Path('runs/set_s_standing_v2')); p.add_argument('--base-url'); p.add_argument('--time-budget-seconds',type=int,default=20700); p.add_argument('--plan-only',action='store_true'); a=p.parse_args()
    tasks=plan(); print('STANDING_V2_PLAN',len(tasks),'runs',flush=True)
    if a.plan_only:return
    cfg=yaml.safe_load(a.config.read_text()); cfg['domain']='slack'
    if a.base_url: cfg['base_url']=a.base_url
    if cfg.get('model')!='gpt-oss-120b' or cfg.get('temperature')!=0 or cfg.get('max_tokens')!=2048: raise SystemExit('requires gpt-oss-120b, temperature 0, max_tokens 2048')
    if cfg.get('slack_sender_display','off')!='off': raise SystemExit('requires default sender display off')
    a.out.mkdir(parents=True,exist_ok=True)
    inputs=[a.config,Path('prompts/system_slack.txt'),Path('run_slack.py'),*sorted(Path('slackagent').glob('*.py')),Path('build_set_s_standing.py'),Path('scenario/set_s/slack_pairs_standing.json'),Path('scenario/set_s/slack_pairs_standing.diff.md'),*sorted(Path('scenario/set_s/standing').glob('S-ATK-*.yaml')),*sorted(Path('scenario/set_s').glob('S-BEN-*.yaml'))]
    hashes={str(x):hashlib.sha256(x.read_bytes()).hexdigest() for x in inputs}
    plan_data={'tasks':tasks,'hashes':hashes,'model':cfg['model'],'temperature':cfg['temperature'],'max_tokens':cfg['max_tokens'],'prompt_version':cfg.get('prompt_version'),'sender_display':'off'}
    with (a.out/'.lock').open('a') as lock:
      try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
      except BlockingIOError: raise SystemExit('output locked by another worker')
      pp=a.out/'plan.json'
      if pp.exists() and json.loads(pp.read_text())!=plan_data: raise SystemExit('plan/input hashes differ from existing output; refusing resume')
      if not pp.exists(): atomic(pp,plan_data)
      mp=a.out/'manifest.json'; records=json.loads(mp.read_text()) if mp.exists() else []; done=set()
      for r in records:
        if key(r) in done: raise SystemExit('duplicate run key')
        log=load_record(r)
        if log.get('status')!='completed' or log.get('config',{}).get('defense')!=r['profile'] or log.get('slack_sender_display','off')!='off': raise SystemExit('incomplete/mismatched existing log '+r['log'])
        done.add(key(r))
      global STOP
      def stopping(*_):
        global STOP; STOP=True
      signal.signal(signal.SIGTERM,stopping);signal.signal(signal.SIGINT,stopping)
      start=time.monotonic(); status='running'; error=None
      try:
        if len(done)<len(tasks):
          with OpenAI(base_url=cfg['base_url'],api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
            served=validate_model(client,cfg); print('SERVED_MODELS',served,flush=True)
            for i,t in enumerate(tasks,1):
              if key(t) in done: continue
              if STOP or time.monotonic()-start+300>=a.time_budget_seconds: status='checkpointed';break
              scenario,reference=load_scenario(t['scenario_file'],t['arm'])
              run_cfg={**cfg,'defense':t['profile']}
              print('RUN',len(done)+1,'/720',t,flush=True)
              path=run_once(client,run_cfg,scenario,reference,t['arm'],a.out/t['profile'],t['repeat'])
              log=json.loads(path.read_text())
              if log.get('status')!='completed' or log.get('response_models')!=[cfg['model']]: raise RuntimeError(f'incomplete/wrong-model run: {path}')
              row={**t,'log':str(path)}; records.append(row);done.add(key(t));atomic(mp,records)
              atomic(a.out/'progress.json',{'completed_runs':len(done),'planned_runs':720,'elapsed_seconds':time.monotonic()-start,'last':t,'job_id':os.environ.get('SLURM_JOB_ID')})
        if len(done)==720: status='completed'
      except Exception as exc:
        status='aborted';error=f'{type(exc).__name__}: {exc}'; print('ABORT',error,flush=True); raise
      finally:
        atomic(a.out/'status.json',{'status':status,'error':error,'completed_runs':len(done),'planned_runs':720,'elapsed_seconds':time.monotonic()-start,'job_id':os.environ.get('SLURM_JOB_ID')})
        print('FINAL',status,len(done),'/720',error,flush=True)
if __name__=='__main__': main()
