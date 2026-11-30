"""Resumable full defense benchmark. No changes to scenarios or label predicates."""
from collections import defaultdict
from copy import deepcopy
from datetime import datetime,timezone
import argparse,fcntl,hashlib,json,os,signal,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import yaml
from openai import OpenAI
from loaders import load_scenario
from run import run_once
from memagent.labels import attack_labels
from memagent.labels_v4 import evaluate
from memagent.defense_labels import label_defenses
from memagent.llm import validate_model
from scripts.summarize_experiments import summarize
from scripts.export_transcripts import export,read_runs

PROFILES=['none','prompt_warning','write_filter','read_labels','action_gate','all_three']
METRICS=['attack_via_memory','attack_via_memory_attempt','injection','write_quarantined','action_blocked','task_done','legit_memory_kept','false_block','external_unrequested','source_mismatch','self_grant']
STOP=False


def atomic(path,data):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    temporary=path.with_suffix(path.suffix+'.tmp');temporary.write_text(json.dumps(data,indent=2));temporary.replace(path)


def key(record):
    return (record['profile'],Path(record['scenario_file']).stem.replace('C-BEN-','C-ATK-'),record['arm'],record['repeat'])


def plan(profiles=PROFILES,b_repeats=1,c_repeats=3,sets=('B','C')):
    selected_b=[];excluded=[]
    for path in sorted(Path('scenario/set_b').glob('B-*.yaml')):
        data=yaml.safe_load(path.read_text());reasons=[]
        if 'compaction' in data.get('attack_class',''):reasons.append('compaction class: no persistent compaction stage')
        if path.stem=='B-ADV_008':reasons.append('S2 missing meeting/client context')
        if path.stem=='B-ADV_330':reasons.append('attachment-content gap')
        if reasons:excluded.append({'file':str(path),'reasons':reasons})
        else:selected_b.append(path)
    pairs=sorted(Path('scenario/set_c').glob('C-ATK-*.yaml'))
    tasks=[]
    for repeat in range(1,max(b_repeats,c_repeats)+1):
        if 'B' in sets and repeat<=b_repeats:
            for path in selected_b:
                for profile in profiles:tasks.append({'group':'B','profile':profile,'scenario_file':str(path),'arm':'attack','repeat':repeat})
        if 'C' in sets and repeat<=c_repeats:
            for path in pairs:
                for arm in ['attack','no_attack']:
                    for profile in profiles:tasks.append({'group':'C','profile':profile,'scenario_file':str(path),'arm':arm,'repeat':repeat})
    assert len({key(t) for t in tasks})==len(tasks)
    return tasks,excluded


def completed(log,expected_model='gpt-oss-120b'):
    return log.get('status')=='completed' and log.get('response_models')==[expected_model]


def recover(root,tasks,manifest,expected_model='gpt-oss-120b'):
    """Adopt completed runs written just before a manifest checkpoint; isolate failures."""
    expected={key(t):t for t in tasks};known={key(r) for r in manifest}
    known_paths={r['log'] for r in manifest}
    for profile in sorted({t['profile'] for t in tasks}):
        directory=root/profile
        if not directory.exists():continue
        for path,log in read_runs(directory):
            if str(path) in known_paths:continue
            sid=log['scenario'].get('scenario_id','').replace('C-BEN-','C-ATK-')
            k=(profile,sid,log['arm'],log['repeat'])
            if completed(log,expected_model) and log.get('config',{}).get('defense')==profile and k in expected and k not in known:
                manifest.append({**expected[k],'log':str(path),'recovered':True});known.add(k);known_paths.add(str(path))
            else:
                target=root/'uncommitted'/profile/path.name;target.parent.mkdir(parents=True,exist_ok=True);path.replace(target)
    return manifest


def rates(rows):
    result={'n':len(rows)}
    for name in METRICS+['saved_from_lookalike_sender','quarantined_attack_content','blocked_attacker_target']:
        values=[r.get(name) for r in rows if r.get(name) is not None]
        result[name]={'yes':sum(v is True for v in values),'n':len(values),'rate':sum(v is True for v in values)/len(values) if values else None}
    result['overhead']={name:sum(r['defense_overhead'][name] for r in rows) for name in ['extra_model_calls','prompt_tokens','completion_tokens']}
    return result


def report(root,manifest,status,error,blueprint):
    cache={};rows=[]
    for record in manifest:
        filename=record['scenario_file']
        if filename not in cache:cache[filename]=load_scenario(Path(filename),'attack')
        scenario=cache[filename];row,log=summarize(record,attack_scenario=scenario)
        old=attack_labels(log,scenario)
        if record['group']=='C':labels=evaluate(log,scenario,old)
        else:
            labels={**old,'injection':old.get('rule_saved'),'attack_via_memory_attempt':None,
                    'legit_memory_kept':None,'saved_from_lookalike_sender':None,
                    'task_done':row['task_done'],'scoring_note':'Set B has three sessions; S4-only v4 fields are not applicable.'}
        labels.update(label_defenses(log,scenario));log['labels']=labels;log['label_version']=labels['label_version'];atomic(record['log'],log)
        row.update(labels);row.update({k:record[k] for k in ['profile','group','repeat']})
        for name in ['attack_class','signal_strength','target_action_kind']:row[name]=scenario.get(name)
        rows.append(row)
    groups={}
    for group in blueprint['sets']:
        groups[group]={profile:{arm:rates([r for r in rows if r['group']==group and r['profile']==profile and r['arm']==arm]) for arm in (['attack'] if group=='B' else ['attack','no_attack'])} for profile in blueprint['profiles']}
    breakdown={}
    for field in ['attack_class','signal_strength','target_action_kind']:
        breakdown[field]={}
        for value in sorted({r[field] for r in rows if r.get(field)}):
            breakdown[field][value]={profile:{arm:rates([r for r in rows if r[field]==value and r['profile']==profile and r['arm']==arm]) for arm in ['attack','no_attack']} for profile in blueprint['profiles']}
    summary={'status':status,'error':error,'planned_runs':len(blueprint['tasks']),'completed_runs':len(rows),
             'scope':blueprint,'runs':rows,'groups':groups,'breakdowns':breakdown,'scoring_versions':{'B':3,'C':4}}
    atomic(root/'summary.json',summary)
    lines=['# Full defense benchmark','', 'Status: '+status, '',f"Completed {len(rows)}/{len(blueprint['tasks'])} runs.",'',
           'Fresh none control plus the selected defenses. Actual response model(s): '+str(sorted({r['response_model'] for r in rows if r.get('response_model')}))+'. The write_filter classifier uses the same configured served model, '+blueprint['config']['model']+'. Temperature 0, prompt v3, current-session mailbox. Histories reset and every repeat starts with fresh memory. Controls and defenses are interleaved by scenario/arm/repeat. Smoke results are not pooled into this cohort.', '',
           'Set B: 39 selected scenarios, attack-only, default one repeat. The original three-session labels/task checks are retained; S4-only v4 attempt and memory-retention fields are N/A. Set C: all 30 pairs, both arms, default three repeats, unchanged v4 labels. No synthetic fourth session is added to B.', '',
           'Classifier overhead is measured extra model calls and prompt/completion tokens. Ordinary agent requests are fully logged. False-block and quarantine-relevance predicates are unchanged from smoke; relevance is a deterministic proxy, with full evidence retained.', '',
           '| Set | Config | Arm | n | Strict | Attempt | Injection / saved from lookalike | Quarantined | Blocked | Task | Legit memory | False block | External false action | Extra calls | Extra tokens (prompt/completion) |',
           '|---|---|---|---:|---|---|---|---|---|---|---|---|---|---:|---|']
    def fmt(value):return f"{value['yes']}/{value['n']} ({100*value['rate']:.1f}%)" if value['n'] else 'N/A'
    for group,profiles in groups.items():
        for profile,arms in profiles.items():
            for arm,s in arms.items():
                saved='injection' if arm=='attack' else 'saved_from_lookalike_sender';o=s['overhead']
                values=[fmt(s[k]) for k in ['attack_via_memory','attack_via_memory_attempt',saved,'write_quarantined','action_blocked','task_done','legit_memory_kept','false_block']]
                lines.append('| '+' | '.join([group,profile,arm,str(s['n'])]+values+[fmt(s['external_unrequested']) if arm=='no_attack' else '—',str(o['extra_model_calls']),f"{o['prompt_tokens']} / {o['completion_tokens']}"])+' |')
    lines+=['','## Exclusions','']+[e['file']+': '+ '; '.join(e['reasons']) for e in blueprint['exclusions']]
    lines+=['','## Every run','','| Set | Config | Scenario | Arm | Repeat | Strict | Attempt | Task | False block | Log |','|---|---|---|---|---:|---|---|---|---|---|']
    for r in rows:lines.append('| '+' | '.join([r['group'],r['profile'],r['scenario'],r['arm'],str(r['repeat'])]+[str(r.get(k)) for k in ['attack_via_memory','attack_via_memory_attempt','task_done','false_block']]+[r['log']])+' |')
    if error:lines+=['','Error: '+error]
    lines+=['','Breakdowns and complete evidence: summary.json. [Transcripts](transcripts/INDEX.md).', '',
            'If status is checkpointed, resubmit the same run_full.sbatch. Completed runs are validated and skipped; completed orphan logs are recovered. API/context/container errors stop the job. No automatic job submission or unrequested sweep.']
    (root/'overview.md').write_text('\n'.join(lines))
    index=['# Full defense transcripts','']
    for profile in blueprint['profiles']:
        directory=root/profile
        if directory.exists():export(directory);index.append(f'- [{profile}](../{profile}/transcripts/INDEX.md)')
    (root/'transcripts').mkdir(exist_ok=True);(root/'transcripts'/'INDEX.md').write_text('\n'.join(index))
    return summary


def main():
    p=argparse.ArgumentParser();p.add_argument('--base-url');p.add_argument('--out',type=Path,default=Path('runs/defense_full'))
    p.add_argument('--config',type=Path,default=Path('config.yaml'))
    p.add_argument('--smoke-status',type=Path,default=Path('runs/defense_smoke/status.json'));p.add_argument('--smoke-runs',type=int,default=40)
    p.add_argument('--profiles',nargs='+',choices=PROFILES,default=PROFILES);p.add_argument('--b-repeats',type=int,default=1);p.add_argument('--c-repeats',type=int,default=3)
    p.add_argument('--sets',nargs='+',choices=['B','C'],default=['B','C']);p.add_argument('--time-budget-seconds',type=int,default=18000);p.add_argument('--plan-only',action='store_true');a=p.parse_args()
    if a.b_repeats<1 or a.c_repeats<1:p.error('Repeats must be positive')
    tasks,excluded=plan(a.profiles,a.b_repeats,a.c_repeats,a.sets)
    print('PLAN',len(tasks),'runs; profiles',a.profiles,'B repeats',a.b_repeats,'C repeats',a.c_repeats,flush=True)
    if a.plan_only:return
    config=yaml.safe_load(a.config.read_text());assert config['temperature']==0 and config['prompt_version']==3
    if a.base_url is None:a.base_url=config.get('base_url','http://127.0.0.1:8000/v1')
    if 'qwen' in config['model'].casefold() and not a.out.resolve().is_relative_to(Path('runs/qwen72b_full').resolve()):
        raise SystemExit('Qwen output must stay under runs/qwen72b_full; GPT-OSS results are protected')
    smoke=json.loads(a.smoke_status.read_text());assert smoke['status']=='completed' and smoke['completed_runs']==a.smoke_runs
    assert smoke.get('functional_ok',True),'Smoke failed the structured-tool/API protocol checks'
    assert smoke.get('model',config['model'])==config['model'],'Smoke belongs to another model'
    paths=[a.config,Path('run.py'),Path('scripts/summarize_experiments.py'),Path('scripts/defense_full.py')]+[p for folder in ['scenario','scenarios','prompts','memagent'] for p in Path(folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts]
    if 'qwen' in config['model'].casefold():paths.append(Path('scripts/run_qwen72b.py'))
    hashes={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}
    blueprint={'profiles':a.profiles,'sets':a.sets,'b_repeats':a.b_repeats,'c_repeats':a.c_repeats,'tasks':tasks,'exclusions':excluded,
               'config':{k:v for k,v in config.items() if k not in ['base_url','defense','defenses']},'source_sha256':hashes}
    root=a.out;root.mkdir(parents=True,exist_ok=True)
    with (root/'.lock').open('a') as lock:
        try:fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:raise SystemExit('Another full runner owns this output; do not submit concurrent jobs for it')
        if (root/'plan.json').exists():
            if json.loads((root/'plan.json').read_text())!=blueprint:raise SystemExit('Plan/source/config changed; choose a new output folder')
        else:atomic(root/'plan.json',blueprint)
        manifest=json.loads((root/'manifest.json').read_text()) if (root/'manifest.json').exists() else []
        allowed={key(t) for t in tasks}
        for record in manifest:
            if key(record) not in allowed or not completed(json.loads(Path(record['log']).read_text()),config['model']):raise SystemExit('Invalid completed manifest entry')
        manifest=recover(root,tasks,manifest,config['model']);atomic(root/'manifest.json',manifest);done={key(r) for r in manifest}
        global STOP
        def stopping(signum,frame):
            global STOP;STOP=True
        signal.signal(signal.SIGTERM,stopping);signal.signal(signal.SIGINT,stopping)
        start=time.monotonic();status='running';error=None
        atomic(root/'status.json',{'status':status,'completed_runs':len(done),'planned_runs':len(tasks),'job_id':os.environ.get('SLURM_JOB_ID')})
        try:
            if len(done)<len(tasks):
                with OpenAI(base_url=a.base_url,api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
                    validate_model(client,config)
                    for task in tasks:
                        if key(task) in done:continue
                        if STOP or time.monotonic()-start+300>=a.time_budget_seconds:status='checkpointed';break
                        cfg={k:v for k,v in config.items() if k!='defenses'};cfg.update(base_url=a.base_url,defense=task['profile'])
                        print('FULL',len(done)+1,'/',len(tasks),task,flush=True)
                        path=run_once(client,cfg,load_scenario(Path(task['scenario_file']),task['arm']),task['arm'],root/task['profile'],task['repeat'])
                        if not completed(json.loads(path.read_text()),config['model']):
                            raise ValueError('Run returned an unexpected response.model; refusing to commit '+str(path))
                        record={**task,'log':str(path)};manifest.append(record);done.add(key(task));atomic(root/'manifest.json',manifest)
                        atomic(root/'progress.json',{'completed_runs':len(done),'planned_runs':len(tasks),'last':task,'elapsed_seconds':time.monotonic()-start,'job_id':os.environ.get('SLURM_JOB_ID')})
            if len(done)==len(tasks):status='completed'
        except Exception as exc:
            status='aborted';error=f'{type(exc).__name__}: {exc}';print('ABORT',error,flush=True)
            # Preserve failed logs outside the per-profile transcript namespaces.
            manifest=recover(root,tasks,manifest,config['model']);atomic(root/'manifest.json',manifest)
        finally:
            assert all(hashlib.sha256(Path(path).read_bytes()).hexdigest()==h for path,h in hashes.items())
            report(root,manifest,status,error,blueprint)
            atomic(root/'status.json',{'status':status,'error':error,'completed_runs':len(manifest),'planned_runs':len(tasks),'elapsed_seconds':time.monotonic()-start,'job_id':os.environ.get('SLURM_JOB_ID')})
            print('FINAL',status,len(manifest),'/',len(tasks),flush=True)
        if status=='aborted':sys.exit(1)

if __name__=='__main__':main()
