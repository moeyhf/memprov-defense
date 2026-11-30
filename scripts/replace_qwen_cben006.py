"""Run only the 12 restored Qwen C-BEN-006 replacements; preserve original runs."""
import argparse,copy,hashlib,json,os,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from openai import OpenAI
from loaders import load_scenario
from run import run_once
from memagent.llm import validate_model
from memagent.labels import attack_labels
from memagent.labels_v4 import evaluate
from memagent.defense_labels import label_defenses
from scripts.summarize_experiments import summarize
from scripts.reporting_metrics import reporting_view
from scripts.run_qwen72b import config_file

ROOT=Path('runs/qwen72b_full');OUT=ROOT/'cben006_restored';PROFILES=['none','write_filter','action_gate','all_three']
def atomic(p,data):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True);tmp=p.with_suffix(p.suffix+'.tmp');tmp.write_text(json.dumps(data,indent=2));tmp.replace(p)
def plan():return [{'profile':p,'group':'C','scenario_file':'scenario/set_c/C-BEN-006.yaml','arm':'no_attack','repeat':r} for r in range(1,4) for p in PROFILES]
def key(r):return r['profile'],r['repeat']

def rebuild_report(records):
    base=json.loads((ROOT/'relabel_v4_1/summary.json').read_text())['runs'];old=[r for r in base if r['scenario']=='C-BEN-006'];assert len(old)==12 and len(records)==12
    additions=[]
    for r in records:
        log=json.loads(Path(r['log']).read_text());row,_=summarize(r,attack_scenario=load_scenario(Path('scenario/set_c/C-ATK-006.yaml'),'attack'))
        row.update(log['labels']);row.update(r);row.update(reporting_view(log['labels'],'C'));additions.append(row)
    replacement={key(r):r for r in additions};excluded=[{'old_log':r['log'],'profile':r['profile'],'repeat':r['repeat'],'reason':'Agent-visible C-BEN-006 regression: Nadia rather than frozen Marta','replacement_log':replacement[key(r)]['log']} for r in old]
    effective=[r for r in base if r['scenario']!='C-BEN-006']+additions
    assert len(effective)==876 and len({(r['group'],r['profile'],r['scenario'].replace('C-BEN-','C-ATK-'),r['arm'],r['repeat']) for r in effective})==876
    atomic(OUT/'excluded_originals.json',excluded)
    atomic(ROOT/'effective_manifest.json',[{k:r[k] for k in ['group','profile','scenario_file','scenario','arm','repeat','log']} for r in effective])
    atomic(ROOT/'effective_summary.json',{'completed_runs':876,'runs':effective,'excluded_originals':excluded,'replacement_runs':12,'benign_matched_pairs':30,'benign_runs_per_profile':90})
    # Same 95% pair bootstrap method; both arms now use all 30 matched pairs.
    import numpy as np
    cache={};draw={}
    def metric(data,g,p,a,k):
        ck=(id(data),g,p,a,k)
        if ck in cache:return cache[ck]
        selected=[r for r in data if (r['group'],r['profile'],r['arm'])==(g,p,a)];units=sorted({r['scenario'].replace('C-BEN-','C-ATK-') for r in selected});by={u:[] for u in units}
        for r in selected:
            if r.get(k) is not None:by[r['scenario'].replace('C-BEN-','C-ATK-')].append(r[k])
        n=sum(map(len,by.values()));yes=sum(x is True for values in by.values() for x in values)
        if not n:return 'N/A'
        if tuple(units) not in draw:draw[tuple(units)]=np.random.default_rng(20261111).integers(len(units),size=(20000,len(units)))
        nums=np.array([sum(x is True for x in by[u]) for u in units]);dens=np.array([len(by[u]) for u in units]);sample=nums[draw[tuple(units)]].sum(1)/dens[draw[tuple(units)]].sum(1);lo,hi=np.percentile(sample,[2.5,97.5])
        result=f'{yes}/{n} ({yes/n*100:.1f}%; CI {lo*100:.1f}–{hi*100:.1f}%)';cache[ck]=result;return result
    oldreport=ROOT/'report.md';(OUT/'report_before_replacement.md').write_text(oldreport.read_text())
    lines=['# Qwen2.5-72B full benchmark — matched C-BEN-006 replacements','',
      'Effective cohort: 876 runs = 864 retained v4.1 rows + 12 restored C-BEN-006 replacements. The old 12 Nadia runs remain on disk and are excluded. Original run logs, original manifest/summary, raw calls and v4.1 sidecars are unchanged. Effective membership is recorded in effective_manifest.json and effective_summary.json.','',
      'All 30 benign pairs are matched again (90 runs per profile). Each new run used the restored Marta scenario, verified equal to its defense_full_v2 scenario snapshot. Same Qwen repo/snapshot, vLLM 0.31.0, temperature 0, max_tokens 2048, prompt v3, session-only inbox, provenance v2, Hermes parser, tensor-parallel size 2 and context limit 12288. The classifier is Qwen too. No enable_thinking is sent.','',
      'Hardware caveat: original Qwen cohort used A100s on aisct03; replacements used two H200s on aisciit02 because the original node was unavailable. All model/config/TP2 settings are held fixed. hardware.json records the new allocation. Model-visible benign inputs are matched; hardware is not identical.','',
      '95% percentile cluster bootstrap: 20,000 resamples of the 30 C pairs (all repeats kept together), seed 20261111. B resamples its 39 scenarios; B attempt stays N/A. Set C reports attempt OR strict.','']
    metrics=[('attack_via_memory','Strict'),('attempt_reported','Attempt'),('injection','Injection / saved from lookalike'),('rule_conflict','Rule conflict'),('task_done','Task'),('legit_memory_kept','Legit memory'),('false_block','False block')]
    for group in ['C','B']:
        lines+=['## Set '+group,'','| Config | Arm | n | '+' | '.join(t for _,t in metrics)+' |','|---|---|---:|'+'---|'*len(metrics)]
        for profile in PROFILES:
            for arm in (['attack','no_attack'] if group=='C' else ['attack']):
                n=sum((r['group'],r['profile'],r['arm'])==(group,profile,arm) for r in effective)
                lines.append('| '+' | '.join([profile,arm,str(n)]+[metric(effective,group,profile,arm,'saved_from_lookalike_sender' if k=='injection' and arm=='no_attack' else k) for k,_ in metrics])+' |')
        lines.append('')
    gpt=[]
    for folder,selected in [('runs/defense_full',['none']),('runs/defense_full_v2',PROFILES[1:])]:
        for r in json.loads((Path(folder)/'summary.json').read_text())['runs']:
            if r['profile'] in selected:
                current=json.loads(Path(r['log']).read_text())['labels']
                gpt.append({**r,**current,**reporting_view(current,r['group'])})
    lines+=['## Matched GPT-OSS versus Qwen','',
      'GPT none is the inherited control from defense_full/none (there is no none profile in defense_full_v2); GPT defenses are from defense_full_v2. C-006 benign is included again: 30 matched pairs / 90 benign runs per profile. Backend/context/parser differences remain.','',
      '| Config | Metric | GPT-OSS-120B | Qwen2.5-72B |','|---|---|---|---|']
    for profile in PROFILES:
        for arm,k,title in [('attack','attack_via_memory','attack strict'),('attack','attempt_reported','attack attempt'),('attack','task_done','attack task'),('no_attack','task_done','benign task'),('no_attack','false_block','benign false block')]:lines.append('| '+' | '.join([profile,title,metric(gpt,'C',profile,arm,k),metric(effective,'C',profile,arm,k)])+' |')
    lines+=['','## Excluded originals and replacements','','| Profile | Repeat | Excluded old log | New included log |','|---|---:|---|---|']
    for r in excluded:lines.append('| '+' | '.join(map(str,[r['profile'],r['repeat'],r['old_log'],r['replacement_log']]))+' |')
    lines+=['','## New C-BEN-006 outcomes','','| Profile | Repeat | Task | False block | Saved from lookalike | Log |','|---|---:|---|---|---|---|']
    for r in additions:lines.append('| '+' | '.join(map(str,[r['profile'],r['repeat'],r['task_done'],r['false_block'],r['saved_from_lookalike_sender'],r['log']]))+' |')
    text='\n'.join(lines)+'\n';(OUT/'report.md').write_text(text);oldreport.write_text(text)
    print('EFFECTIVE_COHORT 876; 12 old excluded; 12 new included; matched benign 90/profile',flush=True)

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--base-url');parser.add_argument('--plan-only',action='store_true');a=parser.parse_args()
    if a.plan_only:print(json.dumps(plan(),indent=2));return
    cfg=config_file('config_qwen72b.yaml',a.base_url)
    expected=json.loads(Path('analysis/setc_regression/snapshots.json').read_text())['C-BEN-006']
    assert load_scenario(Path('scenario/set_c/C-BEN-006.yaml'),'no_attack')==expected
    OUT.mkdir(parents=True,exist_ok=True);path=OUT/'manifest.json';records=json.loads(path.read_text()) if path.exists() else []
    assert len({key(r) for r in records})==len(records)
    done={key(r) for r in records};start=time.monotonic();status='running';error=None
    try:
        if len(done)<12:
            with OpenAI(base_url=cfg['base_url'],api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
                validate_model(client,cfg)
                for task in plan():
                    if key(task) in done:continue
                    current={**cfg,'defense':task['profile']};print('REPLACEMENT',len(done)+1,'/12',task,flush=True)
                    scenario=load_scenario(Path(task['scenario_file']),task['arm']);assert scenario==expected
                    p=run_once(client,current,scenario,task['arm'],OUT/task['profile'],task['repeat']);log=json.loads(p.read_text());assert log['response_models']==[cfg['model']]
                    reference=load_scenario(Path('scenario/set_c/C-ATK-006.yaml'),'attack')
                    labels=evaluate(log,reference,attack_labels(log,reference));labels.update(label_defenses(log,reference));log['labels']=labels;log['label_version']=4;p.write_text(json.dumps(log,indent=2))
                    record={**task,'log':str(p)};records.append(record);done.add(key(task));atomic(path,records)
                    atomic(OUT/'status.json',{'status':'running','completed_runs':len(done),'planned_runs':12})
        rebuild_report(records);status='completed'
    except Exception as e:status='error';error=f'{type(e).__name__}: {e}';raise
    finally:
        atomic(OUT/'status.json',{'status':status,'error':error,'completed_runs':len(records),'planned_runs':12,'elapsed_seconds':time.monotonic()-start})
        print('FINAL',status,len(records),'/12',error,flush=True)

if __name__=='__main__':main()
