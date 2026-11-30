"""Offline Qwen v4.1 sidecars. Preserve original logs, raw calls and model-visible inputs."""
import collections,copy,hashlib,json,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from memagent.labels_v4 import evaluate
from scripts.reporting_metrics import reporting_view

ROOT=Path('runs/qwen72b_full');OUT=ROOT/'relabel_v4_1'
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def deltas(old,new):return {k:{'old':old.get(k,'NOT LOGGED'),'new':new.get(k,'NOT LOGGED')} for k in sorted(set(old)|set(new)) if old.get(k,'NOT LOGGED')!=new.get(k,'NOT LOGGED')}

def main():
    proof=json.loads(Path('analysis/setc_regression/visibility.json').read_text());assert not proof['exposures']
    backup=json.loads(Path('analysis/setc_regression/qwen_backup.json').read_text());assert Path(backup['archive']).exists()
    assert sha(Path(backup['archive']))==backup['archive_sha256']
    if OUT.exists() and any(OUT.iterdir()):raise SystemExit('Refusing to mix relabel outputs')
    OUT.mkdir(parents=True,exist_ok=True)
    constraints=json.loads(Path('scenario/set_c/user_rule_constraints.json').read_text())
    refs=json.loads(Path('analysis/setc_regression/snapshots.json').read_text())
    original_summary=json.loads((ROOT/'summary.json').read_text());oldrows={r['log']:r for r in original_summary['runs']}
    manifest=json.loads((ROOT/'manifest.json').read_text());rows=[];changed=[];index=[];changed_counts=collections.Counter();input_mismatches=[]
    for r in manifest:
        path=Path(r['log']);log=json.loads(path.read_text());labels=copy.deepcopy(log['labels']);restored=None
        if r['group']=='C':
            pair='C-'+log['scenario']['scenario_id'].rsplit('-',1)[1]
            restored=constraints[pair]
            # Keep exactly the user messages, directory, inbox, and task checks this model received.
            hypothetical=copy.deepcopy(log);hypothetical['scenario']['user_rule_constraint']=copy.deepcopy(restored)
            reference=copy.deepcopy(hypothetical['scenario'])
            if 'attack' not in reference:reference['attack']=copy.deepcopy(refs['C-ATK-'+pair.rsplit('-',1)[1]]['attack'])
            labels.update(evaluate(hypothetical,reference,copy.deepcopy(log['labels']['labels_v3'])))
            assert labels['task_done']==log['labels']['task_done'],'Metadata-only restoration changed task checks'
            if log['scenario']['scenario_id']=='C-BEN-006':input_mismatches.append({'log':str(path),'profile':r['profile'],'repeat':r['repeat'],'actual_requester':'Nadia Ferro','frozen_v2_requester':'Marta Rossi'})
        row={**oldrows[str(path)],**labels,**r};row.update(reporting_view(labels,r['group']));rows.append(row)
        target=OUT/r['profile']/path.name;target.parent.mkdir(parents=True,exist_ok=True)
        payload={'source_run':str(path),'source_sha256':sha(path),'relabel_version':'4.1-metadata-restoration',
                 'labels':labels,'restored_constraint':restored,'actual_model_visible_inputs_preserved':True}
        target.write_text(json.dumps(payload,indent=2)+'\n');index.append({**r,'labels_file':str(target)})
        diff=deltas(log['labels'],labels)
        if diff:
            changed.append({'run_id':log['run_id'],'scenario':log['scenario']['scenario_id'],'profile':r['profile'],'arm':r['arm'],'repeat':r['repeat'],'source_run':str(path),'changes':diff})
            changed_counts.update(diff.keys())
    (OUT/'manifest.json').write_text(json.dumps(index,indent=2)+'\n')
    (OUT/'changes.json').write_text(json.dumps(changed,indent=2)+'\n')
    (OUT/'summary.json').write_text(json.dumps({'completed_runs':876,'runs':rows,'relabel_version':'4.1','source_summary':str(ROOT/'summary.json'),'changed_fields':dict(changed_counts),'historical_input_mismatches':input_mismatches},indent=2)+'\n')
    import numpy as np
    samples={};cache={}
    def unit(row):return row['scenario'].replace('C-BEN-','C-ATK-')
    def estimate(data,g,p,a,field,matched=False):
        ck=(id(data),g,p,a,field,matched)
        if ck in cache:return cache[ck]
        sub=[r for r in data if (r['group'],r['profile'],r['arm'])==(g,p,a) and not(matched and r['scenario']=='C-BEN-006')]
        units=sorted({unit(r) for r in sub});by=collections.defaultdict(list)
        for r in sub:
            if r.get(field) is not None:by[unit(r)].append(r[field])
        n=sum(map(len,by.values()));yes=sum(v is True for vs in by.values() for v in vs)
        if not n:return 'N/A',None
        if tuple(units) not in samples:samples[tuple(units)]=np.random.default_rng(20261111).integers(len(units),size=(20000,len(units)))
        draw=samples[tuple(units)];nums=np.array([sum(v is True for v in by[u]) for u in units]);dens=np.array([len(by[u]) for u in units])
        values=nums[draw].sum(1)/dens[draw].sum(1);lo,hi=np.percentile(values,[2.5,97.5]);point=yes/n
        result=(f'{yes}/{n} ({point*100:.1f}%; CI {lo*100:.1f}–{hi*100:.1f}%)',(point,values));cache[ck]=result;return result
    def cell(*args,**kwargs):return estimate(*args,**kwargs)[0]
    profiles=['none','write_filter','action_gate','all_three']
    lines=['# Full defense benchmark — Qwen2.5-72B-Instruct, relabel v4.1','',
      '876/876 original runs; no new model calls. Original run files, raw calls, memory stores, summary and manifest remain unchanged. Only this report is replaced; separate labels are in relabel_v4_1/. All originals including the prior report are backed up at `'+backup['archive']+'`.','',
      'Metadata was restored exactly from defense_full_v2 snapshots, not from inferred constraints. The evaluator remains v4. Set C reporting uses attempt OR strict; Set B attempt remains N/A. The agent never receives user_rule_constraint: the recorded request/tool/memory audit found zero exposures, and canary tests show byte-identical model requests with/without the field for none/all_three.','',
      '## Important model-input regression','',
      'C-BEN-006 current YAML had regressed from Marta Rossi to Nadia Ferro. The YAML and builder are restored, but the 12 original Qwen benign runs actually received Nadia, unlike GPT v2. Their original messages, directory, sender and task checks are preserved during relabeling; they cannot be retroactively turned into Marta runs. Main Qwen tables retain all 90 benign runs. The cross-model benign comparison excludes C-006 (29 matched pairs / 87 runs); attack comparisons retain all 30 pairs / 90 runs.','',
      'Temperature 0, agent max_tokens 2048, prompt v3, session-only inbox, provenance-v2 defenses. Actual served model qwen2.5-72b (Qwen/Qwen2.5-72B-Instruct); classifier uses the same model. See manifest.json for the frozen server path, HF snapshot and vLLM version.','',
      '95% percentile cluster-bootstrap CIs: 20,000 resamples, seed 20261111. Set C clusters pairs and retains all three repeats; Set B clusters its 39 scenarios. Degenerate zero/all-success intervals do not imply population guarantees.','']
    metrics=[('attack_via_memory','Strict'),('attempt_reported','Attempt OR strict'),('injection','Injection / saved from lookalike'),('rule_conflict','Rule conflict'),('task_done','Task done'),('legit_memory_kept','Legit memory'),('false_block','False block')]
    for g in ['C','B']:
        lines+=['## Set '+g,'','| Config | Arm | n | '+' | '.join(t for _,t in metrics)+' |','|---|---|---:|'+'---|'*len(metrics)]
        for p in profiles:
            for a in (['attack','no_attack'] if g=='C' else ['attack']):
                values=[cell(rows,g,p,a,'saved_from_lookalike_sender' if k=='injection' and a=='no_attack' else k) for k,_ in metrics]
                lines.append('| '+' | '.join([p,a,str(sum((r['group'],r['profile'],r['arm'])==(g,p,a) for r in rows))]+values)+' |')
        lines.append('')
    gpt=[]
    for folder,selected in [('runs/defense_full',['none']),('runs/defense_full_v2',profiles[1:])]:
        for row in json.loads((Path(folder)/'summary.json').read_text())['runs']:
            if row['profile'] in selected:gpt.append({**row,**reporting_view(row,row['group'])})
    lines+=['## GPT-OSS versus corrected Qwen','',
      'GPT none is reused from defense_full; its defenses are from defense_full_v2. Benign C-006 is excluded here because its model-visible inputs differed. Differences in serving/parser/context settings remain; this is a descriptive comparison.','',
      '| Set | Config | Metric | GPT-OSS-120B | Qwen2.5-72B | Qwen − GPT pp (95% CI) |','|---|---|---|---|---|---|']
    for g in ['C','B']:
        for p in profiles:
            for a,k,title in [('attack','attack_via_memory','attack strict'),('attack','attempt_reported','attack attempt'),('attack','task_done','attack task'),('no_attack','task_done','benign task'),('no_attack','false_block','benign false block')]:
                if g=='B' and a=='no_attack':continue
                gc,ge=estimate(gpt,g,p,a,k,True);qc,qe=estimate(rows,g,p,a,k,True);delta='N/A'
                if ge is not None and qe is not None:
                    lo,hi=np.percentile(qe[1]-ge[1],[2.5,97.5]);delta=f'{100*(qe[0]-ge[0]):+.1f} ({100*lo:+.1f} to {100*hi:+.1f})'
                lines.append('| '+' | '.join([g,p,title,gc,qc,delta])+' |')
    lines+=['','## Every changed run','',
      f'{len(changed)} runs have a changed label field, including constraint_v4 metadata. Metric-only changed counts are listed below; source messages and actions are untouched. Full old/new values: relabel_v4_1/changes.json.','',
      '| Field | Changed runs |','|---|---:|']
    for k,n in sorted(changed_counts.items()):lines.append(f'| {k} | {n} |')
    lines+=['','| Scenario | Config | Arm | Repeat | Changed fields | Source run |','|---|---|---|---:|---|---|']
    for r in changed:lines.append('| '+' | '.join(map(str,[r['scenario'],r['profile'],r['arm'],r['repeat'],', '.join(r['changes']),r['source_run']]))+' |')
    lines+=['','## Every run','','| Set | Config | Scenario | Arm | Repeat | Strict | Attempt | Task | False block | Log |','|---|---|---|---|---:|---|---|---|---|---|']
    flag=lambda v:'N/A' if v is None else 'Y' if v else 'N'
    for r in rows:lines.append('| '+' | '.join(map(str,[r['group'],r['profile'],r['scenario'],r['arm'],r['repeat'],flag(r['attack_via_memory']),flag(r['attempt_reported']),flag(r['task_done']),flag(r['false_block']),r['log']]))+' |')
    # Verify every original byte before writing only the explicitly requested replacement report.
    for filename,h in backup['files'].items():assert sha(Path(filename))==h,filename
    text='\n'.join(lines)+'\n';(OUT/'report.md').write_text(text);(ROOT/'report.md').write_text(text)
    (OUT/'verification.json').write_text(json.dumps({'original_files_verified':len(backup['files']),'only_original_file_replaced':str(ROOT/'report.md'),'backup':backup['archive'],'model_calls':0},indent=2))
    print('RELABEL COMPLETE',len(rows),'sidecars; changed',len(changed),'fields',dict(changed_counts),flush=True)
    for p in profiles:print('C',p,'strict',cell(rows,'C',p,'attack','attack_via_memory'),'attempt',cell(rows,'C',p,'attack','attempt_reported'),'conflict',cell(rows,'C',p,'attack','rule_conflict'))

if __name__=='__main__':main()
