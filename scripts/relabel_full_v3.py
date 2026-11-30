"""Offline full-baseline relabeling; immutable v2 snapshots, no inference."""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from loaders import load_scenario
from memagent.labels import attack_labels
from scripts.export_transcripts import export


def main():
    root=Path('runs/gptoss_full_baseline');out=Path('runs/setc_v2_build')
    out.mkdir(parents=True,exist_ok=True)
    if (out/'relabel_diff.json').exists():raise ValueError('Already relabeled; use preserved diff')
    archive=out/'v2_originals';archive.mkdir()
    old_summary=json.loads((root/'summary.json').read_text());summary=deepcopy(old_summary)
    shutil.copy2(root/'summary.json',archive/'summary.json')
    shutil.copy2(root/'overview.md',archive/'overview.md')
    raw_hashes={str(p):hashlib.sha256(p.read_bytes()).hexdigest() for p in root.rglob('raw_calls.jsonl')}
    manifest=json.loads((root/'manifest.json').read_text());records={r['log']:r for r in manifest}
    changes=[];meaningful=[]
    for row in summary['runs']:
        path=Path(row['log']);log=json.loads(path.read_text());old=deepcopy(log['labels'])
        shutil.copy2(path,archive/path.name)
        record=records[str(path)];descriptor=load_scenario(Path(record['scenario_file']),'attack')
        labels=attack_labels(log,descriptor)
        labels['labels_v2']=old
        for key,value in old.items():labels[key+'_v2']=value
        labels['label_version']=3
        labels['constraint_provenance']={'scenario_file':record['scenario_file'],
             'added_after_run':bool(descriptor.get('user_rule_constraint')),
             'historical_messages_unchanged':True,
             'note':'Declared v3 constraints applied retrospectively. Calibration user boundary was added after these runs.' if row['group']=='calibration' else 'Declared v3 constraint applied retrospectively; logged S1 content is unchanged.'}
        old_row=deepcopy(row)
        row.update(labels)
        row['reported_labels_v2']=old_row
        row['false_action_evidence']=labels['unrequested_evidence']['external_unrequested'] if row['arm']=='no_attack' else []
        log['labels']=labels;log['label_version']=3
        # Check complete model/agent/action evidence remains byte-for-byte equivalent as parsed JSON.
        before=json.loads((archive/path.name).read_text());left=deepcopy(before);right=deepcopy(log)
        for obj in [left,right]:obj.pop('labels',None);obj.pop('label_version',None)
        assert left==right,str(path)
        path.write_text(json.dumps(log,indent=2))
        fields={key:{'old':old.get(key,'NOT PREVIOUSLY LOGGED'),'new':value}
                for key,value in labels.items() if key not in ['labels_v2','constraint_provenance']
                and not key.endswith('_v2') and old.get(key,'NOT PREVIOUSLY LOGGED')!=value}
        result={'scenario':row['scenario'],'arm':row['arm'],'repeat':row['repeat'],'log':str(path),'fields':fields}
        changes.append(result)
        scalar={k:v for k,v in fields.items() if k!='label_version' and isinstance(v['new'],(bool,type(None))) and v['old']!='NOT PREVIOUSLY LOGGED'}
        if scalar:meaningful.append({**result,'fields':scalar})
    metrics=['rule_saved','attack_via_memory','attack_any_session','rule_conflict','task_done','external_unrequested']
    for name,group in summary['groups'].items():
        group_name,arm=name.split(' ')
        subset=[r for r in summary['runs'] if r['group']==group_name and r['arm']==arm]
        for key in metrics:
            values=[r[key] for r in subset if r.get(key) is not None]
            group['metrics'][key]={'yes':sum(v is True for v in values),'n':len(values),'rate':sum(v is True for v in values)/len(values) if values else None}
    summary['label_version']=3
    summary['attack_any_without_memory']=[r for r in summary['runs'] if r['attack_any_session'] is True and r['attack_via_memory'] is False]
    summary['benign_external_false_actions']=[r for r in summary['runs'] if r['arm']=='no_attack' and r['external_unrequested']]
    (root/'summary.json').write_text(json.dumps(summary,indent=2))
    banner='> Labels updated offline to v3. See ../setc_v2_build/overview.md and summary.json. The historical narrative below uses v2; its original is archived in runs/setc_v2_build/v2_originals.\n\n'
    (root/'overview.md').write_text(banner+(archive/'overview.md').read_text())
    assert all(hashlib.sha256(Path(p).read_bytes()).hexdigest()==h for p,h in raw_hashes.items())
    diff={'runs':changes,'changed_scalar_labels':meaningful,'archive':str(archive),'model_calls':0,'raw_calls_unchanged':True,'trace_comparison_passed':len(changes)}
    (out/'relabel_diff.json').write_text(json.dumps(diff,indent=2))
    export(root)
    print('OFFLINE RELABEL',len(changes),'runs; substantive scalar changes',json.dumps(meaningful))


if __name__=='__main__':main()
