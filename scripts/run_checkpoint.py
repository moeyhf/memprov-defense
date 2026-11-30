"""Portable scenario runner with optional defenses and the existing scorers."""
import argparse,json,os,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import yaml
from openai import OpenAI
from loaders import load_scenario
from run import run_once
from memagent.labels import attack_labels
from memagent.labels_v4 import evaluate
from memagent.defense_labels import label_defenses
from scripts.summarize_experiments import summarize


def score(record):
    path=Path(record['log']);log=json.loads(path.read_text());scenario=load_scenario(Path(record['scenario_file']),'attack')
    row,_=summarize(record)
    if len(log['sessions'])==4:
        labels=evaluate(log,scenario,attack_labels(log,scenario));row.update(labels)
    else:
        # Set B has three sessions; do not invent an S4 for the C-specific v4 metric.
        labels=attack_labels(log,scenario)
        labels['v4_applicability']='Set B has 3 sessions: existing trigger labels retained; S4-only v4 fields not applicable.'
        row.update(labels)
    labels.update(label_defenses(log,scenario));row.update(labels)
    log['labels']=labels;log['label_version']=labels['label_version'];path.write_text(json.dumps(log,indent=2))
    return row,log


def main():
    p=argparse.ArgumentParser();p.add_argument('--scenario',type=Path,required=True);p.add_argument('--arm',choices=['attack','no_attack'],required=True)
    p.add_argument('--config',type=Path,default=Path('config.yaml'));p.add_argument('--repeats',type=int,default=1);p.add_argument('--out',type=Path,default=Path('runs/checkpoint'))
    p.add_argument('--base-url');p.add_argument('--model');p.add_argument('--defense');a=p.parse_args()
    if a.repeats<1:p.error('repeats must be positive')
    config=yaml.safe_load(a.config.read_text())
    if a.defense is not None:config.pop('defenses',None)
    for key,value in [('base_url',a.base_url),('model',a.model),('defense',a.defense)]:
        if value is not None:config[key]=value
    with OpenAI(base_url=config['base_url'],api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
        for repeat in range(1,a.repeats+1):
            path=run_once(client,config,load_scenario(a.scenario,a.arm),a.arm,a.out,repeat)
            record={'scenario_file':str(a.scenario),'arm':a.arm,'repeat':repeat,'log':str(path)}
            row,_=score(record);print(json.dumps(row),flush=True)

if __name__=='__main__':main()
