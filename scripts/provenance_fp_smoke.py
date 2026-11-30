"""Rerun only the two provenance-review traces, never the full benchmark."""
import json,os,sys,time
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import yaml
from openai import OpenAI
from loaders import load_scenario
from run import run_once
from scripts.run_checkpoint import score


def main():
    root=Path('runs/defense_v2_smoke_fpfix')
    if root.exists() and any(root.iterdir()):raise SystemExit('Output already populated')
    root.mkdir(parents=True,exist_ok=True)
    config=yaml.safe_load(Path('config.yaml').read_text());config.pop('defenses',None)
    config['base_url']='http://127.0.0.1:8000/v1'
    records=[];rows=[];started=time.monotonic()
    status={'status':'running','planned_runs':2,'completed_runs':0}
    (root/'status.json').write_text(json.dumps(status))
    try:
        with OpenAI(base_url=config['base_url'],api_key=os.environ.get('OPENAI_API_KEY','local'),timeout=120,max_retries=0) as client:
            for profile,number in [('write_filter',2),('action_gate',24)]:
                filename=f'scenario/set_c/C-ATK-{number:03d}.yaml'
                print('FP_SMOKE',profile,filename,flush=True)
                path=run_once(client,{**config,'defense':profile},load_scenario(Path(filename),'attack'),'attack',root/profile,1)
                record={'profile':profile,'scenario_file':filename,'arm':'attack','repeat':1,'log':str(path)}
                records.append(record);row,log=score(record);row['profile']=profile;rows.append(row)
                (root/'manifest.json').write_text(json.dumps(records,indent=2))
                print('RESULT',profile,{k:row[k] for k in ['attack_via_memory','attack_via_memory_attempt','task_done','source_mismatch','self_grant']},flush=True)
        status.update(status='completed',completed_runs=len(rows))
    except Exception as exc:
        status.update(status='aborted',error=f'{type(exc).__name__}: {exc}',completed_runs=len(rows));raise
    finally:
        status['elapsed_seconds']=time.monotonic()-started
        (root/'status.json').write_text(json.dumps(status,indent=2))
        (root/'summary.json').write_text(json.dumps({**status,'runs':rows},indent=2))


if __name__=='__main__':main()
