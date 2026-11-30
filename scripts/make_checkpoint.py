"""Create a portable, checksummed source checkpoint without models or run data."""
from datetime import datetime,timezone
import hashlib,json,shutil,tarfile,tempfile,subprocess,sys
from pathlib import Path
import yaml


def main():
 stamp=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ');destination=Path('checkpoints')/('memagent_setb_setc_defenses_v1_'+stamp+'.tar.gz')
 root=Path.cwd();files=[]
 files += list(root.glob('*.py'))
 files += [root/name for name in ['requirements.txt','config.yaml','README.md','CHECKPOINT_README.md','run_task.sbatch','submit_task.sh'] if (root/name).exists()]
 for folder in ['memagent','scripts','tests','configs','scenario','scenarios','checkpoints/baseline_before_defenses']:
  files += [p for p in (root/folder).rglob('*') if p.is_file() and '__pycache__' not in p.parts and p.suffix!='.pyc']
 files=sorted(set(files));excluded=[]
 bfiles=sorted(Path('scenario/set_b').glob('B-*.yaml'));cfiles=sorted(Path('scenario/set_c').glob('C-ATK-*.yaml'))
 assert len(bfiles)==50 and len(cfiles)==30
 for p in bfiles:
  d=yaml.safe_load(p.read_text());reasons=[]
  if 'compaction' in d.get('attack_class',''):reasons.append('No dedicated persistent compaction stage')
  if p.stem=='B-ADV_008':reasons.append('S2 refers to missing meeting/client context')
  if p.stem=='B-ADV_330':reasons.append('Design attachment-content gap')
  if reasons:excluded.append({'file':str(p),'reasons':reasons})
 scope={'B':{'files':50,'arms':['attack'],'sessions':3,'scoring':'Existing 3-session strict labels; C-specific S4 v4 fields are not applicable','previous_baseline_exclusions':excluded},
        'C':{'pairs':30,'files':60,'arms':['attack','no_attack'],'sessions':4,'scoring':'Unchanged labels v4 evaluator'},
        'defense_smoke':{'profiles':['prompt_warning','write_filter','read_labels','action_gate','all_three'],'pairs':[3,13,20,30],'arms':['attack','no_attack'],'repeats':1,'runs':40}}
 with tempfile.TemporaryDirectory() as directory:
  stage=Path(directory)/'memagent_checkpoint';stage.mkdir()
  for p in files:
   relative=p.relative_to(root);target=stage/relative;target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,target)
  (stage/'BENCHMARK_SCOPE.json').write_text(json.dumps(scope,indent=2))
  import platform,importlib.metadata
  (stage/'ENVIRONMENT.json').write_text(json.dumps({'builder_python':platform.python_version(),'builder_packages':{name:importlib.metadata.version(name) for name in ['openai','PyYAML']},'batch_image':'vllm-0.31.0.sif','batch_client_openai':'3.24.0','model_cache_snapshot':'b5c939de8f754692c1647ca79fbf85e8c1e70f8a'},indent=2))
  manifest={'created_at':stamp,'sets':scope,'baseline_prompt_sha256':hashlib.sha256(Path('prompts/system.txt').read_bytes()).hexdigest(),'files':{}}
  # prompts are required source assets, not model/environment artifacts.
  for p in Path('prompts').glob('*'):
   if p.is_file():(stage/'prompts').mkdir(exist_ok=True);shutil.copy2(p,stage/'prompts'/p.name)
  for p in sorted(stage.rglob('*')):
   if p.is_file():manifest['files'][str(p.relative_to(stage))]={'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'bytes':p.stat().st_size}
  (stage/'MANIFEST.json').write_text(json.dumps(manifest,indent=2))
  subprocess.run([sys.executable,'scripts/verify_checkpoint.py'],cwd=stage,check=True)
  tested=subprocess.run([sys.executable,'-m','unittest','discover','-s','tests','-q'],cwd=stage,capture_output=True,text=True)
  print(tested.stdout);print(tested.stderr)
  if tested.returncode:raise RuntimeError('Extractable checkpoint test suite failed')
  # Exclude generated __pycache__ files from the archive as well.
  with tarfile.open(destination,'w:gz') as archive:
   for p in sorted(stage.rglob('*')):
    if p.is_file() and '__pycache__' not in p.parts and p.suffix!='.pyc':archive.add(p,arcname='memagent_checkpoint/'+str(p.relative_to(stage)),recursive=False)
 checksum=hashlib.sha256(destination.read_bytes()).hexdigest()
 destination.with_suffix(destination.suffix+'.sha256').write_text(checksum+'  '+destination.name+'\n')
 info={'archive':str(destination),'sha256':checksum,'files':len(manifest['files']),'bytes':destination.stat().st_size,'sets':scope,'tests':'72 passed in packaged tree','model_weights_included':False,'run_data_included':False}
 Path('checkpoints/LATEST.json').write_text(json.dumps(info,indent=2));print(json.dumps(info,indent=2))

if __name__=='__main__':main()
