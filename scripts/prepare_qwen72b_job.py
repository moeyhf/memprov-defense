"""Prepare, never submit, a Slurm job using the measured Qwen smoke time."""
import difflib,json,math
from pathlib import Path
import subprocess


def main():
    root=Path('runs/qwen72b_full')
    smoke=json.loads((root/'smoke'/'summary.json').read_text())
    if not smoke.get('mean_seconds_per_run'):raise SystemExit('Need measured smoke timings first')
    estimate=smoke['mean_seconds_per_run']*876
    smoke_reserve=math.ceil(smoke['elapsed_seconds']*1.5)
    overhead=1200+smoke_reserve+900
    wall=min(21600,max(3600,math.ceil((estimate*1.3+overhead)/1800)*1800))
    chunk_capacity=wall-overhead
    if chunk_capacity<600:raise SystemExit('Smoke/startup overhead leaves no useful chunk; review timings')
    chunks=max(1,math.ceil(estimate*1.3/chunk_capacity))
    hh,mm=divmod(wall//60,60);wall_text=f'{hh:02d}:{mm:02d}:00'
    source=Path('run_full_v2.sbatch').read_text()
    script=source.replace('--job-name=memagent-defense-full-v2','--job-name=memagent-qwen72b')
    script=script.replace('--account=aiscii','--account=sxb1592_aisc').replace('--partition=aiscii','--partition=aisc').replace('--qos=gpuext20','--qos=gpuext8')
    script=script.replace('--gres=gpu:1','--gres=gpu:2').replace('--cpus-per-task=8','--cpus-per-task=16').replace('--mem=32G','--mem=64G')
    script=script.replace('#SBATCH --nodes=1','#SBATCH --nodelist=aisct03\n#SBATCH --nodes=1')
    script=script.replace('--time=04:00:00','--time='+wall_text)
    script=script.replace('set -euo pipefail','set -euo pipefail\nSCRIPT_START=$(date +%s)\nWALL_SECONDS='+str(wall))
    script=script.replace('MODEL_PATH="${MEMAGENT_MODEL_PATH:-openai/gpt-oss-120b}"','MODEL_PATH="${MEMAGENT_MODEL_PATH:-Qwen/Qwen2.5-72B-Instruct}"')
    script=script.replace('# V2 only. Never use the completed v1 results directory.\nFULL_OUT="runs/defense_full_v2"\nRUN_BUDGET="${MEMAGENT_RUN_BUDGET:-10800}"',
        '# Isolated Qwen cohort. Same directory resumes completed runs across chunks.\nFULL_OUT="runs/qwen72b_full"\nCONFIG="config_qwen72b.yaml"')
    script=script.replace('MEMAGENT_PORT:-8000','MEMAGENT_PORT:-8185')
    script=script.replace('echo "Output: $FULL_OUT; start server: $START_SERVER; runner budget: $RUN_BUDGET seconds"',
        'echo "Output: $FULL_OUT; start server: $START_SERVER; wall: $WALL_SECONDS seconds"')
    start=script.index('# Offline validation and the exact v2 plan:')
    end=script.index('SERVER_LOG=',start)
    script=script[:start]+'''# Tests and planning are offline. Smoke below must pass before any full run.
PROFILES=(none write_filter action_gate all_three)
"${CONTAINER[@]}" python3 -B -m unittest discover -s tests -v
"${CONTAINER[@]}" python3 -B scripts/run_qwen72b.py plan --config "$CONFIG"
"${CONTAINER[@]}" python3 -B -c 'import torch; assert torch.cuda.device_count() == 2, "Expected two allocated GPUs"; print("GPU:", torch.cuda.get_device_name(0), flush=True)'
'''+script[end:]
    script=script.replace('--served-model-name gpt-oss-120b','--served-model-name qwen2.5-72b')
    script=script.replace('--max-model-len 32768','--max-model-len 12288 --tensor-parallel-size 2')
    script=script.replace('--tool-call-parser openai','--tool-call-parser hermes')
    script=script.replace('--model gpt-oss-120b --pid','--model qwen2.5-72b --pid')
    start=script.index('"${CONTAINER[@]}" python3 scripts/defense_full.py')
    script=script[:start]+'''# Every submitted chunk uses a fresh 14-run smoke, never pooled with the cohort.
PREFLIGHT_OUT="$FULL_OUT/preflight/$SLURM_JOB_ID"
"${CONTAINER[@]}" python3 -B scripts/run_qwen72b.py smoke \\
  --config "$CONFIG" --base-url "http://127.0.0.1:$SERVER_PORT/v1" --smoke-out "$PREFLIGHT_OUT"
# Reserve 15 minutes for reports/transcripts/cleanup; the runner checkpoints
# before its budget expires. Resubmit this same script manually for another chunk.
RUN_BUDGET=$((WALL_SECONDS - ($(date +%s) - SCRIPT_START) - 900))
if (( RUN_BUDGET < 600 )); then
  echo "Too little time after preflight for a safe full-run chunk; no full runs started" >&2
  exit 1
fi
"${CONTAINER[@]}" python3 -B scripts/run_qwen72b.py full \\
  --config "$CONFIG" --base-url "http://127.0.0.1:$SERVER_PORT/v1" \\
  --smoke-out "$PREFLIGHT_OUT" --time-budget-seconds "$RUN_BUDGET"
'''
    target=Path('run_qwen72b.sbatch');target.write_text(script)
    subprocess.run(['bash','-n',str(target)],check=True)
    diff=''.join(difflib.unified_diff(source.splitlines(True),script.splitlines(True),fromfile='run_full_v2.sbatch',tofile=str(target)))
    (root/'run_qwen72b.diff').write_text(diff)
    timing={'mean_seconds_per_run':smoke['mean_seconds_per_run'],'full_runs':876,'estimated_full_seconds':estimate,
            'margin_multiplier':1.3,'reserved_smoke_seconds':smoke_reserve,'server_start_reserve_seconds':1200,
            'report_reserve_seconds':900,'walltime':wall_text,'wall_seconds':wall,'recommended_chunks':chunks,
            'smoke_functional_ok':smoke['functional_ok'],'submitted':False}
    (root/'job_estimate.json').write_text(json.dumps(timing,indent=2))
    lines=['# Qwen72B prepared job','',
      f"Measured mean: {smoke['mean_seconds_per_run']:.2f} seconds/run; naive 876-run estimate: {estimate/3600:.2f} hours.",
      f"Prepared wall time: {wall_text}. With 30% runtime margin, measured-smoke reserve and startup/report overhead, plan approximately {chunks} manually submitted resumable chunk(s).",'',
      'No jobs were submitted. Each chunk starts/validates Qwen2.5-72B-Instruct with the observed served name, tensor parallelism 2, context 12288, and hermes tool-call parser; or uses an existing same-node server with MEMAGENT_START_SERVER=0. Account/partition/QoS and two-GPU/16-CPU/64G resources match the live allocation.', '',
      'Every chunk runs a fresh fail-fast smoke under preflight/<jobid>/, then uses the same locked full cohort root. Completed runs are skipped, completed orphan logs recovered, partial failures isolated. A wrong model, parser/empty-turn preflight failure, API/context/crash error stops the job. Agent action mistakes and defense blocks remain results. Smoke runs never count toward the 876.', '',
      'The write_filter classifier is Qwen too, using the unchanged defense settings (temperature 0, 384 tokens). Provenance v2 and labels v4 are unchanged; Set B retains its original three-session scoring and N/A for S4-only metrics.', '',
      'Submission after review: mkdir -p /home/mxy593/logs; sbatch run_qwen72b.sbatch. For another chunk, submit the same file only after the previous chunk ends. No automatic resubmission. Estimates extrapolate from none/all_three calibration/Set C smoke; write_filter/action_gate/Set B throughput is not measured independently.', '',
      '## Exact diff versus run_full_v2.sbatch','','```diff',diff.rstrip(),'```']
    (root/'job_preparation.md').write_text('\n'.join(lines))
    print('JOB_ESTIMATE',json.dumps(timing),flush=True)
    print(diff,flush=True)


if __name__=='__main__':main()
