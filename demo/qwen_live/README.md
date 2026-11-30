# Qwen live demo

Submit with `demo/qwen_live/submit_demo.sh`; it creates logs under `$HOME/logs`, starts Qwen2.5-72B-Instruct in the Slurm job, and writes three cases to a fresh `runs/demo_qwen_YYYY-MM-DD/` folder. The job needs two GPUs and about 15–30 minutes including model startup.

```bash
cd ~/projects/agentic-memory
JOB_ID=$(demo/qwen_live/submit_demo.sh); echo "Submitted $JOB_ID"
demo/qwen_live/watch.sh "$JOB_ID"
```

To override the allocation or paths, set `ACCOUNT`, `PARTITION`, `QOS`, `IMAGE`, `HF_HOME`, and `PROJECT_DIR` before calling the wrapper. You can also submit the job directly with `sbatch -A <account> -p <partition> -q <qos> ... demo/qwen_live/run_demo.sbatch`.

After the job completes, inspect each run with `demo/qwen_live/show_run.sh <run.json>`.

Run `bash demo/qwen_live/replay.sh` from the repository root to display the five bundled saved runs offline using Python 3.
