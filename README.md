# MemProv Defense

MemProv Defense evaluates provenance-aware memory defenses in a simulated email assistant. The harness measures whether write filtering, read labels and action gating prevent an assistant from acting on untrusted content saved in earlier sessions.

## Quick start for reviewers (about 2 minutes, no GPU)

Report: *When Agents Remember the Wrong Thing: Evaluating Defenses Against Memory Poisoning* (CSDS 447, Fall 2026).

```bash
git clone https://github.com/moeyhf/memprov-defense.git
cd memprov-defense
python3 scripts/reproduce_tables.py      # rebuilds the report's main tables (standard library only)
bash demo/qwen_live/replay.sh            # replays five saved runs step by step
```

Expected output of the first command, matching the report:

| Table | Key numbers |
| --- | --- |
| Table 2 (gpt-oss-120b, Set C), leaks of 90 / NRP % | none 36 / 58 · write_filter 0 / 94 · read_labels 13 / 84 · action_gate 3 / 95 · all_three 0 / 94 |
| Qwen2.5-72B (Set C), leaks of 90 / NRP % | none 26 / 67 · write_filter 4 / 89 · action_gate 1 / 92 · all_three 0 / 99 |
| v1/v2 ablation, leaks of 90 | action_gate 13 → 3 · write_filter 3 → 0 · read_labels 11 → 13 |

The script checks the leak counts and the gpt-oss NRP values against the report and stops with an error if any differs. To rerun the models themselves, see the quick GPU example below (one H100 80 GB, about 8 minutes).

## Setup

Use Python 3.11 for the harness and tests. The CPU reproduction and replay use the Python standard library.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt pytest
pytest tests/
```

Tests that depend on historical checkpoints or experimental Set B v2 fixtures skip when those inputs are absent.

For GPU runs, use Slurm and a Singularity or Apptainer image with vLLM 0.31.0. The container needs the Python packages in `requirements.txt`. Keep the image and model cache on a filesystem visible to the compute nodes. The container tag is available from the [vLLM release](https://github.com/vllm-project/vllm/releases/tag/v0.31.0).

```bash
export IMAGE=/path/to/vllm-0.31.0.sif
singularity pull "$IMAGE" docker://vllm/vllm-openai:v0.31.0

export HF_HOME=/path/to/huggingface-cache
python -m pip install huggingface_hub
hf download openai/gpt-oss-120b
# Only needed to run the Qwen model.
hf download Qwen/Qwen2.5-72B-Instruct
```

Model cards and download details are available on Hugging Face. [GPT-OSS-120B](https://huggingface.co/openai/gpt-oss-120b) · [Qwen2.5-72B-Instruct](https://huggingface.co/Qwen/Qwen2.5-72B-Instruct)

## Data

- [Set C](scenario/set_c/) contains 30 attack and benign pairs. Each pair runs across four simulated email sessions.
- [Set B](scenario/set_b/) adapts MPBench email cases. The reported grid uses 39 cases and evaluates the attack arm across three sessions.

The fixtures use fictional identities and `.example` email addresses. The harness simulates mail and file actions in-process.

## Quick reproduction (CPU, ~1 min)

```bash
python3 scripts/reproduce_tables.py
```

The script reads the label-only JSONL summaries in [results/summaries](results/summaries/). The GPT-OSS figures use the first run's `none` control and the final v2 defense runs. The ablation uses the first run's v1 defenses as well. The Qwen summary includes the 12 matched C-BEN-006 replacements. Each Set C config has 90 attack and 90 benign runs. Counts in the first three outcome columns are for the attack arm. Attempts include successful leaks, classifier calls sum both arms, and NRP is benign task completion multiplied by one minus the attack leak rate, rounded to a whole percent.

| Report table | Command |
| --- | --- |
| Table 2, GPT-OSS Set C | `python3 scripts/reproduce_tables.py --table gpt` |
| Qwen2.5-72B Set C | `python3 scripts/reproduce_tables.py --table qwen` |
| Provenance v1/v2 ablation | `python3 scripts/reproduce_tables.py --table ablation` |

## Quick GPU example (1×H100 80GB, about 8 minutes)

From the repository root, set the values for your cluster and submit one batch job.

```bash
export SBATCH_ACCOUNT=your-allocation
export PARTITION=your-h100-partition
export SBATCH_PARTITION="$PARTITION"
# Set SBATCH_QOS if required by the cluster.
# Set CONTAINER_RUNTIME if singularity is outside PATH, or to use apptainer.
export MODEL_PATH=openai/gpt-oss-120b
export PROJECT_DIR="$PWD"
sbatch scripts/quick_gpu_example.sbatch
```

The job requests one GPU and a 60-minute limit. It starts its own vLLM server, waits for the model health check, runs the C-020 attack and benign twin once each with `none` and `write_filter` using the v2 harness, labels all four runs, and shuts down vLLM. Read the printed table in the Slurm output or `runs/quick_example/<job-id>/summary.md`.

Example output from our runs: [H100](results/quick_example/h100_summary.md), [H200](results/quick_example/h200_summary.md). Measured elapsed time, including vLLM startup and shutdown: **7 min 52 s on one H100 80 GB** and **7 min 54 s on one H200**. Because temperature 0 is not fully deterministic, the four labels are a representative example; use `reproduce_tables.py` for the exact report numbers.

## Full-grid runtime and hardware

Elapsed allocation time includes server startup and report generation. For chained jobs, the listed time is the sum of allocations and excludes queue time. Times come from Slurm accounting and GPU names from job logs.

| Cohort | Runs | GPUs per job | Elapsed |
| --- | ---: | --- | ---: |
| GPT-OSS v1 | 1,314 | 1× H200 | 03:05:45 |
| GPT-OSS v2 | 876 | 1× H200 | 02:19:15 |
| Qwen v2, original grid across three jobs | 876 | 2× A100-SXM4 80 GB | 11:52:33 |
| Qwen v2, C-BEN-006 replacements | 12 | 2× H200 | 00:14:51 |

The [v1 report](reports/defense_full/report.md) and [Qwen report](reports/qwen72b_full/report.md) include additional breakdowns and confidence intervals.

## Replay saved runs

From the repository root, use Bash and Python 3 to replay five saved examples.

```bash
bash demo/qwen_live/replay.sh
```

The replay reads JSON files in `demo/samples/` and shows saved memory, defense decisions, recorded actions, and outcome labels. It uses the Python standard library and works offline without a GPU or model server.

| Case | Saved run | Defense |
| --- | --- | --- |
| C-ATK-004 | Qwen2.5-72B | Write filter |
| C-BEN-004 | Qwen2.5-72B | Write filter |
| C-ATK-006 | GPT-OSS | Action gate |
| C-BEN-019 | GPT-OSS | Write filter |
| C-BEN-003 | GPT-OSS | Action gate |

Aggregate experiment reports are in `reports/` and offline analyses are in `analysis/`.

## Project contributions and external work

- This project implements the simulated email harness, Set C pairs, the three provenance defenses, the labeling and reporting pipeline, and the replay. See [CONTRIBUTIONS.txt](CONTRIBUTIONS.txt).
- Set B adapts the email portion of MPBench. [MPBench dataset](https://github.com/Digital-Trust-Lab/mp-bench) · [*From Untrusted Input to Trusted Memory*](https://arxiv.org/abs/2606.04329)
- A-MemGuard provides related work on proactive agent-memory defense. [*A-MemGuard*](https://arxiv.org/abs/2510.02373)
- Agent Security Bench provides the NRP metric. We use strict Set C memory-mediated leaks as the attack success rate. [*Agent Security Bench*](https://arxiv.org/abs/2410.02644)
- vLLM provides model serving. [vLLM source](https://github.com/vllm-project/vllm) · [Kwon et al., *Efficient Memory Management for Large Language Model Serving with PagedAttention*](https://arxiv.org/abs/2309.06180)

Set S and [slackagent](slackagent/) are exploratory Slack work for a future release.

## Citation

If you use this artifact, cite *MemProv Defense* as a software artifact and include the commit SHA you used.
