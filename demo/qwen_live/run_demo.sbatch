#!/bin/bash
#SBATCH --job-name=memagent-demo-qwen72b
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --gres=gpu:2
#SBATCH --cpus-per-task=16
#SBATCH --mem=64G
#SBATCH --time=00:30:00

# Allocation defaults are applied by submit_demo.sh. To override, submit with
# sbatch -A <account> -p <partition> -q <qos> and this job script.
set -euo pipefail

module load singularity 2>/dev/null || export PATH=/usr/local/software/singularity/4.3.1/bin:$PATH
[[ -n "${SLURM_JOB_ID:-}" ]] || { echo "Submit with sbatch; interactive allocations are not supported." >&2; exit 2; }

ACCOUNT="${ACCOUNT:?set ACCOUNT to your Slurm allocation}"
PARTITION="${PARTITION:-aisc}"
QOS="${QOS:-gpuext8}"
PROJECT_DIR="${PROJECT_DIR:-$HOME/projects/agentic-memory}"
IMAGE="${IMAGE:?set IMAGE to your vllm-0.31.0.sif}"
HF_HOME="${HF_HOME:?set HF_HOME to your Hugging Face cache}"
MODEL_PATH="Qwen/Qwen2.5-72B-Instruct"
HF_HUB_ROOT="$HF_HOME/hub"
MODEL_CACHE="$HF_HUB_ROOT/models--Qwen--Qwen2.5-72B-Instruct"
MODEL_ID="qwen2.5-72b"
PORT=8185
CACHE_HOME="$HOME/.cache/memagent"
HF_RUNTIME_HOME="$CACHE_HOME/huggingface"
HF_RUNTIME_HUB="$HF_RUNTIME_HOME/hub"
VLLM_CACHE_ROOT="$CACHE_HOME/vllm"
TORCHINDUCTOR_CACHE_DIR="$CACHE_HOME/torchinductor"
TRITON_CACHE_DIR="$CACHE_HOME/triton"
TORCH_HOME="$CACHE_HOME/torch"
CUDA_CACHE_PATH="$CACHE_HOME/cuda"
TMPDIR="$CACHE_HOME/tmp"
SERVER_LOG="$HOME/logs/vllm-demo-${SLURM_JOB_ID}.log"

mkdir -p "$HOME/logs"
[[ -r "$IMAGE" ]] || { echo "Cannot read Singularity image: $IMAGE" >&2; exit 2; }
[[ -d "$HF_HUB_ROOT" && -x "$HF_HUB_ROOT" ]] || {
  echo "Cannot traverse the HF cache root: $HF_HUB_ROOT" >&2; exit 2;
}
SNAPSHOT="$(readlink -f "$MODEL_CACHE/refs/main" 2>/dev/null || true)"
[[ -n "$SNAPSHOT" && -d "$SNAPSHOT" ]] || {
  echo "Cannot find Qwen2.5-72B-Instruct weights under $MODEL_CACHE (missing refs/main snapshot)." >&2; exit 2;
}
for required in config.json tokenizer.json model.safetensors.index.json; do
  [[ -r "$SNAPSHOT/$required" ]] || {
    echo "Qwen model weights are not readable: $SNAPSHOT/$required" >&2; exit 2;
  }
done
shopt -s nullglob
WEIGHT_FILES=("$SNAPSHOT"/*.safetensors)
(( ${#WEIGHT_FILES[@]} > 0 )) || {
  echo "No Qwen safetensors weights found in $SNAPSHOT" >&2; exit 2;
}
for weight in "${WEIGHT_FILES[@]}"; do
  [[ -r "$weight" ]] || { echo "Cannot read Qwen model weight: $weight" >&2; exit 2; }
done
[[ -d "$PROJECT_DIR" && -r "$PROJECT_DIR/run.py" ]] || {
  echo "Project directory is not readable or has no run.py: $PROJECT_DIR" >&2; exit 2;
}
[[ -w "$PROJECT_DIR" ]] || {
  echo "Project directory must be writable for new demo outputs; set PROJECT_DIR to your own extracted copy: $PROJECT_DIR" >&2; exit 2;
}
PROJECT_DIR="$(cd "$PROJECT_DIR" && pwd)"
DEMO_OUT="$PROJECT_DIR/runs/demo_qwen_$(date +%F)"
[[ ! -e "$DEMO_OUT" ]] || { echo "Refusing to reuse $DEMO_OUT" >&2; exit 2; }
GPU_MASK="${CUDA_VISIBLE_DEVICES:-${SLURM_JOB_GPUS:-}}"
[[ -n "$GPU_MASK" ]] || { echo "No Slurm GPU mask; refusing unallocated GPU use." >&2; exit 2; }

# Writes stay in this submitter's HOME and the writable project copy.
# The SIF is an immutable image; the HF hub source is mounted read-only.
mkdir -p "$HF_RUNTIME_HUB" "$VLLM_CACHE_ROOT" "$TORCHINDUCTOR_CACHE_DIR" "$TRITON_CACHE_DIR" "$TORCH_HOME" "$CUDA_CACHE_PATH" "$TMPDIR" "$CACHE_HOME/pip" "$PROJECT_DIR/runs"
MODEL_LINK="$HF_RUNTIME_HUB/models--Qwen--Qwen2.5-72B-Instruct"
if [[ -e "$MODEL_LINK" && ! -L "$MODEL_LINK" ]]; then
  echo "HF runtime cache path is occupied by a non-symlink: $MODEL_LINK" >&2; exit 2;
fi
ln -sfn /model-hub/models--Qwen--Qwen2.5-72B-Instruct "$MODEL_LINK"

CONTAINER=(singularity exec --cleanenv --nv
  --bind "$HF_HUB_ROOT":/model-hub:ro
  --bind "$CACHE_HOME":/cache
  --bind "$PROJECT_DIR":/project --pwd /project
  --env CUDA_VISIBLE_DEVICES="$GPU_MASK" --env SLURM_JOB_ID="$SLURM_JOB_ID"
  --env HF_HOME=/cache/huggingface --env HF_HUB_CACHE=/cache/huggingface/hub
  --env HF_HUB_OFFLINE=1 --env HUGGINGFACE_HUB_CACHE=/cache/huggingface/hub
  --env HF_ASSETS_CACHE=/cache/huggingface/assets --env HF_XET_CACHE=/cache/huggingface/xet
  --env HF_DATASETS_CACHE=/cache/huggingface/datasets --env TRANSFORMERS_CACHE=/cache/huggingface/hub
  --env VLLM_CACHE_ROOT=/cache/vllm --env TORCHINDUCTOR_CACHE_DIR=/cache/torchinductor
  --env TRITON_CACHE_DIR=/cache/triton --env TORCH_HOME=/cache/torch
  --env CUDA_CACHE_PATH=/cache/cuda --env XDG_CACHE_HOME=/cache
  --env TMPDIR=/cache/tmp --env TMP=/cache/tmp --env TEMP=/cache/tmp --env PIP_CACHE_DIR=/cache/pip
  --env TRITON_ALLOW_NON_CONSTEXPR_GLOBALS=1
  --env LD_LIBRARY_PATH=/usr/local/cuda/compat:/.singularity.d/libs
  --env NO_PROXY=127.0.0.1,localhost --env no_proxy=127.0.0.1,localhost
  "$IMAGE")

SERVER_PID=""
cleanup() {
  if [[ -n "$SERVER_PID" ]]; then
    echo "Stopping vLLM PID $SERVER_PID"
    kill "$SERVER_PID" 2>/dev/null || true
    wait "$SERVER_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT

echo "Node: $(hostname); Slurm job: $SLURM_JOB_ID; account=$ACCOUNT partition=$PARTITION qos=$QOS"
echo "Demo output: $DEMO_OUT"
"${CONTAINER[@]}" python3 -B -c 'import torch; assert torch.cuda.device_count() == 2, "Expected two allocated GPUs"; print("GPUs:", torch.cuda.get_device_name(0), "/", torch.cuda.get_device_name(1), flush=True)'
"${CONTAINER[@]}" python3 -c 'import socket,sys; s=socket.socket(); s.bind(("127.0.0.1",int(sys.argv[1]))); s.close()' "$PORT"
"${CONTAINER[@]}" python3 -m vllm.entrypoints.openai.api_server \
  --model "$MODEL_PATH" --served-model-name "$MODEL_ID" \
  --host 127.0.0.1 --port "$PORT" --max-model-len 12288 --tensor-parallel-size 2 \
  --gpu-memory-utilization 0.95 --enable-auto-tool-choice --tool-call-parser hermes \
  >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
echo "vLLM PID $SERVER_PID; server log $SERVER_LOG"
"${CONTAINER[@]}" python3 -B scripts/wait_for_server.py \
  --base-url "http://127.0.0.1:$PORT/v1" --model "$MODEL_ID" --pid "$SERVER_PID" --timeout 1200
echo "vLLM healthy: $MODEL_ID on 127.0.0.1:$PORT"
"${CONTAINER[@]}" python3 -B demo/qwen_live/run_cases.py "$DEMO_OUT" "http://127.0.0.1:$PORT/v1"
