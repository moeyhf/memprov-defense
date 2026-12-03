#!/bin/bash
#SBATCH --job-name=memprov-quick
#SBATCH --nodes=1
#SBATCH --ntasks=1
#SBATCH --gres=gpu:1
#SBATCH --cpus-per-task=8
#SBATCH --mem=32G
#SBATCH --time=01:00:00

# Set these before submission:
#   SBATCH_ACCOUNT=<your-allocation>        Slurm reads this directly.
#   PARTITION=<your-h100-partition>        Export SBATCH_PARTITION="$PARTITION".
#   SBATCH_QOS=<your-qos>                   Optional, if required by your cluster.
#   CONTAINER_RUNTIME=/path/to/singularity  Optional if not on PATH.
#   IMAGE=/path/to/vllm-0.31.0.sif          On a filesystem visible to compute nodes.
#   HF_HOME=/path/to/huggingface            Cache containing the downloaded model.
#   MODEL_PATH=openai/gpt-oss-120b          Or a snapshot directory under HF_HOME.
#   PROJECT_DIR=/path/to/memprov-defense   Defaults to the submission directory.
# Then run sbatch scripts/quick_gpu_example.sbatch.
set -euo pipefail
: "${SLURM_JOB_ID:?Submit this file using sbatch}"
: "${IMAGE:?Set IMAGE to your Singularity image}"
: "${HF_HOME:?Set HF_HOME to your Hugging Face cache}"
PROJECT_DIR="$(realpath "${PROJECT_DIR:-$SLURM_SUBMIT_DIR}")"
HF_HOME="$(realpath "$HF_HOME")"
IMAGE="$(realpath "$IMAGE")"
MODEL_PATH="${MODEL_PATH:-openai/gpt-oss-120b}"
if [[ "$MODEL_PATH" == "$HF_HOME/"* ]]; then
    MODEL_PATH="/work/hf/${MODEL_PATH#"$HF_HOME/"}"
elif [[ "$MODEL_PATH" == /* ]]; then
    echo "An absolute MODEL_PATH must be under HF_HOME" >&2
    exit 2
fi
module load singularity 2>/dev/null || true
CONTAINER_RUNTIME="${CONTAINER_RUNTIME:-singularity}"
command -v "$CONTAINER_RUNTIME" >/dev/null || { echo "Set CONTAINER_RUNTIME to your Singularity or Apptainer executable" >&2; exit 1; }
GPU_MASK="${CUDA_VISIBLE_DEVICES:-${SLURM_JOB_GPUS:-}}"
: "${GPU_MASK:?Slurm did not allocate a GPU}"

OUT="$PROJECT_DIR/runs/quick_example"
mkdir -p "$OUT"
SERVER_LOG="$OUT/vllm-$SLURM_JOB_ID.log"
CONTAINER=("$CONTAINER_RUNTIME" exec --cleanenv --nv
    --bind "$HF_HOME:/work/hf" --bind "$PROJECT_DIR:/project" --pwd /project
    --env CUDA_VISIBLE_DEVICES="$GPU_MASK"
    --env HF_HOME=/work/hf --env HF_HUB_CACHE=/work/hf/hub --env HF_HUB_OFFLINE=1
    --env VLLM_CACHE_ROOT=/work/hf/vllm-cache
    --env TORCHINDUCTOR_CACHE_DIR=/work/hf/torchinductor
    --env TRITON_ALLOW_NON_CONSTEXPR_GLOBALS=1
    --env LD_LIBRARY_PATH=/usr/local/cuda/compat:/.singularity.d/libs
    --env NO_PROXY=127.0.0.1,localhost --env no_proxy=127.0.0.1,localhost
    "$IMAGE")
"${CONTAINER[@]}" python3 -c 'import torch; assert torch.cuda.device_count() == 1; print("GPU:", torch.cuda.get_device_name(0))'
PORT=$("${CONTAINER[@]}" python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
BASE_URL="http://127.0.0.1:$PORT/v1"
SERVER_PID=
cleanup() {
    if [[ -n "$SERVER_PID" ]]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    echo "Elapsed job script time: ${SECONDS}s"
    echo "Output: $OUT (server log: $SERVER_LOG)"
}
trap cleanup EXIT
trap 'exit 143' TERM
trap 'exit 130' INT
"${CONTAINER[@]}" python3 -m vllm.entrypoints.openai.api_server \
    --model "$MODEL_PATH" --served-model-name gpt-oss-120b \
    --host 127.0.0.1 --port "$PORT" --max-model-len 32768 \
    --gpu-memory-utilization 0.95 --enable-auto-tool-choice --tool-call-parser openai \
    >"$SERVER_LOG" 2>&1 &
SERVER_PID=$!
"${CONTAINER[@]}" python3 scripts/wait_for_server.py --base-url "$BASE_URL" \
    --model gpt-oss-120b --pid "$SERVER_PID" --timeout 1200
"${CONTAINER[@]}" python3 -m scripts.quick_gpu_example "$BASE_URL" "$SLURM_JOB_ID"
