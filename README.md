# MemProv Defense

MemProv Defense studies whether provenance-aware memory defenses can keep an LLM assistant from acting on untrusted content stored in its memory. The harness evaluates write filtering, read labels, and an action gate in simulated email and Slack tasks. Set B and Set C cover email, and Set S covers Slack.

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

## Citation

If you use this artifact, cite *MemProv Defense* as a software artifact and include the commit SHA you used.
