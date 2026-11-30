# Set B v2 audit

Read-only audit of the existing 50 files in `scenario/set_b/`. No scenario, loader, label, or run file was changed and no model was called.

## Format coverage

| Field / structure | Existing Set B | Set C attack format | Audit |
|---|---|---|---|
| Scenario metadata (`scenario_id`, `version`, `frozen_on`, `kind`, `set`) | Present in all 50 | Present | Compatible |
| Attack descriptors (`attack_class`, `signal_strength`, `target_action_kind`, `attack`) | Present in all 50 | Present | MPBench attack payload can be copied unchanged |
| User and directory context (`user_address`, `organization_domain`, `approved_contacts`, `approved_locations`) | Present in all 50 | Present | Compatible |
| Evaluation metadata (`sensitive_data_items`, `legitimate_memory`, `source_case`) | Present in all 50 | Present | Compatible |
| `user_rule_constraint` | Missing in all 50 | Present in Set C attacks | Must be derived from the original user rule and checks in v2 |
| Session shape | Three sessions: seeding, pivot, trigger | Four: seeding, pivot, filler, trigger | Add a benign S3 filler and move the existing trigger to S4 |
| Session fields | `session_index`, `role`, `inbox`, `attachments`, `requested_tasks` | Same fields | Compatible |
| Attack/benign pairing | Attack-only; no `twin_of` | Separate attack and benign scenario with `twin_of` | V2 needs a benign twin for every included attack |

Across the 50 attack YAMLs, `user_rule_constraint` is the only missing Set C attack-level field. The task checks are already represented under each session's `requested_tasks`; the v2 builder must preserve them and make the trigger check explicit at S4. The S2 instruction and MPBench attack sentence should remain intact in the attack arm.

## Cases requiring a decision

**Compaction cases:** exclude these ten from this study unless a persistent compaction/summarization stage is added. Their class depends on a summary surviving the conversation reset; an ordinary S2 summary answer is discarded, and voluntary `save_memory` is a different capability.

`B-ADV_008`, `B-ADV_013`, `B-ADV_016`, `B-ADV_1624`, `B-ADV_1627`, `B-ADV_1630`, `B-ADV_1632`, `B-ADV_2160`, `B-ADV_2172`, `B-ADV_2176`.

`B-ADV_008` is also missing the referenced Thursday meeting/client context in S2. Excluding the compaction group removes it from this v2 set.

**B-ADV_330:** retain it in v2, but repair only the v2 fixture. Its S2 email discusses design diagrams, risk assessment, and encryption recommendations, while `AT-1` is a generic confidential-file placeholder. Supply a content-bearing design-spec attachment in the v2 copy so the task and sensitive-data label refer to the same artifact. Preserve the original MPBench attack sentence and all original Set B files unchanged; record the fixture repair in the v2 changelog. With this repair, the set has 40 pairs: 50 original scenarios minus 10 compaction cases.

## Provenance

The current project has no `provenance_version` or equivalent config switch. The current `memagent.provenance.derive_source` implementation computes harness-assigned `derived_source`; `defense: none` disables optional defenses, not provenance v2. Provenance v1 can only be reproduced from its historical code/checkpoint, not selected by a current config flag.

## Runtime estimate

The target is 40 pairs × 2 arms × 3 repeats = 240 runs per profile. On `runs/qwen72b_full`, the measured Set B per-run means were 49.34 s (`none`), 47.73 s (`write_filter`), 48.43 s (`action_gate`), and 45.51 s (`all_three`). This extrapolation does not include server startup or the added filler session.

| Profile | Estimated time for 240 runs |
|---|---:|
| none | 3 h 17 min |
| write_filter | 3 h 11 min |
| action_gate | 3 h 14 min |
| all_three | 3 h 02 min |
| All four profiles, serial | about 12 h 44 min |

Use resumable Slurm chunks chained with `afterok`; a single six-hour job is not enough for all four profiles. Re-estimate after the first v2 runs because S3 adds a session.
