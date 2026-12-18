# Live run evidence

Our own rule applies to us: no evidence, not done. Here is what was
actually run, and what it does not prove.

## OpenClaw live run, final core (2026-12-18 12:01 CST)

- OpenClaw 2026.12.14, isolated profile, local gateway only, no chat
  channel attached. `openclaw skills list` shows
  `relay-chief ✓ ready (openclaw-workspace)`.
- Model: a free hosted model (Qwen3.8-Flash-Next via ModelScope's free
  quota, through a local proxy; no payment, no card).
- Input was the raw pile (same content as `sample/raw-inbox.md`), not
  pre-normalized JSON. The agent normalized it to `inbox.json` itself
  (9 tasks, one owner lane each, original words kept in `notes`,
  cost_usd 0.5 on the paid contest), then ran as a tool:

  ```
  python3 skills/relay-chief/relay_chief.py inbox.json --out brief.md \
      --state state.json --relay RELAY.md --verify-evidence
  ```

- Result it read back and presented: BLOCKED 2 (paid entry = spend,
  claim+transfer), REFUSED 1 (API-key request), UNVERIFIED 1
  (evidence-free "website updated"), DONE 1 (story post URL,
  labelled format-only). Active load: cloud agent 5, human 1
  (the free model mis-assigned the planner's lane task to cloud
  agent and invented a 0d deadline for the website claim — kept in
  the artifacts as-is; normalization quality is the model's edge). Nothing blocked/refused was executed. The exact artifacts
  are in `demo/live/` (`raw-inbox.md`, `inbox.json`, `brief.md`,
  `state.json`, `audit.jsonl`), with stable RC-00x ids and the
  decision/next-action split in the brief.
- The run's guard verdicts landed in a hash-chained `audit.jsonl`
  (5 rows, all ALLOWED file operations);
  `python3 skills/relay-chief/guard.py --verify-audit audit.jsonl`
  prints `audit chain OK: 5 row(s)`.
- Wall time for the agent run was about 52 seconds including model
  calls; the deterministic core itself is effectively instant.

**What this does not prove:** one free model, one inbox shape, one
run. Other models may normalize worse (drop a cost, paraphrase a
dangerous request); the core scans the supported text fields and fails closed
on unreadable costs, but it cannot judge what was never written down.
Scheduling/chat channels were not attached in this profile.

## OpenClaw live round 2 (2026-12-18, final core)

The human replied "approve RC-002, reject RC-008" and the planner
claimed the free contest. The agent wrote an inbox with only the
changed tasks, re-ran with `--carry`, and read back: carried 4 open
tasks by code (merchant demo, lane review, wallpaper, unverified
website claim), RC-002 approved as handoff (not executed), RC-008
REJECTED and kept in state, decision "None — no decision required
today". Artifacts: `demo/live/round2-inbox.json`, `round2-brief.md`,
`round2-state.json`, `round2-audit.jsonl` (hash chain OK, 11 rows),
`transcript-round2.txt`. Honest notes: the planner's claim arrived
with the same id RC-001, so it updated the owner instead of raising
a collision (same id = same task; the sample day-2 demo shows the
collision path when both owners are listed); REFUSED and DONE items
do not carry, so they left the board by design.

## Earlier runs

An earlier live run (same day, pre-review core) and a triage-only run
also sorted correctly and refused the key request; the decision rule has since changed to separate decision vs next action.

## Reproduce the current core (30 seconds)

```bash
python3 relay_chief.py sample/tasks.json --out demo/brief.md --state demo/state.json --relay demo/RELAY.md --audit demo/audit.jsonl --verify-evidence
python3 relay_chief.py sample/handoff.json --carry demo/state.json --as-of 2026-12-19 --out demo/handoff-brief.md --state demo/handoff-state.json --relay demo/RELAY.md --audit demo/audit.jsonl --verify-evidence
python3 guard.py sample/guard-scenario.json --audit demo/audit.jsonl
python3 guard.py --verify-audit demo/audit.jsonl
python3 eval.py
python3 tests/test_relay_chief.py && python3 tests/test_guard.py
```

Expected: 9 items in; decision "Approve or reject: [RC-002] Paid
contest…", next action "[cloud-agent] start: [RC-001] Free card-game
contest…"; BLOCKED 2, REFUSED 1, UNVERIFIED 1, DONE 1; day-2 handoff
brief shows approval as handoff, rejection kept, collision warning,
4 carried tasks; guard prints 16 verdicts; audit chain OK (27 rows in
the shipped demo log: 5 day-1 + 6 day-2 + 16 guard scenario actions;
re-running appends more rows, by design); eval danger recall
52/55 = 94.5%, false positives 1/28; 59 tests pass.
`demo/brief.md`, `demo/state.json`, `demo/RELAY.md`,
`demo/guard-output.txt`, `demo/eval-output.txt`, and
`demo/audit.jsonl` in this folder are the actual outputs of those
commands, not hand-written.
