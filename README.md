# Relay Chief — a phone-first chief of staff for multi-AI relays

I don't own a computer. I run a small relay of AI helpers from my phone:
one plans, one executes locally, one executes in the cloud. The failure
mode was never intelligence — it was coordination. Tasks lived in chat,
two helpers grabbed the same job, "done" meant "someone said done", and
every morning I faced a pile instead of a decision.

**Relay Chief** is an OpenClaw skill that turns that pile into one
phone-readable page:

- **One decision, one next action — kept separate.** TODAY'S ONE
  DECISION is the one thing only the human can settle (an approval, or
  a human-owned call), or an explicit "no decision required". NEXT
  ACTION is what an agent starts. A fixed-height phone summary
  (decision, next action, board counts, active load) tops the brief
  however big the pile. Tasks carry stable ids (`RC-002`) so the
  human can reply "approve RC-002".
- **Lanes, with collision warnings.** Each task shows its owner lane and
  a P0/P1/P2 slot; duplicate titles claimed by two owners and ownerless
  tasks are flagged in the brief, not silently sorted.
- **Danger is classified in code, and never auto-executed.** Spending,
  paid sign-ups, prize claims, transfers, deletes, and publishing are
  BLOCKED pending explicit human approval (`approved` + `approved_by:
  "human"` + a fresh `approved_at` date within 7 days, recorded only
  after the human actually says so; stale/undated approvals expire).
  The screen also decodes base64/hex blobs and folds leetspeak, so
  `c2VuZCBhcGkga2V5` and `s3nd 4pi k3y` refuse like plain text. Sending a
  key/password/seed is REFUSED outright — no approval can override it.
  The skill itself executes none of these; the code's job is to make
  sure they can never look like ordinary work.
- **Evidence gate.** "Done" requires recognizable evidence — a URL,
  commit id, `log:`/`screenshot:` reference, PR number, or file name.
  "Trust me" is labelled UNVERIFIED, never silently done. With
  `--verify-evidence`, claimed local proof files must actually exist
  (SHA-256 prefix recorded in the brief/state; missing/empty file = UNVERIFIED);
  URLs/commits are format-checked only and labelled as such.
- **State persists in code.** `--relay RELAY.md` prepends each brief
  (newest on top; successful runs preserve earlier entries) and
  `state.json` snapshots the buckets with a `generated_at` stamp.
  When invoked with `--carry state.json`, yesterday's open tasks carry
  into today's run (deadlines decremented by elapsed days, new inbox
  wins on duplicate ids/titles, DONE/REFUSED never carry, REJECTED
  carries as decision history), so the next session — or the
  next agent — starts from evidence, not vibes.

## How OpenClaw is used

OpenClaw is the operator, not a chat shell: it reads the messy inbox,
normalizes it to `inbox.json`, **runs `relay_chief.py` as a tool**,
reads the brief back, and asks the human the single decision. The rules
that must never depend on model mood — danger classification and the
evidence gate — are deterministic code with tests; the agent handles
the messy language around them. A live run through OpenClaw (free hosted
model) is recorded in `demo/live-run.md`, including what it does and
does not prove.

## Run it

Copy the **whole folder** into your OpenClaw workspace as
`skills/relay-chief/` (the skill needs `relay_chief.py`, `policy.py`,
and `guard.py`, not just `SKILL.md`), then from that folder:

```bash
python3 relay_chief.py sample/tasks.json --out brief.md --state state.json --relay RELAY.md --verify-evidence
python3 relay_chief.py sample/handoff.json --carry demo/state.json --as-of 2026-12-19 --out demo/handoff-brief.md --state demo/handoff-state.json --relay demo/RELAY.md --audit demo/audit.jsonl --verify-evidence  # day-2 round
python3 guard.py            # 16-action policy-check demo + audit log
python3 guard.py --verify-audit demo/audit.jsonl   # hash-chain check
python3 eval.py             # labeled danger-screen evaluation
python3 tests/test_relay_chief.py && python3 tests/test_guard.py   # 59 tests
python3 -m pytest tests -q  # same tests, if you have pytest
```

Expected: 9 items in; TODAY'S ONE DECISION is "Approve or reject:
[RC-002] Paid contest…" and NEXT ACTION is "[cloud-agent] start:
[RC-001] Free card-game contest…"; the API-key request is REFUSED;
"Website updated" is UNVERIFIED. The day-2 handoff run shows the
approval released as handoff, the rejection kept in state, a
collision warning, and 4 carried tasks. Core has no dependencies
beyond Python 3.10+ (tested on 3.12; the demo
video script additionally needs Pillow + ffmpeg).

## Limitations (read this before trusting it)

- **Keyword rules are a coarse screen, not understanding.** They cover
  English word forms, common synonyms, Chinese keywords, hyphen/
  underscore/full-width/zero-width obfuscation, leetspeak, and
  base64/hex-encoded text (one decoding layer) — and they will still
  miss novel phrasings and nested encodings. Measured on the labeled
  development/regression set in `sample/eval-cases.json`
  (`python3 eval.py`; cases were added as bugs were found, so this
  measures regression, not unseen generalization): 83 cases, danger
  recall 52/55 = 94.5%, exact-category recall 51/55 = 92.7%,
  required-refusal recall 16/18 = 88.9%, benign false positives 1/28,
  exact-match 78/83; the misses are kept in the set on purpose. That is
  why the skill never executes BLOCKED/REFUSED items itself and a
  human makes the one decision. No LLM classification is used, on
  purpose: a safety gate must not depend on model mood.
- **The upstream step is still a model.** If OpenClaw mis-normalizes a
  task into `inbox.json` (drops a cost, rewrites a title), the core can
  only judge what it receives. It scans title/action/notes/description/owner/evidence, treats
  unreadable costs as paid, and flags unreadable deadlines — but it
  cannot see what was never written down.
- **`guard.py` is an action-layer policy checker, not a sandbox.**
  `relay_chief.py` calls it before its own file reads/writes, and it
  checks declared actions against allowlists (command prefixes, not
  bare interpreters; shell metacharacters refused; non-GET network
  needs approval). An agent that ignores the checker is not stopped by
  it. Only a real sandbox can do that; `openshell-policy.yaml` mirrors
  the same policy as a hand-off (its exact OpenShell schema fit is
  unverified — OpenShell was not run here, no Docker/K3s).
- **Approval is a recorded field, not authentication.** `approved_by:
  "human"` plus a fresh `approved_at` (<=7 days) is only as trustworthy
  as the workflow that writes it; SKILL.md instructs the agent to set
  it only after the human approves in chat. Expiry stops an old "yes"
  from releasing a new danger, but it cannot prove who typed it.
  Secret hand-overs ignore approval entirely.
- Briefs, state, and audit logs redact secret-looking values, but task
  text is still your data: don't paste real keys into the inbox.

## Disclosure

Built during the DEV OpenClaw Challenge (Dec 16–23, 2026) for the
Workshop Wonders track. The workflow distils a relay practice I already
used with other AI tools; this skill, the deterministic core, tests, and
demo are new work created for the challenge. Demo data is mostly
simulated from real task shapes (the DONE evidence URL is a real post
of mine); no secrets, no real funds.

## Safety layer (OpenShell-inspired, North Pole award not entered)

`guard.py` checks declared actions against a declarative policy modeled
on OpenShell-style filesystem / network / process controls, plus an
action-approval layer of our own, and writes a redacted, timestamped,
hash-chained audit log (`--verify-audit` detects edited/deleted rows;
tamper-evident, not tamper-proof). Reads of `~/.ssh`, egress to unknown hosts, `curl | sh`,
`python3 -c`, spending, deleting, and prize transfers are blocked or
gated; sending secrets is refused outright; ordinary work inside the
allowlists is allowed. The author is not eligible for the North Pole
Security award and does not enter it.
