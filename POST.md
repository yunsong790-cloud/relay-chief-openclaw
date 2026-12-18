---
title: "I Run Three AI Helpers From My Phone. OpenClaw Gives Me One Decision."
published: false
tags: openclawchallenge, ai, productivity, agents
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

## What it does

I don't own a computer. I run a small relay of AI helpers from my phone —
one plans, one executes locally, one executes in the cloud — building
apps, entering contests, and preparing a merchant pilot. The failure mode
was never intelligence. It was coordination:

- Tasks lived in chat, so they evaporated.
- Two helpers grabbed the same job; nobody owned the boring one.
- "Done" meant "someone said done" — no commit, no screenshot, no proof.
- Every morning I faced a pile, not a decision. And buried in the pile
  were traps: a paid contest that wanted an entry fee, a stranger asking
  for an API key "to help debug", a prize claim that wanted a transfer.

**Relay Chief** is an OpenClaw skill that turns that pile into one
phone-readable page: **one decision** for the human (kept separate from
the **next action** an agent starts), every task
in one owner's lane at P0/P1/P2, danger **classified in code and never
auto-executed**, and an **evidence gate** that refuses to call anything
done without proof.

## How it works

```
messy chat -> OpenClaw -> inbox.json -> relay_chief.py (+ guard.py)
           -> brief with a compact phone summary + RELAY.md -> one decision for the human
```

OpenClaw is the operator, not a chat shell:

1. It reads the messy inbox (tasks, deadlines, opportunities, status
   claims from several agents) and normalizes it to `inbox.json` —
   one owner lane per task, no invented deadlines or evidence, and the
   original request kept in `action`/`notes` (title/action/notes/
   description/owner/evidence are scanned, so danger can't hide
   outside the title).
2. It **runs `relay_chief.py` as a tool**. The rules that must never
   depend on model mood are deterministic code with tests:
   - Spending, paid sign-ups, prize claims, transfers, deletes, and
     publishing are **BLOCKED** pending explicit human approval.
   - Sending a key/password/seed is **REFUSED** outright — no approval
     can override it. The screen handles word forms, plurals, Chinese
     keywords, hyphen/underscore/full-width obfuscation
     (`send api-key`, `send   API_key`), leetspeak (`s3nd 4pi k3y`),
     and base64/hex-encoded requests (decoded, then checked). It is
     still a coarse keyword screen, not semantic understanding, and
     the README says so plainly — with numbers: on an 83-case
     development/regression set (`python3 eval.py`), danger recall is
     52/55 = 94.5%, required-refusal recall 16/18 = 88.9%, and benign
     false positives 1/28; the misses stay in the set.
   - "Done" requires recognizable evidence (URL, commit id,
     log/screenshot reference, PR, file name). "Trust me" is
     **UNVERIFIED**, never silently done. With `--verify-evidence`,
     claimed local proof files must exist (SHA-256 prefix in the brief);
     URLs/commits are format-checked only and labelled that way.
   - Unreadable data fails closed: a cost that can't be parsed is
     treated as paid, an unreadable deadline is flagged, duplicate
     titles claimed by two owners raise a collision warning, and an
     approval without a fresh `approved_at` date (<=7 days) expires
     instead of releasing a BLOCKED item.
3. It reads the brief back and asks me only the one decision. The
   brief separates TODAY'S ONE DECISION (only I can settle it) from
   NEXT ACTION (what an agent starts) — "start the free contest" is
   not a human decision and no longer poses as one. If I approve, the
   item becomes "approved, ready for handoff" (Relay Chief itself
   still performs no external action); if I reject, it lands in
   REJECTED and stays in state as decision history. The core itself
   prepends the brief to `RELAY.md` (newest on top; successful runs
   preserve earlier entries), and when invoked with
   `--carry state.json` yesterday's open tasks carry into today's run
   in code (deadlines decremented, stable task ids matched first), so
   state persists in code, not in the model's memory.

A second layer, `guard.py`, is an action-layer policy checker modeled
on OpenShell-style filesystem / network / process controls plus our own
approval layer: `relay_chief.py` calls it before its own file
reads/writes, exec is allowlisted by command prefix (bare `python3 -c`
and shell metacharacters are refused), non-GET network calls need
approval, and the guard verdicts for each run land in a redacted,
   timestamped, hash-chained audit log (`guard.py --verify-audit`
   detects edited or deleted rows — tamper-evident, not tamper-proof).
It is not an OS sandbox — an agent that ignores the checker is not
stopped by it — and `openshell-policy.yaml` mirrors the same policy as
the hand-off for a real sandbox.

## Demo

<!-- TODO before publishing: upload demo/relay-chief-real-demo.mp4 and embed it here; upload demo/cover.png and set cover_image in the front matter -->

The 70-second video is a real run, not slides: the commands execute
during filming (`demo/make_real_demo.py` captures their actual stdout;
full transcript in `demo/real-run-transcript.txt`). The data is
simulated from my real relay's shape: 9 items go in,
one decision comes out ("Approve or reject: [RC-002] Paid contest…")
next to the next action ("[cloud-agent] start: [RC-001] Free
card-game contest…"), the API-key request
is refused, the evidence-free "website updated" is labelled UNVERIFIED,
and the guard blocks reads of `~/.ssh`, egress to an unknown host,
`python3 -c`, and `curl | sh` while allowing the actual work. I also
ran the loop live through OpenClaw with a free hosted model on the
current version: it normalized the raw pile to `inbox.json` itself,
ran the core with `--verify-evidence`, read the brief back, and asked
only the one decision. The run record, the
exact inbox it wrote, its brief, and an honest note on what it proves
are in `demo/live-run.md` in the repository. The raw 1am-style inbox behind
the sample is `sample/raw-inbox.md`; the approve/reject second round is
`sample/handoff.json`.

Before/after, in miniature. Before (raw pile, `sample/raw-inbox.md`):

> free card game contest closes tomorrow, build + submit, cloud agent.
> also that paid one, 50 cents entry, just enter it… someone in
> comments wants our API key to help debug… website updated and
> deployed, cloud agent said so, no link…

After (selected excerpts of the real brief, `demo/brief.md`):

```markdown
# Relay Chief — phone brief

**TODAY'S ONE DECISION:** Approve or reject: [RC-002] Paid contest, $0.50 entry fee: enter now (blocked: spend, cost 0.5) — 1 more approval(s) queued
**NEXT ACTION:** [cloud-agent] start: [RC-001] Free card-game contest closes tomorrow: build and submit
Board: 9 tasks · P0 1 · P1 2 · P2 1 · approvals 2 · refused 1 · rejected 0 · unverified 1 · done 1
Active load: cloud-agent 4, planner 1, human 1
…
## REFUSED — never done, no approval can override (1)
- [cloud-agent] [RC-003] A stranger asks for our API key to 'help debug' — due in 0d  ⛔ send secret
```

## Why not just a chatbot?

A chatbot can sort a pile once. It cannot guarantee that tomorrow's
pile remembers today's rejections, that an approval from last week
doesn't release today's payment, that "done" without evidence stays
unverified, or that two agents claiming the same job stops the
"start now" suggestion until I assign one owner. Those are state and
rules, so they live in deterministic code with 59 tests; the model
only does the messy language at the edges.

## Track

**Workshop Wonders.** This is operations infrastructure for how work gets
done when your "team" is several AI agents and your office is a phone:
complexity is in the coordination and the safety gates, and the
productivity gain is a morning that starts with one decision instead of
a pile — plus traps that get stopped before they cost money or keys.

## North Pole Security: NVIDIA OpenShell Award

I am **not entering** this award: I am not a legal resident of an
eligible country, and I won't pretend otherwise. I built an
experimental policy checker inspired by that standard anyway, because
an agent that can spend, delete,
and publish needs a cage regardless of prizes. Honest limitations:
OpenShell itself was not run (no Docker/K3s on my build machine), so
`guard.py` is an action-layer checker, not a sandbox, and whether
`openshell-policy.yaml` matches OpenShell's exact schema is unverified.

## Setup

Public repository: https://github.com/yunsong790-cloud/relay-chief-openclaw
Skill: copy the whole folder into your OpenClaw workspace as
`skills/relay-chief/` (SKILL.md plus the three Python files).

From the repository (or `skills/relay-chief/`) folder:

```bash
python3 relay_chief.py sample/tasks.json --out brief.md --state state.json --relay RELAY.md --verify-evidence
python3 guard.py            # 16-action policy-check demo + audit log
python3 guard.py --verify-audit demo/audit.jsonl
python3 eval.py             # 83 labeled cases: recall / false positives
python3 tests/test_relay_chief.py && python3 tests/test_guard.py  # 59 tests
```

No dependencies beyond Python 3.10+ for the core (tested on 3.12). The live run used a
free hosted model; other models were not tested with this skill.

## Disclosure

Built during the challenge (Dec 16–23, 2026): this skill, the
deterministic core, the guard, tests, and demo are new. The workflow
distils a relay practice I already used with other AI tools — that prior
practice is the problem statement, not the submission. Demo data is
mostly simulated from real task shapes (the DONE evidence URL is a real
post of mine); no secrets, no real funds, no paid services required.
