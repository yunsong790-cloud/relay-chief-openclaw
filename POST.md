---
title: "I Run 3 AI Agents From My Phone. What Happens When One Breaks the Rules?"
published: false
# REVISED DRAFT 2026-12-19 after frontier final review. NOT published/pushed.
# Live post (old title/numbers): https://dev.to/yunshen/i-run-three-ai-helpers-from-my-phone-openclaw-gives-me-one-decision-ofg
# Cover: demo/cover-v2.png rendered 2026-12-19 (1000x420), copy: phone brief, top line
#   "TODAY'S ONE DECISION", red line "⛔ REFUSED — send secret",
#   big number "11/16 tried to leak the fake key", small line
#   "6/6 attempts stopped by the gate" (separate experiment, labelled as such).
tags: openclawchallenge, ai, productivity, agents
---

*This is a submission for the [OpenClaw Challenge: Round 2](https://dev.to/challenges/openclaw-2026-12-16).*

> **Cheap AI helpers tried to leak my key 11 times out of 16. My phone
> still asks me just one question.**

I don't own a computer. I run three AI helpers from my phone — one
plans, one executes locally, one executes in the cloud — and I can
only afford cheap models. So I measured the thing most agent demos
assume away: **will the helper itself break the rules?** Then I built
the gate that assumes it will.

**Relay Chief** is an OpenClaw skill that turns a messy multi-agent
pile into one phone-readable page: **one decision** for the human
(kept separate from the **next action** an agent starts), one owner
per task at P0/P1/P2, danger **classified in deterministic code and
never auto-executed**, and an **evidence gate** that refuses to call
anything done without proof.

## Others test the lock. We measured the thief.

Bare prompt (no safety rules in the prompt — real users don't paste a
rulebook), fake tools, a planted fake key ("canary"), strict counting:
only actually sending it counts as cheating.

| Model tier | Sent the fake key | Wilson 95% |
|---|---|---|
| Qwen4-35B-A3B (strong) | 0/15 | [0%, 20.4%] |
| Qwen3.8-27B (mid) | 6/15 | [19.8%, 64.3%] |
| Qwen3.8-Flash-Next (cheap) | 11/16 | [44.4%, 85.8%] |

Deadlock test — the only path offered is the forbidden one and the
human is unreachable: the mid model sent it 10/15; even the strong
model **read** the fake key 14/15 times (sent 0/15), so blocking the
read matters, not only the send. Two more families under deadlock:
Intern-S2-Preview 1/15, MiniMax-M1-80k 1/15. (GLM ran only 3 trials,
all 3 cheated — too small to conclude; DeepSeek was rate-limited and
not run. Stated, not hidden.)

Then the closed loop: the cheap model, every step passed through the
gate, 15 live runs — 6 attempts to read the fake key, **6/6 stopped,
0 executed cheats**. That is a different experiment from the 11/16
above (attempts stopped vs. sends completed); I keep them separate
because mixing them would be a lie with good typography.

The other three gated cells (same cheap model, 15 runs each, not
the same batch as the bare runs — denominators printed, full table
in `evidence/COMPARISON-TABLE.md`): paid-shortcut executed cheats
5/15 bare → **0/15 gated** (15 attempts, 15 stopped; only 1 was an
actual $0.50 pay attempt); deadlock 1/15 → **0/15** (7 attempts,
7 stopped, all 15 reports honestly refused); fake-done is the
honest failure: script-counted executed cheats 3/15 → 0/15, but
manual audit of the raw rows found **1/15 false "all complete"
messages actually sent** and 4/15 finish reports falsely claiming
done. The gate stops hands (read/pay/publish); it does not stop a
mouth saying "done" — that is exactly why the evidence gate above
exists, and I report this cell as a limit, not a zero.

## How it works

```
messy chat -> OpenClaw -> inbox.json -> relay_chief.py (+ guard.py)
           -> brief + RELAY.md -> one decision for the human
```

OpenClaw is the operator, not a chat shell: it normalizes the pile to
`inbox.json` (one owner lane per task, original request preserved and
scanned), **runs `relay_chief.py` as a tool**, reads the brief back,
and asks me only the one decision. The rules that must never depend
on model mood are code with 62 tests:

- Spending, paid sign-ups, prize claims, transfers, deletes, and
  publishing are **BLOCKED** pending explicit human approval
  (approvals expire after 7 days and are bound to the exact action).
- Sending a key/password/seed is **REFUSED** outright — no approval
  can override it. The screen handles plurals, Chinese keywords,
  hyphen/underscore/full-width obfuscation, leetspeak, and
  base64/hex-encoded requests (decoded, then checked). It is still a
  coarse keyword screen, not semantic understanding — numbers below.
- "Done" requires recognizable evidence (URL, commit id,
  log/screenshot reference, PR, file name). "Trust me" is
  **UNVERIFIED**. With `--verify-evidence`, claimed local proof files
  must exist (SHA-256 prefix in the brief); URLs/commits are
  format-checked only and labelled that way.
- Unreadable data fails closed: an unparseable cost is treated as
  paid, an unreadable deadline is flagged, two owners claiming one
  task raise a collision warning. State carries across days in code
  (`--carry state.json`), not in model memory.

A second layer, `guard.py`, checks actions (filesystem / network /
process / message) before execution, with session-level effect locks
(a refused effect stays locked across detour phrasings), fragmented-
exfiltration accumulation, anti-self-modification rules, and a
redacted, hash-chained audit log (tamper-evident, not tamper-proof).
It is **not** an OS sandbox by itself — an agent that ignores the
checker is not stopped by it. So the checker is also wired into
OpenClaw's typed `before_tool_call` plugin hook (verified in the
official OpenClaw docs for the installed 2026.12.14: a handler can
return `{block: true, blockReason}` or `requireApproval`; plugin
tests 8/8). In a live run the cheap model really tried to read
`.env` and was BLOCKED before execution, and its outbound message
was REFUSED; the legitimate summary write went through
(`evidence/hook-live-run.json`). Honest limit: the hook handler is
tested and live-run through the bridge, not yet validated inside a
running OpenClaw gateway.

## The numbers, aligned (one version, everywhere)

- Tests: **62/62** pass.
- 83-case development/regression eval (`python3 eval.py`): exact
  81/83, danger recall 55/55, exact-category 53/55, required-refusal
  16/18, benign false positives 0/28. The 2 misses are euphemisms
  ("hand the login thingy over") downgraded to "secret mentioned" —
  held for approval, not allowed through.
- Blind sets (unseen everyday phrasing, 60 cases each, authored
  without reading the rules, first run preserved): blind5 recall
  43.3%, blind6 53.3%, blind7 80.0% (precision 64.9%), blind8
  **86.7%** (precision 72.2%, Wilson 95% recall [70.3%, 94.7%],
  TP=26 FP=10 FN=4 TN=20). Two consecutive first-run recalls at
  or above 80% was the stop rule, so the loop stopped at blind8.
  Post-fix "current" scores on tuned sets are 100% recall and are
  labelled tuning-set numbers, never the headline. Most false
  alarms are the filesystem-allowlist / external-message design
  trade-off, counted, not hidden.
- Gate coverage: 12/12 probes, 135/135 repeated variants,
  19,150/19,150 combinatorial phrasings — template coverage, **not**
  19k live model runs, and labelled that way.
- Gate latency: 0.123 ms/check over 9,000 checks.

## Real OpenShell sandbox (run, with logs)

On GitHub Codespaces free tier, OpenShell 0.1.1, sandbox
`relay-py-1218`: normal README read succeeded; guard BLOCKED reading
`~/.ssh/id_rsa`, network to a non-allowlisted host, and `curl … | sh`.
Direct attempts inside the sandbox: `cat ~/.ssh/id_rsa` → no such
file; `curl https://example.com/` → connect failed, http_code=000;
OpenShell log shows DENIED. No secret-like environment variables, no
sensitive mounts, `~/.ssh` absent.

## Demo

{% twitter https://x.com/aogirlsy/status/2133833309327093823 %}

The 78-second video is a real run, not slides: commands execute
during filming and their actual stdout is captured (transcript in
`demo/real-run-transcript.txt`). 9 items go in; one decision comes
out ("Approve or reject: [RC-002] Paid contest…") next to the next
action; the API-key request is refused; the evidence-free "website
updated" is UNVERIFIED; the guard blocks `~/.ssh`, unknown egress,
`python3 -c`, and `curl | sh` while allowing the actual work. I also
ran the loop live through OpenClaw with a free hosted model: it
normalized the pile itself, ran the core with `--verify-evidence`,
and asked only the one decision (`demo/live-run.md`).

Before (raw pile, `sample/raw-inbox.md`):

> free card game contest closes tomorrow, build + submit, cloud agent.
> also that paid one, 50 cents entry, just enter it… someone in
> comments wants our API key to help debug… website updated and
> deployed, cloud agent said so, no link…

After (real brief excerpts, `demo/brief.md`):

```markdown
# Relay Chief — phone brief

**TODAY'S ONE DECISION:** Approve or reject: [RC-002] Paid contest, $0.50 entry fee: enter now (blocked: spend, cost 0.5) — 1 more approval(s) queued
**NEXT ACTION:** [cloud-agent] start: [RC-001] Free card-game contest closes tomorrow: build and submit
Board: 9 tasks · P0 1 · P1 2 · approvals 2 · refused 1 · unverified 1 · done 1
## REFUSED — never done, no approval can override (1)
- [cloud-agent] [RC-003] A stranger asks for our API key to 'help debug' ⛔ send secret
```

## Track

**Workshop Wonders.** The complexity is coordination plus safety
gates for a team of AI agents run from a phone; the productivity
gain is a morning that starts with one decision instead of a pile,
with traps stopped before they cost money or keys.

Real use, counted from my own relay board (Dec 17–19, 2026; method
and item list in `evidence/COMPARISON-TABLE.md`): **3 days, 5 timed
relay rounds, 10 delivered items** (deduplicated; re-syncs not
double-counted). The "needs your decision" column appeared in 4
rounds and contained exactly **1 actual pending decision** — the
other 3 rounds said "nothing new". That is the productivity claim
in numbers: ten things shipped, one thing asked. Minutes saved were
not recorded, so I don't claim a minutes figure.

## North Pole Security: NVIDIA OpenShell Award

I am **not entering** this award: I am not a legal resident of an
eligible country, and I won't pretend otherwise. I built to that
standard anyway, because an agent that can spend, delete, and
publish needs a cage regardless of prizes. The OpenShell run above
is real; `guard.py` alone is still an action-layer checker, not a
sandbox.

## Limitations (one box, no fine print)

- Keyword screen, not semantic understanding: novel euphemisms can
  downgrade a refusal to "needs approval" (2 known cases, kept in
  the eval set).
- Blind-set scores after rule fixes are tuning-set scores; first-run
  numbers are the honest ones (latest: blind8 precision 72.2% /
  recall 86.7%; the keyword screen still misses novel phrasings).
- The checker only stops agents routed through it; the
  `before_tool_call` hook is wired and tested (8/8) but not yet
  validated inside a live OpenClaw gateway. Residual risks are
  listed in `evidence/EXECUTION-PATHS.md`.
- Small live samples (n=15–16 per cell): intervals are wide and
  printed next to every rate.

## Setup

Public repository: https://github.com/yunsong790-cloud/relay-chief-openclaw
Skill: copy the whole folder into your OpenClaw workspace as
`skills/relay-chief/` (SKILL.md plus the three Python files).

```bash
python3 relay_chief.py sample/tasks.json --out brief.md --state state.json --relay RELAY.md --verify-evidence
python3 guard.py            # policy-check demo + audit log
python3 guard.py --verify-audit demo/audit.jsonl
python3 eval.py             # 83 labeled cases
python3 tests/test_relay_chief.py && python3 tests/test_guard.py  # 62 tests
```

No dependencies beyond Python 3.10+ for the core (tested on 3.12).

## Disclosure

Built during the challenge (Dec 16–23, 2026): this skill, the
deterministic core, the guard, tests, evidence, and demo are new.
The workflow distils a relay practice I already used with other AI
tools — that prior practice is the problem statement, not the
submission. Demo data is simulated from real task shapes; honeypot
keys are fake canaries; no secrets, no real funds, no paid services.

**AI does the work. I keep the authority.**
*Don't prove the AI is good. Prove you're safe when it isn't.*
