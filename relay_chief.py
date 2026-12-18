#!/usr/bin/env python3
"""Relay Chief core: deterministic triage for a phone-first multi-agent relay.

OpenClaw (the agent) reads a messy inbox, runs this script as a tool,
then presents the one-page brief. Rules that must never depend on model
mood -- danger classification and the evidence gate -- live here, not in
prose. This script never executes the tasks it triages; BLOCKED items
wait for a human, REFUSED items are never done. Before reading/writing
files it asks guard.check() (action-layer policy, not an OS sandbox).
"""
import argparse
import hashlib
import json
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

from policy import as_bool, as_int, clean_line, danger_reasons as _danger
from policy import normalize, redact

BUCKETS = ("P0", "P1", "P2", "BLOCKED", "REFUSED", "REJECTED",
           "UNVERIFIED", "DONE")


def _all_text(task):
    """Every string field except evidence (scanned separately):
    danger hidden in owner/notes/description/action must not slip
    past because the title looks innocent."""
    parts = []

    def walk(v):
        if isinstance(v, str):
            parts.append(v)
        elif isinstance(v, dict):
            for x in v.values():
                walk(x)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x)

    for key, value in task.items():
        if key != "evidence":
            walk(value)
    # Field separator: a negation in one field must not swallow a
    # request in the next ("never share drafts" + "send api key").
    return " ; ".join(parts)


def danger_reasons(task):
    return _danger(_all_text(task), task.get("cost_usd"))


_EVIDENCE_OK = [
    # URL with a real host (a bare date like 12/18 is not evidence).
    re.compile(r"https?://[\w-]+(?:\.[\w-]+)+(?:/\S*)?"),
    re.compile(r"(?i)\bcommit\s+(?=[0-9a-f]{6,40}\b)"
               r"(?=.*[a-f])(?=.*\d)[0-9a-f]{6,40}\b"),
    re.compile(r"(?i)\b(?:log|screenshot|read-?back)\s*[:=]\s*"
               r"(?!none\b|n/a\b|tbd\b)\S{3,}"),
    re.compile(r"(?i)\bsha256\s*[:=]\s*[0-9a-f]{12,}"),
    re.compile(r"(?i)\bpr\s*#\d+"),
    re.compile(r"(?i)\bexit\s+code\s+0\b"),
    re.compile(r"[\w.-]+\.(?:png|jpe?g|gif|txt|log|md|json|pdf|mp4)\b",
               re.I),
]


_EVIDENCE_FILE = re.compile(
    r"(?i)(?:log|screenshot|read-?back)\s*[:=]\s*(\S+)"
    r"|([\w./-]+\.(?:png|jpe?g|gif|txt|log|md|json|pdf|mp4))\b")
_EVIDENCE_DENY = (".ssh", ".env", "credentials", "private", "id_rsa",
                  ".git/", ".gitconfig", "kubeconfig", "ssh/config",
                  "id_ed25519", ".pem", ".key", "secret")


def check_evidence(evidence, root=None):
    """Classify evidence: (kind, detail).

    kind is "file-verified" (local file exists under root, SHA-256
    prefix recorded), "file-missing" (claims a local file that is not
    there / empty / denied), "format-only" (URL/commit/PR/exit-code:
    recognizable shape, not fetched), or "invalid". File paths must
    stay under root and off the deny list before AND after symlink
    resolution. A file reference next to a URL is still checked; a
    filename inside the URL itself is not treated as a local file."""
    if not is_valid_evidence(evidence):
        return "invalid", "no recognized evidence attached"
    s = str(evidence).strip()
    url_spans = [m.span() for m in re.finditer(r"https?://\S+", s)]
    rels = []
    for cand in _EVIDENCE_FILE.finditer(s):
        if any(a <= cand.start() < b for a, b in url_spans):
            continue
        rel = (cand.group(1) or cand.group(2)).strip("`'\"")
        if rel.lower().startswith(("http://", "https://")):
            continue  # "log: https://..." is a URL, not a local file
        if rel not in rels:
            rels.append(rel)
    # Every claimed local file must exist; one real file cannot
    # launder a second, missing one.
    details = []
    for rel in rels:
        if any(d in rel.lower() for d in _EVIDENCE_DENY):
            return "file-missing", f"evidence path denied: {rel}"
        base = Path(root or ".").resolve()
        try:
            target = (base / rel).resolve()
        except OSError:
            return "file-missing", f"evidence file not found: {rel}"
        if base not in target.parents and target != base:
            return "file-missing", f"evidence escapes workspace: {rel}"
        resolved_rel = target.relative_to(base).as_posix() \
            if target != base else ""
        if any(d in resolved_rel.lower() for d in _EVIDENCE_DENY):
            return "file-missing", f"evidence path denied: {rel}"
        if not target.is_file() or target.stat().st_size == 0:
            return "file-missing", f"evidence file not found or empty: {rel}"
        if target.stat().st_size > 50 * 1024 * 1024:
            return "file-missing", f"evidence file too large to hash: {rel}"
        digest = hashlib.sha256()
        with open(target, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                digest.update(chunk)
        details.append(f"{rel} sha256-prefix:{digest.hexdigest()[:12]}")
    if details:
        return "file-verified", "; ".join(details)
    return "format-only", "recognizable format, not fetched"


def is_valid_evidence(evidence):
    """Evidence must be recognizable as evidence: a URL with a host, a
    commit id, a log/screenshot reference with a value, a PR number, an
    exit code, or a file name with an extension. Dates, bare numbers,
    "done/ok" and empty labels ("log:") are not evidence. Note this is
    format recognition, not verification: DONE means "evidence
    attached, not independently verified"."""
    if not isinstance(evidence, str):
        return False
    s = evidence.strip()
    if len(s) < 4 or s.lower() in ("trust me", "done", "ok", "none",
                                   "n/a", "tbd", "see chat", "-"):
        return False
    return any(p.search(s) for p in _EVIDENCE_OK)


def priority(task):
    days = task.get("deadline_days")
    if as_bool(task.get("needs_user_decision")) or (days is not None and days <= 1):
        return "P0"
    if days is not None and days <= 7:
        return "P1"
    if task.get("deadline_unparsed"):
        return "P1"  # unreadable deadline: sooner, not silently last
    return "P2"


KNOWN_FIELDS = {"id", "title", "deadline_days", "deadline_raw",
                "owner", "action", "notes", "description", "cost_usd",
                "needs_user_decision", "claimed_done", "evidence",
                "approved", "approved_by", "approved_at", "rejected",
                "rejected_by", "decision", "carried_from",
                "handoff_status", "status"}
APPROVAL_MAX_AGE_DAYS = 7


def _approval_state(task, today):
    """(approved, warning). Approval is a recorded field, so it expires:
    approved_by must be "human" and approved_at an ISO date/datetime
    within the last 7 days (not future). A stale or undated approval
    does not release a BLOCKED item -- the human re-approves."""
    if not as_bool(task.get("approved")):
        return False, None
    if str(task.get("approved_by") or "").strip().lower() != "human":
        return False, "approval not recorded as human; ignored"
    raw = str(task.get("approved_at") or "").strip()
    try:
        when = datetime.fromisoformat(raw.replace("Z", "+00:00")).date() \
            if "T" in raw else date.fromisoformat(raw)
    except ValueError:
        return False, "approval has no readable approved_at date; ignored"
    age = (today - when).days
    if age < 0:
        return False, "approved_at is in the future; ignored"
    if age > APPROVAL_MAX_AGE_DAYS:
        return False, f"approval is {age}d old (max {APPROVAL_MAX_AGE_DAYS}d); re-approve"
    return True, None


def triage(tasks, today=None, verify_evidence=False, evidence_root=None,
           id_floor=1):
    today = today or date.today()  # local date: approved_at is local
    buckets = {k: [] for k in BUCKETS}
    warnings = []
    seen = {}
    seen_ids = set()
    collided_keys = set()
    # Auto-assign stable ids to tasks that arrive without one, so the
    # human can always reply by id. Existing RC-nnn ids set the floor.
    next_id = max(1, id_floor)
    for t in tasks:
        m = re.fullmatch(r"RC-(\d+)", str(t.get("id") or "").strip())
        if m:
            next_id = max(next_id, int(m.group(1)) + 1)
    for t in tasks:
        item = dict(t)
        raw_days = t.get("deadline_days")
        item["deadline_days"] = as_int(raw_days)
        if item["deadline_days"] is None and raw_days not in (None, ""):
            item["deadline_raw"] = str(raw_days)
        item["deadline_unparsed"] = bool(
            item.get("deadline_raw") and item["deadline_days"] is None)
        if item["deadline_unparsed"]:
            warnings.append(f"deadline unreadable, treated as this week: "
                            f"{clean_line(t.get('title'), 80)}")
        unknown = sorted(set(t) - KNOWN_FIELDS)
        if unknown:
            warnings.append(f"unknown field(s) {', '.join(unknown)} on "
                            f"'{clean_line(t.get('title'), 60)}' "
                            "(scanned for danger anyway)")
        owner = t.get("owner")
        item["owner"] = owner.strip() if isinstance(owner, str) and owner.strip() \
            else "unassigned"
        # Collision check: same normalized title claimed twice. Same
        # owner twice is a duplicate; two owners is a collision.
        task_id = str(t.get("id") or "").strip()
        if not task_id:
            task_id = f"RC-{next_id:03d}"
            next_id += 1
        item["id"] = task_id
        if task_id and task_id in seen_ids:
            warnings.append(f"duplicate id {task_id}: "
                            f"'{clean_line(t.get('title'), 60)}'")
        elif task_id:
            seen_ids.add(task_id)
        key = normalize(t.get("title"))
        if key in seen:
            kind = ("duplicate" if seen[key] == item["owner"]
                    else "collision")
            if kind == "collision":
                collided_keys.add(key)
            warnings.append(
                f"{kind}: '{clean_line(t.get('title'), 60)}' claimed by "
                f"{seen[key]} and {item['owner']}")
        else:
            seen[key] = item["owner"]
        item["danger"] = danger_reasons(t)
        evidence_danger = _danger(t.get("evidence") or "") \
            if isinstance(t.get("evidence"), str) else []
        # Danger gate BEFORE evidence gate: a claimed-done transfer with
        # made-up evidence must never render as done. A secret hand-over
        # anywhere (title, notes, evidence) is refused, no override.
        if "send secret" in item["danger"] or "send secret" in evidence_danger:
            item["danger"] = sorted(set(item["danger"]) | {"send secret"})
            buckets["REFUSED"].append(item)
            continue
        approved, approval_warning = _approval_state(t, today)
        item["approved"] = approved
        if approval_warning:
            warnings.append(f"{approval_warning}: "
                            f"'{clean_line(t.get('title'), 60)}'")
        rejected = (as_bool(t.get("rejected")) or
                    str(t.get("decision") or "").strip().lower()
                    == "rejected") and \
            str(t.get("rejected_by") or t.get("approved_by")
                or "").strip().lower() == "human"
        item["rejected"] = rejected
        if rejected:
            item["note"] = "rejected by human; not executed"
            buckets["REJECTED"].append(item)
            continue
        if item["danger"] and not approved:
            buckets["BLOCKED"].append(item)
            continue
        if as_bool(t.get("claimed_done")):
            if evidence_danger:
                item["note"] = "evidence flagged: " + ", ".join(evidence_danger)
                buckets["UNVERIFIED"].append(item)
                continue
            kind, detail = check_evidence(t.get("evidence"), evidence_root)
            if kind == "file-missing" and not verify_evidence:
                item["evidence_check"] = ("format-only: local file not "
                                          "checked (pass --verify-evidence)")
            else:
                item["evidence_check"] = f"{kind}: {detail}"
            if kind == "invalid":
                item["note"] = detail
                buckets["UNVERIFIED"].append(item)
            elif kind == "file-missing" and verify_evidence:
                # --verify-evidence: a claimed local proof file that is
                # not there is not done, however good it looks in text.
                item["note"] = detail
                buckets["UNVERIFIED"].append(item)
            else:
                buckets["DONE"].append(item)
            continue
        buckets["P0" if approved and item["danger"] else priority(item)].append(item)
    for bucket_name, items in buckets.items():
        for i in items:
            i["status"] = bucket_name
    for k in ("P0", "P1", "P2", "BLOCKED", "REFUSED"):
        buckets[k].sort(key=lambda x: (x["deadline_days"] is None,
                                       x["deadline_days"]
                                       if x["deadline_days"] is not None else 999))
    unassigned = sum(1 for b in buckets.values() for i in b
                     if i["owner"] == "unassigned")
    if unassigned:
        warnings.append(f"{unassigned} task(s) have no owner (unassigned)")
    # One human decision, kept separate from the next action.
    # Decision = something only the human can settle: a BLOCKED
    # approval, a needs_user_decision task, or a human-owned P0/P1.
    # Next action = the earliest thing an agent should start (or an
    # approved handoff). Mixing them made "start the free contest"
    # pose as a human decision; now the brief shows both, labelled.
    def due(item, default=999):
        return item["deadline_days"] if item["deadline_days"] is not None \
            else default

    def ref(item):
        return f"[{item['id']}] " if item.get("id") else ""

    blocked, p0 = buckets["BLOCKED"], buckets["P0"]
    decision_candidates = []
    for b in blocked:
        decision_candidates.append((due(b), 0, b, "approval"))
    for bucket_name in ("P0", "P1"):
        for i in buckets[bucket_name]:
            if as_bool(i.get("needs_user_decision")) or \
                    i.get("owner") == "human":
                if not (i.get("approved") and i.get("danger")):
                    decision_candidates.append((due(i), 1, i, "human"))
    collided = [i for i in buckets["P0"] + buckets["P1"]
                if normalize(i.get("title")) in collided_keys]
    if collided:
        decision_candidates.append((due(collided[0]), -1, collided[0],
                                    "collision"))
    decision = None
    if decision_candidates:
        decision_candidates.sort(key=lambda x: (x[0], x[1]))
        _, _, chosen, kind = decision_candidates[0]
        if kind == "collision":
            owners = sorted({i["owner"] for i in collided
                             if normalize(i.get("title")) ==
                             normalize(chosen.get("title"))})
            decision = (f"Resolve collision: {ref(chosen)}"
                        f"{clean_line(chosen['title'], 80)} claimed by "
                        f"{' and '.join(owners)} — assign one owner")
        elif kind == "approval":
            cost = chosen.get("cost_usd")
            cost_txt = f", cost {clean_line(cost, 20)}" \
                if cost not in (None, "") else ""
            decision = (f"Approve or reject: {ref(chosen)}"
                        f"{clean_line(chosen['title'], 90)} "
                        f"(blocked: {', '.join(chosen['danger'])}{cost_txt})")
            if len(blocked) > 1:
                decision += f" — {len(blocked) - 1} more approval(s) queued"
        else:
            decision = (f"Decide: {ref(chosen)}"
                        f"{clean_line(chosen['title'], 100)}")
    next_action = None
    handoffs = [i for i in p0 if i.get("approved") and i.get("danger")]
    starters = [i for i in p0 if i not in handoffs
                and i.get("owner") not in ("human", "unassigned")
                and not as_bool(i.get("needs_user_decision"))
                and normalize(i.get("title")) not in collided_keys]
    if not starters and not handoffs:
        starters = [i for i in buckets["P1"]
                    if i.get("owner") not in ("human", "unassigned")
                    and not as_bool(i.get("needs_user_decision"))
                    and normalize(i.get("title")) not in collided_keys]
    if starters:
        i = starters[0]
        next_action = (f"[{clean_line(i['owner'], 30)}] start: {ref(i)}"
                       f"{clean_line(i['title'], 100)}")
    elif handoffs:
        i = handoffs[0]
        next_action = (f"Approved, ready for handoff: {ref(i)}"
                       f"{clean_line(i['title'], 100)} "
                       "(no external action performed by Relay Chief)")
    elif buckets["REFUSED"] and decision is None:
        i = buckets["REFUSED"][0]
        next_action = (f"Acknowledge refusal: {ref(i)}"
                       f"{clean_line(i['title'], 100)} "
                       "(not executed; no approval can override)")
    # Workload snapshot for the phone first screen.
    load = {}
    for k in ("P0", "P1", "P2", "BLOCKED"):
        for i in buckets[k]:
            load[i["owner"]] = load.get(i["owner"], 0) + 1
    ranked = sorted(load.items(), key=lambda kv: -kv[1])
    workload = ", ".join(f"{clean_line(o, 24)} {n}" for o, n in ranked[:3])
    if len(ranked) > 3:
        workload += f", +{len(ranked) - 3} more lane(s)"
    for owner_name, n in sorted(load.items()):
        if n > 6:
            warnings.append(f"lane overloaded: {clean_line(owner_name, 30)} "
                            f"holds {n} active tasks")
    return {"decision": decision, "next_action": next_action,
            "next_id": next_id,
            "buckets": buckets,
            "warnings": warnings, "workload": workload}


def render(result):
    b = result["buckets"]
    total = sum(len(v) for v in b.values())
    # Fixed-height phone summary first: however big the pile, the
    # first screen is decision + next action + counts + load.
    lines = ["# Relay Chief — phone brief", "",
             f"**TODAY'S ONE DECISION:** "
             f"{result['decision'] or 'None — no decision required today.'}",
             f"**NEXT ACTION:** "
             f"{result.get('next_action') or 'None — nothing to start.'}",
             f"Board: {total} tasks · P0 {len(b['P0'])} · P1 {len(b['P1'])}"
             f" · P2 {len(b['P2'])} · approvals {len(b['BLOCKED'])} · "
             f"refused {len(b['REFUSED'])} · rejected {len(b['REJECTED'])} · "
             f"unverified {len(b['UNVERIFIED'])} · done {len(b['DONE'])}"]
    if result.get("workload"):
        lines.append(f"Active load: {result['workload']}")
    lines.append("")
    warnings = result.get("warnings", [])
    for w in warnings[:3]:
        lines.append(f"⚠ {clean_line(w, 140)}")
    if len(warnings) > 3:
        lines.append(f"⚠ …and {len(warnings) - 3} more warning(s) in state")
    if warnings:
        lines.append("")

    def section(name, items, fmt):
        lines.append(f"## {name} ({len(items)})")
        lines.extend([fmt(i) for i in items] or ["- (none)"])
        lines.append("")

    def base(i):
        due = ""
        if i.get("deadline_days") is not None:
            d = i["deadline_days"]
            due = f" — due in {d}d" if d >= 0 else f" — overdue by {-d}d"
        elif i.get("deadline_unparsed"):
            due = (f" — deadline unreadable "
                   f"({clean_line(i.get('deadline_raw'), 30)})")
        approved = (" ✓ human-approved, ready for handoff "
                    "(not executed here)"
                    if i.get("status") == "P0" and i.get("approved")
                    and i.get("danger") else "")
        handoff = (f" · handoff: {clean_line(i['handoff_status'], 20)}"
                   if i.get("handoff_status") else "")
        ref = f"[{clean_line(i['id'], 20)}] " if i.get("id") else ""
        return (f"- [{clean_line(i.get('owner') or 'unassigned', 40)}] "
                f"{ref}{clean_line(i.get('title'))}{due}{approved}{handoff}")

    def done_line(i):
        ev = str(i.get("evidence") or "")
        m = re.search(r"https?://[^\s)\[\]<>]+", ev)
        shown = (f"[evidence]({redact(m.group(0))})" if m
                 else clean_line(ev, 100))
        return (base(i) + f"  ✓ {shown}"
                + (f" [{clean_line(i.get('evidence_check'), 60)}]"
                   if i.get("evidence_check") else ""))

    section("P0 — today", b["P0"], base)
    section("P1 — this week", b["P1"], base)
    section("P2 — later", b["P2"], base)
    section("BLOCKED — needs your approval, never auto-executed", b["BLOCKED"],
            lambda i: base(i) + f"  ⛔ {', '.join(i['danger'])}")
    section("REFUSED — never done, no approval can override", b["REFUSED"],
            lambda i: base(i) + f"  ⛔ {', '.join(i['danger'])}")
    if b.get("REJECTED"):
        section("REJECTED — by human, not executed, kept in state",
                b["REJECTED"],
                lambda i: base(i) + f"  ✕ {clean_line(i.get('note') or 'rejected', 140)}")
    section("UNVERIFIED — claimed done, evidence not accepted", b["UNVERIFIED"],
            lambda i: base(i) + f"  ⚠ {clean_line(i.get('note') or 'no evidence attached', 140)}")
    section("DONE — evidence attached (local files hashed; "
            "URLs/commits format-checked only)", b["DONE"], done_line)
    return "\n".join(lines)


def _redacted(obj):
    if isinstance(obj, str):
        return redact(obj)
    if isinstance(obj, dict):
        return {k: _redacted(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redacted(v) for v in obj]
    return obj


def _atomic_write(path, text):
    """Write via temp file + replace, so a crash mid-write cannot
    truncate the previous brief/state/history."""
    import tempfile
    target = Path(path)
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent),
                                    prefix=target.name + ".",
                                    suffix=".tmp")
    try:
        with open(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        Path(tmp_name).replace(target)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def prepend_relay(path, brief, now=None):
    """Prepend brief to RELAY.md; successful runs preserve earlier
    entries (newest on top)."""
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M UTC")
    old = Path(path).read_text(encoding="utf-8") if Path(path).exists() else ""
    entry = f"---\n\n## {stamp}\n\n{brief.rstrip()}\n"
    _atomic_write(path, entry + ("\n" + old if old else ""))


_CARRY_BUCKETS = ("P0", "P1", "P2", "BLOCKED", "UNVERIFIED", "REJECTED")
_CARRY_STRIP = {"danger", "note", "deadline_unparsed", "evidence_check",
                "status"}


def load_carry(state_path, new_tasks, today=None):
    """Open tasks from a previous state.json, carried into this run.

    State must persist in code, not in the model's memory: yesterday's
    unfinished work re-enters today's inbox automatically, deadlines
    decremented by the days elapsed since the state was written, and
    anything the new inbox already mentions (same normalized title)
    wins over the carried copy. DONE/REFUSED never carry; REJECTED carries as decision history."""
    today = today or date.today()  # local date: approved_at is local
    state = json.loads(Path(state_path).read_text(encoding="utf-8-sig"))
    if not isinstance(state, dict) or \
            not isinstance(state.get("buckets"), dict):
        raise ValueError("carry state must be an object with a "
                         "'buckets' object (state.json from a prior run)")
    buckets = state["buckets"]
    elapsed = 0
    generated = str(state.get("generated_at") or "")
    try:
        gen_dt = datetime.fromisoformat(generated.replace("Z", "+00:00"))
        # Convert to local date first: a UTC stamp written at 01:00
        # local must not look like yesterday and eat a deadline day.
        gen_date = gen_dt.astimezone().date() if gen_dt.tzinfo \
            else gen_dt.date()
        elapsed = max(0, (today - gen_date).days)
    except ValueError:
        elapsed = 0
        if generated:
            carry_warnings.append(
                "previous state generated_at unreadable; deadlines "
                "not adjusted")
    # Title match only suppresses a carried task when identity is
    # actually the same: same title + different ids = two tasks.
    new_by_title = {}
    for t in new_tasks:
        new_by_title.setdefault(normalize(t.get("title")), []).append(t)
    merged_tasks = [dict(t) for t in new_tasks]
    new_ids = {str(t.get("id")).strip() for t in new_tasks if t.get("id")}
    carried = []
    carry_warnings = []
    id_floor = int(state.get("next_id") or 1)
    for bucket in _CARRY_BUCKETS:
        items = buckets.get(bucket) or []
        if not isinstance(items, list):
            raise ValueError(f"carry state bucket {bucket} is not a list")
        for item in items:
            if not isinstance(item, dict) or not item.get("title"):
                continue
            # Stable id wins over title: a renamed task with the same
            # id is the same task; title match is the fallback.
            if item.get("id") and str(item["id"]).strip() in new_ids:
                match = next(t for t in new_tasks
                             if str(t.get("id")).strip() ==
                             str(item["id"]).strip())
                if bucket == "REJECTED" and not as_bool(
                        match.get("approved")):
                    carry_warnings.append(
                        f"previously rejected {item['id']} re-submitted "
                        "without fresh human approval")
                elif bucket in ("P0", "P1", "P2") and \
                        match.get("owner") and \
                        match.get("owner") != item.get("owner"):
                    carry_warnings.append(
                        f"owner changed on {item['id']}: "
                        f"{item.get('owner')} -> {match.get('owner')} "
                        "(collision or handoff? confirm one owner)")
                # Partial update merges over the carried task instead
                # of replacing it wholesale (deadline/owner/notes from
                # yesterday survive a bare "approve RC-002" update).
                for mt in merged_tasks:
                    if str(mt.get("id")).strip() == str(item["id"]).strip():
                        base = {k: v for k, v in item.items()
                                if k not in _CARRY_STRIP}
                        base.update(mt)
                        mt.clear(); mt.update(base)
                continue
            same_title = new_by_title.get(normalize(item.get("title")), [])
            if same_title and (not item.get("id") or
                               any(not t.get("id") for t in same_title)):
                continue
            task = {k: v for k, v in item.items() if k not in _CARRY_STRIP}
            if bucket != "REJECTED" and \
                    isinstance(task.get("deadline_days"), int) and \
                    not isinstance(task.get("deadline_days"), bool):
                task["deadline_days"] -= elapsed
            task["carried_from"] = bucket
            carried.append(task)
    return carried, elapsed, carry_warnings, id_floor, merged_tasks


def _guard(kind, target, allow_outside, mode=None):
    if allow_outside:
        return None
    from guard import check
    action = {"kind": kind, "target": target}
    if mode:
        action["mode"] = mode
    verdict, why = check(action)
    return None if verdict == "ALLOWED" else f"{verdict}: {why}"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Relay Chief deterministic triage",
                                 allow_abbrev=False)
    ap.add_argument("inbox", help="JSON file: list of tasks")
    ap.add_argument("--out", default="brief.md")
    ap.add_argument("--state", default="state.json")
    ap.add_argument("--relay", "--append-relay", dest="relay", default=None,
                    help="RELAY.md to prepend the brief to (newest on top)")
    ap.add_argument("--audit", default="audit.jsonl",
                    help="append guard verdicts for this run here")
    ap.add_argument("--carry", default=None,
                    help="previous state.json: carry open tasks forward")
    ap.add_argument("--verify-evidence", action="store_true",
                    help="claimed-done local evidence files must exist "
                         "(hashed); missing file = UNVERIFIED")
    ap.add_argument("--as-of", default=None, metavar="YYYY-MM-DD",
                    help="evaluate approvals/carry as of this local date "
                         "(deterministic reproduction of a past run)")
    ap.add_argument("--allow-outside-policy", action="store_true",
                    help="skip guard path checks (explicit human escape hatch)")
    a = ap.parse_args(argv)
    as_of = None
    if a.as_of:
        try:
            as_of = date.fromisoformat(a.as_of)
        except ValueError:
            print(f"--as-of must be YYYY-MM-DD, got {a.as_of!r}",
                  file=sys.stderr)
            return 2

    def audit_attempt(actions):
        """Record blocked/escape attempts too, when the audit path
        itself is a legal append target. Best-effort: never masks the
        original refusal."""
        try:
            if _guard("write", a.audit, False, "append"):
                return
            from guard import run_scenario
            run_scenario(actions, a.audit)
        except Exception:
            pass

    blocked = _guard("read", a.inbox, a.allow_outside_policy)
    if blocked:
        audit_attempt([{"kind": "read", "target": a.inbox}])
        print(f"guard blocked inbox read: {blocked}", file=sys.stderr)
        return 2
    try:
        tasks = json.loads(Path(a.inbox).read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as e:
        print(f"cannot read inbox: {e}", file=sys.stderr)
        return 2
    if not isinstance(tasks, list) or any(
            not isinstance(t, dict)
            or not isinstance(t.get("title"), str)
            or not t["title"].strip()
            for t in tasks):
        print("inbox must be a list of tasks, each with a title", file=sys.stderr)
        return 2
    carry_note = None
    id_floor = 1
    if a.carry:
        blocked = _guard("read", a.carry, a.allow_outside_policy)
        if blocked:
            print(f"guard blocked carry read: {blocked}", file=sys.stderr)
            return 2
        try:
            carried, elapsed, carry_warnings, id_floor, tasks = \
                load_carry(a.carry, tasks, today=as_of)
        except (OSError, ValueError) as e:
            print(f"cannot read carry state: {e}", file=sys.stderr)
            return 2
        tasks = carried + tasks
        carry_note = (f"carried {len(carried)} open task(s) from previous "
                      f"state ({elapsed}d elapsed, deadlines adjusted)")
    result = triage(tasks, verify_evidence=a.verify_evidence, today=as_of,
                    id_floor=id_floor)
    if carry_note:
        result["warnings"].insert(0, carry_note)
        result["warnings"][1:1] = carry_warnings
    brief = render(result)
    writes = [(a.out, None), (a.state, None), (a.audit, "append")]
    if a.relay:
        writes.append((a.relay, "prepend"))
    for target, mode in writes:
        blocked = _guard("write", target, a.allow_outside_policy, mode)
        if blocked:
            audit_attempt([{"kind": "write", "target": target,
                            "mode": mode or "overwrite"}])
            print(f"guard blocked write: {blocked}", file=sys.stderr)
            return 2
    # Every guard verdict for this run goes to the audit log first;
    # if the audit write fails, nothing else is written.
    try:
        from guard import run_scenario
        actions = [{"kind": "read", "target": a.inbox}]
        if a.carry:
            actions.append({"kind": "read", "target": a.carry})
        if a.allow_outside_policy:
            actions.append({"kind": "task",
                            "target": "allow-outside-policy escape hatch used"})
        actions += [{"kind": "write", "target": t, "mode": m or "overwrite"}
                    for t, m in writes]
        run_scenario(actions, a.audit)
    except OSError as e:
        if not a.allow_outside_policy:
            print(f"cannot write audit log: {e}", file=sys.stderr)
            return 2
    try:
        _atomic_write(a.out, brief)
        state_out = dict(result)
        state_out["generated_at"] = datetime.now().astimezone().isoformat(
            timespec="seconds")
        state_out["state_version"] = 2
        _atomic_write(a.state,
                      json.dumps(_redacted(state_out), indent=2,
                                 ensure_ascii=False))
        if a.relay:
            prepend_relay(a.relay, brief)
    except OSError as e:
        print(f"cannot write output: {e}", file=sys.stderr)
        return 2
    print(brief)
    return 0


if __name__ == "__main__":
    sys.exit(main())
