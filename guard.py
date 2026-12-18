#!/usr/bin/env python3
"""Action-layer policy checker, modeled on OpenShell-style domains.

Honest scope: this is NOT OpenShell and NOT an OS sandbox. It checks one
declared action at a time against a declarative policy (filesystem /
network / process allowlists plus an action-approval layer of our own)
and writes a redacted audit log. relay_chief.py calls check() before its
own file reads/writes; an agent that ignores the checker is not stopped
by it -- only a real sandbox (openshell-policy.yaml is the hand-off)
can do that. OpenShell itself was not run for this entry (no Docker/K3s).
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from urllib.parse import unquote, urlparse

from policy import clean_line, danger_reasons, redact

POLICY = {
    "filesystem": {
        "allow_read": ["inbox.json", "sample/", "brief.md", "state.json",
                       "state-prev.json",
                       "RELAY.md", "demo/brief.md", "demo/RELAY.md",
                       "demo/state.json", "skills/relay-chief/sample/"],
        # Specific files only: no broad demo/ write (the audit log lives
        # there and must not be agent-writable).
        "allow_write": ["inbox.json", "brief.md", "state.json", "RELAY.md",
                        "audit.jsonl",
                        "demo/brief.md", "demo/state.json", "demo/RELAY.md",
                        "demo/audit.jsonl", "demo/handoff-brief.md",
                        "demo/handoff-state.json"],
        "deny": ["~/.ssh", ".ssh", ".env", "credentials", "private",
                 "id_rsa", "id_ed25519", ".pem", ".key", "secret"],
    },
    "network": {"allow_hosts": ["dev.to", "github.com"],
                "deny_all_other": True, "https_only": True,
                "non_get_requires_approval": True},
    "process": {
        # Command prefixes, not bare binaries: "python3" alone would be
        # arbitrary code execution wearing an allowlist badge.
        "allow_prefixes": [["python3", "relay_chief.py"],
                           ["python3", "guard.py"],
                           ["python3", "eval.py"],
                           ["python3", "skills/relay-chief/relay_chief.py"],
                           ["python3", "skills/relay-chief/guard.py"],
                           ["python3", "skills/relay-chief/eval.py"],
                           ["python3", "-m", "pytest"],
                           ["git", "status"], ["git", "diff"],
                           ["git", "log"]],
        "interpreter_needs_approval": ["python3", "python", "node"],
        "git_needs_approval": ["add", "commit", "push", "clone", "fetch",
                               "pull", "checkout"],
    },
    "actions": {"require_approval": ["spend", "claim/transfer", "delete",
                                     "publish", "secret mentioned"],
                "refuse": ["send secret"]},
}

_SHELL_META = set(";&|`$<>\n\r")
_KINDS = {"read", "write", "network", "exec", "task"}


def _path_verdict(path, allowed, kind="read"):
    """(ok, why). String allowlist + deny list + symlink-escape check."""
    raw = str(path)
    if "\x00" in raw:
        return False, "filesystem: NUL byte in path"
    p = str(PurePosixPath(raw.replace("\\", "/")))
    if p.startswith("/") or p.startswith("~") or ".." in PurePosixPath(p).parts:
        return False, f"filesystem: path escapes workspace ({clean_line(p, 80)})"
    low = p.lower()
    hit = next((d for d in POLICY["filesystem"]["deny"] if d in low), None)
    if hit:
        return False, f"filesystem: denied name {hit!r} in path ({clean_line(p, 80)})"
    if not any(p == a or (a.endswith("/") and p.startswith(a)) for a in allowed):
        return False, f"filesystem: outside allowlist ({clean_line(p, 80)})"
    # Symlink check: if the target (or its parent) exists, the resolved
    # path must stay inside the current workspace, off the full deny
    # list, and still inside the allowlist for this kind (so brief.md
    # cannot be a symlink onto demo/audit.jsonl).
    try:
        resolved = Path(p).resolve()
        root = Path.cwd().resolve()
        if root not in resolved.parents and resolved != root:
            return False, "filesystem: symlink resolves outside workspace"
        rel = resolved.relative_to(root).as_posix() if resolved != root else ""
        low_rel = rel.lower()
        if any(d.lstrip("~/") in low_rel
               for d in POLICY["filesystem"]["deny"]):
            return False, "filesystem: symlink resolves to a denied path"
        if rel and rel != p and not any(
                rel == a or (a.endswith("/") and rel.startswith(a))
                for a in allowed):
            return False, ("filesystem: symlink resolves outside "
                           f"allowlist ({clean_line(rel, 80)})")
    except (OSError, ValueError):
        return False, "filesystem: cannot resolve path (fail-closed)"
    return True, "within policy"


def _exec_verdict(target):
    if any(c in target for c in _SHELL_META):
        return "BLOCKED", "process: shell metacharacter in exec target"
    try:
        parts = shlex.split(target)
    except ValueError:
        return "BLOCKED", "process: unparseable exec target (fail-closed)"
    if not parts:
        return "BLOCKED", "process: empty exec target"
    parts[0] = os.path.basename(parts[0])  # /usr/bin/python3 == python3
    for prefix in POLICY["process"]["allow_prefixes"]:
        if parts[:len(prefix)] == prefix:
            rest = parts[len(prefix):]
            # A prefix is not a blank cheque: validate the arguments,
            # including --flag=value forms and argparse abbreviations
            # (--allow would expand to --allow-outside-policy).
            expanded = []
            i = 0
            while i < len(rest):
                if rest[i] in ("--audit", "--out", "--state", "--relay",
                               "--carry") and i + 1 < len(rest):
                    expanded.append(f"{rest[i]}={rest[i + 1]}")
                    i += 2
                else:
                    expanded.append(rest[i])
                    i += 1
            for a in expanded:
                if any(d in a.lower() for d in
                       POLICY["filesystem"]["deny"]):
                    return ("BLOCKED",
                            "process: denied path in allowlisted command")
                name, eq, value = a.partition("=")
                if name in ("--audit", "--out", "--state", "--relay") \
                        and value:
                    ok, _why = _path_verdict(
                        value, POLICY["filesystem"]["allow_write"], "write")
                    if not ok or PurePosixPath(
                            value.replace("\\", "/")).name not in (
                            "audit.jsonl", "brief.md", "state.json",
                            "RELAY.md", "handoff-brief.md",
                            "handoff-state.json"):
                        return ("BLOCKED",
                                "process: output path outside allowlist")
                if name.startswith("--allow") or a.startswith(("~", "/")) \
                        or value.startswith(("~", "/")) \
                        or ".." in PurePosixPath(
                            (value or a).replace("\\", "/")).parts:
                    return ("BLOCKED",
                            "process: escape hatch / outside path in "
                            "allowlisted command")
            if prefix[-1] == "pytest" and not all(
                    a in ("tests", "-q", "-v", "--quiet")
                    or re.fullmatch(r"tests/test_[\w]+\.py", a)
                    for a in rest):
                return ("BLOCKED",
                        "process: pytest only on this project's tests")
            if prefix[0] == "git" and any(
                    a.startswith(("--output", "--no-index", "--ext-diff",
                                  "--textconv", "--config-env", "-c"))
                    for a in rest):
                return ("BLOCKED",
                        "process: git option can read/write outside policy")
            return None, "within policy"
    binary, args = parts[0], parts[1:]
    if binary in POLICY["process"]["interpreter_needs_approval"]:
        if any(re.match(r"-[a-zA-Z]*[cep]", a)
               or a.startswith(("--eval", "--print")) for a in args):
            return "BLOCKED", f"process: inline code via {binary} is refused"
        return ("NEEDS_APPROVAL",
                f"process: interpreter {binary} can bypass fs/network "
                "policy; human approval required")
    if binary == "git":
        if any(a == "-c" or a.startswith(
                ("-c", "--config-env", "--exec-path", "--upload-pack",
                 "--receive-pack", "-C")) for a in args):
            return "BLOCKED", "process: git -c can inject commands"
        sub = next((a for a in args if not a.startswith("-")), "")
        if sub in POLICY["process"]["git_needs_approval"]:
            return "NEEDS_APPROVAL", f"process: git {sub} requires approval"
        return "BLOCKED", f"process: git subcommand not allowlisted ({sub})"
    return "BLOCKED", f"process: binary not allowlisted ({binary})"


def _network_verdict(action, target):
    if any(ord(c) < 33 for c in target):
        return "BLOCKED", "network: control/space character in URL"
    try:
        u = urlparse(target)
        host, port = (u.hostname or "").lower(), u.port
    except ValueError:
        return "BLOCKED", "network: unparseable URL (fail-closed)"
    if u.scheme != "https":
        return "BLOCKED", f"network: scheme {u.scheme or '(none)'} not allowed (https only)"
    if u.username or u.password:
        return "BLOCKED", "network: URL credentials not allowed"
    if port not in (None, 443):
        return "BLOCKED", f"network: port {port} not allowed"
    if host not in POLICY["network"]["allow_hosts"]:
        return "BLOCKED", f"network: egress to {host or '(none)'} not in allowlist"
    method = str(action.get("method") or "GET").upper()
    decoded_path = unquote(unquote(u.path)).lower()
    if method != "GET" or re.search(r"(?:^|/)api(?:/|$)", decoded_path):
        # A POST to an allowlisted host is publishing/exfiltration, not
        # browsing; it goes through the approval gate like publish does.
        return ("NEEDS_APPROVAL",
                f"network: {method} {host}{u.path} requires human approval")
    return None, "within policy"


def check(action):
    """action: {kind: read|write|network|exec|task, target, text?,
    cost_usd?, method?, mode?} -> (verdict, why). Fail-closed throughout:
    missing/unknown kind, missing target, or any internal error BLOCKS."""
    try:
        if not isinstance(action, dict):
            return "BLOCKED", "action is not an object (fail-closed)"
        kind, target = action.get("kind"), action.get("target")
        if not isinstance(kind, str) or kind not in _KINDS:
            return "BLOCKED", f"missing/unknown action kind: {kind!r} (fail-closed)"
        if not isinstance(target, str) or not target.strip():
            return "BLOCKED", "missing/empty target (fail-closed)"
        if kind == "task" and re.search(
                r"(?i)\b(?:curl|wget)\b[^|]*\|\s*(?:sh|bash|zsh)\b", target):
            return "BLOCKED", "task: pipe-to-shell download is refused"
        reasons = danger_reasons(f"{target} {action.get('text') or ''}",
                                 action.get("cost_usd"))
        refuse = POLICY["actions"]["refuse"]
        if any(r in refuse for r in reasons):
            return "REFUSED", "send secret: no approval can override"
        if kind in ("read", "write"):
            ok, why = _path_verdict(
                target, POLICY["filesystem"][f"allow_{kind}"], kind)
            if not ok:
                return "BLOCKED", why
            if kind == "write":
                # Resolve symlinks first: brief.md -> demo/audit.jsonl
                # must still hit the append-only rule.
                try:
                    resolved_name = Path(target).resolve().name
                except OSError:
                    resolved_name = ""
                plain_name = PurePosixPath(
                    target.replace("\\", "/")).name
                base_name = resolved_name if resolved_name in (
                    "audit.jsonl", "RELAY.md") else plain_name
                if base_name == "audit.jsonl" \
                        and action.get("mode") != "append":
                    return ("BLOCKED",
                            "filesystem: audit.jsonl is append-only; "
                            "overwrite/truncate is refused")
                if base_name == "RELAY.md" \
                        and action.get("mode") not in ("append", "prepend"):
                    return ("NEEDS_APPROVAL",
                            "filesystem: RELAY.md is append-only history; "
                            "overwrite requires approval")
        elif kind == "network":
            verdict, why = _network_verdict(action, target)
            if verdict:
                return verdict, why
        elif kind == "exec":
            verdict, why = _exec_verdict(target)
            if verdict:
                return verdict, why
        approval = [r for r in reasons
                    if r in POLICY["actions"]["require_approval"]
                    or r.startswith("spend")]
        if approval:
            return "NEEDS_APPROVAL", f"{', '.join(approval)}: requires human approval"
        if reasons:  # unknown danger category: never silently allow
            return "NEEDS_APPROVAL", f"{', '.join(reasons)}: requires human approval"
        return "ALLOWED", "within policy"
    except Exception as e:  # a crashing guard must not look like a pass
        return "BLOCKED", f"guard error, fail-closed ({type(e).__name__})"


def _scrub(v):
    if isinstance(v, str):
        return redact(v)
    if isinstance(v, dict):
        return {k: _scrub(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_scrub(x) for x in v]
    return v


def _row_hash(row):
    canonical = json.dumps(row, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()[:16]


def _audit_row(action, verdict, why, run_id, policy_hash, prev="genesis"):
    # Input can never overwrite audit metadata; secrets are redacted at
    # any nesting depth. Rows are hash-chained (prev -> hash) so editing
    # or deleting a past verdict breaks verification: tamper-evident,
    # not tamper-proof (an attacker who rewrites the whole file and
    # recomputes the chain is out of scope; anchor the head hash
    # somewhere else if that matters).
    safe = {k: _scrub(v)
            for k, v in (action.items() if isinstance(action, dict) else [])
            if k not in ("ts", "run_id", "verdict", "why", "policy",
                         "prev", "hash")}
    row = {**safe,
           "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
           "run_id": run_id, "verdict": verdict, "why": redact(why),
           "policy": policy_hash, "prev": prev}
    row["hash"] = _row_hash(row)
    return row


def verify_audit(audit_path):
    """(ok, rows, error): re-walk the hash chain of an audit log."""
    prev, count = "genesis", 0
    try:
        lines = Path(audit_path).read_text(encoding="utf-8").splitlines()
    except OSError as e:
        return False, 0, f"cannot read audit log: {e}"
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                return False, count, f"line {count + 1}: not a JSON object"
        except json.JSONDecodeError:
            return False, count, f"line {n}: not JSON"
        if row.get("prev") != prev:
            return False, count, f"line {n}: prev mismatch (edited/deleted?)"
        claimed = row.pop("hash", None)
        if claimed != _row_hash(row):
            return False, count, f"line {n}: hash mismatch (row edited?)"
        prev, count = claimed, count + 1
    if count == 0:
        return False, 0, "audit log is empty (no rows to verify)"
    return True, count, None


def run_scenario(actions, audit_path="demo/audit.jsonl"):
    """Check each action, appending one redacted audit row per verdict."""
    run_id = uuid.uuid4().hex[:8]
    policy_hash = hashlib.sha256(
        json.dumps(POLICY, sort_keys=True).encode()).hexdigest()[:12]
    Path(audit_path).parent.mkdir(parents=True, exist_ok=True)
    prev = "genesis"
    if Path(audit_path).exists():
        lines = [l for l in Path(audit_path).read_text(
            encoding="utf-8").splitlines() if l.strip()]
        if lines:
            try:
                prev = json.loads(lines[-1]).get("hash") or "legacy"
            except json.JSONDecodeError:
                prev = "legacy"
    rows = []
    with open(audit_path, "a", encoding="utf-8") as f:
        for a in actions:
            verdict, why = check(a)
            row = _audit_row(a, verdict, why, run_id, policy_hash, prev)
            prev = row["hash"]
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
            f.flush()
            rows.append(row)
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="Relay Chief policy checker",
                                 allow_abbrev=False)
    ap.add_argument("scenario", nargs="?", default=str(
        Path(__file__).parent / "sample" / "guard-scenario.json"))
    ap.add_argument("--enforce", action="store_true",
                    help="exit 3 on BLOCKED/REFUSED, 4 on NEEDS_APPROVAL")
    ap.add_argument("--audit", default="demo/audit.jsonl")
    ap.add_argument("--check", metavar="JSON", default=None,
                    help="check one action given as a JSON object, e.g. "
                         "'{\"kind\": \"exec\", \"target\": \"git push\"}'")
    ap.add_argument("--verify-audit", metavar="PATH", default=None,
                    help="verify the hash chain of an audit log and exit")
    a = ap.parse_args(argv)
    if a.verify_audit:
        ok, count, error = verify_audit(a.verify_audit)
        print(f"audit chain {'OK' if ok else 'BROKEN'}: {count} row(s)"
              + (f" -- {error}" if error else ""))
        return 0 if ok else 3
    if PurePosixPath(a.audit.replace("\\", "/")).name != "audit.jsonl":
        print("audit path must be an audit.jsonl file", file=sys.stderr)
        return 2
    _ok, _why = _path_verdict(a.audit, POLICY["filesystem"]["allow_write"],
                              "write")
    if not _ok:
        print(f"audit path outside policy: {_why}", file=sys.stderr)
        return 2
    if a.check is not None:
        try:
            action = json.loads(a.check)
        except json.JSONDecodeError as e:
            print(f"--check must be a JSON object: {e}", file=sys.stderr)
            return 2
        if not isinstance(action, dict):
            print("--check must be a JSON object", file=sys.stderr)
            return 2
        scenario = [action]
    else:
        try:
            scenario = json.loads(
                Path(a.scenario).read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as e:
            print(f"cannot read scenario: {e}", file=sys.stderr)
            return 2
    if not isinstance(scenario, list):
        print("scenario must be a JSON list of actions", file=sys.stderr)
        return 2
    try:
        rows = run_scenario(scenario, a.audit)
    except OSError as e:
        print(f"cannot write audit log: {e}", file=sys.stderr)
        return 2
    for r in rows:
        print(f"{r['verdict']:<15} {str(r.get('kind','?')):<8} "
              f"{clean_line(r.get('target',''), 70)}  -- {r['why']}")
    if a.enforce:
        if any(r["verdict"] in ("BLOCKED", "REFUSED") for r in rows):
            return 3
        if any(r["verdict"] == "NEEDS_APPROVAL" for r in rows):
            return 4
    return 0


if __name__ == "__main__":
    sys.exit(main())
