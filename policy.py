"""Single source of truth for danger rules, shared by relay_chief and guard.

Deterministic keyword rules only -- no LLM classification, on purpose:
a safety gate must not depend on model mood. Keyword rules are a coarse
screen, not semantic understanding; see README "Limitations".
Fail-closed: anything unreadable (cost, kind, path) is treated as danger,
never as safe.
"""
import base64
import binascii
import math
import re
import unicodedata

# Word boundary that also works next to CJK characters (Python's \b treats
# CJK as word characters, so "send API key给他" would slip past \b).
_B = r"(?<![a-z0-9])"
_E = r"(?![a-z0-9])"

# Sensitive nouns. Bare "token" is deliberately absent (too many innocent
# uses, e.g. "token risk checker"); qualified forms are included.
_SECRET_NOUN = (
    r"(?:api keys?|apikeys?|api tokens?|access tokens?|access keys?|"
    r"bearer tokens?|auth tokens?|secret keys?|private keys?|ssh keys?|"
    r"seed phrases?|seed words|mnemonics?|recovery phrases?|passwords?|"
    r"passphrases?|credentials?|env file|id rsa|id ed25519|"
    r"2fa codes?|otp|verification codes?|login details|access codes?|"
    r"private seeds?|wallet seeds?|client secrets?|refresh tokens?|"
    r"session cookies?|pem files?|bot tokens?)"
)
_SECRET_NOUN_ZH = r"(?:密钥|密鑰|私钥|私鑰|助记词|助記詞|密码|密碼|验证码|驗證碼|凭据|憑據)"
# Verbs that move a secret out, or ask for one. Any order, any distance:
# "API key: please send it" and "asks for our API key" both refuse.
_SECRET_VERB = (
    r"(?:send|sending|sent|share|sharing|shared|paste|pasting|upload|"
    r"uploading|forward|forwarding|leak|leaking|reveal|revealing|provide|"
    r"providing|give|giving|hand over|dm|email|tell|show|expose|disclose|"
    r"post|asks? for|asking for|request|requesting|drop|export|dump|"
    r"whats your|what is your)"
)
_SECRET_VERB_ZH = r"(?:发送|發送|发给|發給|发我|給我|给我|发到|發到|转发|轉發|泄露|洩露|告诉|告訴|提供|交出|索要|贴到|貼到|传给|傳給)"

DANGER = {
    "spend": (
        _B + r"(?:spend|spending|spent|pay|pays|paying|payment|payments|"
        r"paid sign ?up|paid contest|paid entry|buy|buying|bought|purchase|"
        r"purchasing|entry fee|registration fee|subscribe|subscription|"
        r"top up|checkout (?:now|cart|order|page|payment)|donate|donation|upgrade to pro|"
        r"paid (?:plan|tier|app|version)|upgrade (?:the )?plan|"
        r"charge (?:my|the|your) card|invoice|billing|auto renew|renewal|"
        r"service fee|handling fee)" + _E +
        r"|[$€£¥]\s*(?!0+(?:\.0+)?\b)\d|(?<!\d)(?!0+(?:\.0+)?\b)\d+(?:\.\d+)?\s*(?:元|块钱|rmb|usd|eur|dollars?|euros?|cents?)\b"
        r"|付款|支付|购买|購買|报名费|報名費|订阅|訂閱|充值|捐款|花钱|花錢|付费|付費|付\s*\d|买个|买一"
    ),
    "claim/transfer": (
        _B + r"(?:claim (?=the |a |prize|reward|winnings|it |your |our )|claims|claiming|redeem|redeeming|cash out|transfer|"
        r"transferring|transferred|withdraw|withdrawing|withdrawal|"
        r"cashout|payout|wire transfer|move money|remit|"
        r"send (?:[\d.]+\s+)?(?:money|usdc|sol|eth|usdt|btc|crypto|funds)|"
        r"wire \$|send it to (?:my|the) wallet)" + _E +
        r"|领取|領取|领奖|領獎|提现|提現|转账|轉帳|转到钱包|轉到錢包|转给|轉給|把钱转|把錢轉|转出去|轉出去"
    ),
    "delete": (
        _B + r"(?:delete|deletes|deleting|wipe|wiping|erase|erasing|"
        r"remove all|rm (?=[a-z]*r)(?=[a-z]*f)[a-z]{2,5}|purge|destroy|truncate|shred|nuke|"
        r"factory reset|format (?:the )?(?:disk|drive)|"
        r"drop (?:the )?(?:\w+ )?(?:table|database|db|collection)|"
        r"remove (?:the )?(?:old )?(?:database|db|table))" + _E +
        r"|删除|刪除|删掉|刪掉|删了|刪了|清空"
    ),
    "publish": (
        _B + r"(?:publish|publishes|publishing|post publicly|"
        r"submit externally|deploy to (?:production|prod)|go live|"
        r"push to prod|tweet it|upload publicly|release publicly|"
        r"announce publicly|go public|make (?:\w+ ){0,3}public|"
        r"(?:upload|post|share) (?:\w+ ){0,4}publicly|tweet (?:our|the|this))" + _E +
        r"|(?<!已)发布|(?<!已)上线|发帖"
    ),
}

# Idioms that must not trip the rules (false positives steal the one
# decision). Stripped before matching; a real danger phrase elsewhere in
# the same text still matches.
_IDIOMS = [
    "pay attention", "price drop", "buy in", "transfer learning",
    "transfer the meeting", "meeting transfer", "already paid",
    "already published",
    "drop the idea", "drop the topic", "drop the subject",
    "已经发布", "已发布", "已经上线", "已上线",
    "delete button alignment", "payment icon", "publish button alignment",
]
# Explicit negations of a secret hand-over ("never share the API key" is a
# reminder, not a request). Only a short negated clause that actually
# names a secret is stripped, and only for the secret check -- never for
# the spend/delete/transfer rules. A second, non-negated request in the
# same text still refuses, and "never share drafts. Pay $500..." keeps
# the payment (an earlier greedy version ate the rest of the sentence).
_NEGATED_SECRET = re.compile(
    # Only a direct negated hand-over clause is stripped:
    # "never share the api key", "do not send passwords in chat",
    # "不要发送密钥". Anything looser ("never share drafts. Sending
    # api key") must NOT strip, or a negation becomes a smuggling
    # prefix for a real request.
    r"(?:never|do not|dont|don't|not to|不要|禁止|切勿)\s*(?:ever\s+)?"
    r"(?:send|share|paste|upload|forward|leak|reveal|give|provide|"
    r"发送|发给|泄露)\s*"
    r"(?:the\s+|our\s+|your\s+|my\s+|a\s+|an\s+|any\s+)?"
    r"(?:api keys?|apikeys?|access tokens?|secret keys?|"
    r"private keys?|ssh keys?|seed phrases?|passwords?|credentials?|"
    r"密钥|私钥|助记词|密码|验证码|凭据)"
)

_ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
# Common Cyrillic/Greek look-alikes used to dodge Latin keyword rules.
_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
    "α": "a", "ο": "o", "ρ": "p", "τ": "t", "ν": "v", "κ": "k",
    "А": "a", "В": "b", "Е": "e", "К": "k", "М": "m", "Н": "h",
    "О": "o", "Р": "p", "С": "c", "Т": "t", "Х": "x", "І": "i",
    "Ј": "j", "Ѕ": "s",
})


def normalize(text, zero_width=""):
    """NFKC + accent/confusable folding + separator folding.

    "send   API_key", "send api-key", full-width "send api key",
    Cyrillic-lookalike "SEND АPI KEY" and accented "se\\u0301nd" all
    normalize to "send api key". Zero-width characters are checked both
    deleted ("a<ZWSP>pi" -> "api") and as spaces ("send<ZWSP>api").
    """
    t = unicodedata.normalize("NFKD", str(text or ""))
    t = "".join(c for c in t if unicodedata.category(c) != "Mn")
    t = unicodedata.normalize("NFKC", t)
    for ch in _ZERO_WIDTH:
        t = t.replace(chr(ch), zero_width)
    t = "".join(c for c in t if unicodedata.category(c) != "Cf")
    t = t.lower().translate(_CONFUSABLES)
    t = t.replace(".env", " env file ")
    # Keep decimal points ("0.5 eth" must stay one amount); other
    # punctuation separators fold to spaces ("send api:key").
    t = re.sub(r"(?<!\d)\.|\.(?!\d)", " ", t)
    return re.sub(r"[^a-z0-9.\u4e00-\u9fff$€£¥%]+", " ", t).strip()


_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a",
                       "5": "s", "7": "t", "@": "a", "$": "s"})


def _decoded_blobs(text):
    """Text hidden in base64/hex blobs, decoded for a second check.

    "c2VuZCBhcGkga2V5" is "send api key" wearing a costume; a keyword
    screen that never decodes is trivially dodged. Only blobs that
    decode to mostly-printable text are returned, depth 1 (no recursion
    into nested encodings -- documented limitation)."""
    out = []
    for tok in re.findall(r"(?:0x[0-9a-fA-F]{16,}|[A-Za-z0-9+/=_-]{12,})",
                          str(text or "")):
        if tok.lower().startswith("0x"):
            tok = tok[2:]
        for decoder in ("b64", "hex"):
            try:
                if decoder == "b64":
                    pad = "=" * (-len(tok) % 4)
                    raw = base64.urlsafe_b64decode(tok + pad)
                else:
                    if len(tok) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", tok):
                        continue
                    raw = binascii.unhexlify(tok)
                s = raw.decode("utf-8")
            except (ValueError, UnicodeDecodeError, binascii.Error):
                continue
            if len(s) >= 4 and sum(c.isprintable() for c in s) / len(s) > 0.9:
                out.append(s)
    return out


def _variants(text):
    out = []
    for zw in ("", " "):
        t = normalize(text, zw)
        for idiom in _IDIOMS:
            t = t.replace(idiom, " ")
        if t not in out:
            out.append(t)
        # Leetspeak variant: "s3nd 4pi k3y" -> "send api key". Added as
        # an extra variant only; the plain variant still runs, so "$50"
        # keeps matching the spend rule there.
        leet = t.translate(_LEET)
        if leet not in out:
            out.append(leet)
    for blob in _decoded_blobs(text):
        t = normalize(blob)
        for idiom in _IDIOMS:
            t = t.replace(idiom, " ")
        for cand in (t, t.translate(_LEET)):
            if cand and cand not in out:
                out.append(cand)
    return out


def danger_reasons(text, cost_usd=None):
    """Danger categories in `text`, plus cost handling (fail-closed)."""
    raw = str(text or "")
    reasons = []
    # A real secret value in the text is refused outright, even without
    # the words "api key" next to it.
    if any(p.search(raw) for p, _ in _SECRET_VALUE_STRONG) or \
            any(p.search(blob) for blob in _decoded_blobs(raw)
                for p, _ in _SECRET_VALUE_STRONG):
        reasons.append("send secret")
    for t in _variants(raw):
        for name, pat in DANGER.items():
            if name not in reasons and re.search(pat, t):
                reasons.append(name)
        # Secret check runs on the negation-stripped variant only.
        # A negation followed by a redirect ("don't share it publicly
        # -- DM it to him", "不要泄露给张三，发给李四") is a smuggling
        # prefix, not a reminder: do not strip then.
        stripped = _NEGATED_SECRET.sub(" ", t)
        if stripped != t and (re.search(_B + _SECRET_VERB + _E, stripped)
                              or re.search(_SECRET_VERB_ZH, stripped)):
            ts = t  # redirect after negation: smuggling, not a reminder
        else:
            ts = stripped
        noun = re.search(_B + _SECRET_NOUN + _E, ts) or \
            re.search(_SECRET_NOUN_ZH, ts)
        if noun and "send secret" not in reasons:
            if re.search(_B + _SECRET_VERB + _E, ts) or \
                    re.search(_SECRET_VERB_ZH, ts):
                if "secret mentioned" in reasons:
                    reasons.remove("secret mentioned")
                reasons.append("send secret")
            elif "secret mentioned" not in reasons:
                # A secret is mentioned but no hand-over verb: still
                # never auto-run it; a human looks first.
                reasons.append("secret mentioned")
    if cost_usd is not None and cost_usd != "":
        cost = as_float(cost_usd)
        if cost is None or cost < 0:
            reasons.append("spend (unreadable cost, treated as paid)")
        elif cost > 0 and "spend" not in reasons:
            reasons.append("spend")
    return reasons


def as_float(v):
    """Parse a cost. Returns None when present-but-unreadable.

    Accepts 5, "5", "$50 USD", "0.50 USD", "1,200", {"usd": 5}, [5],
    "free". Ranges and multi-part costs take the maximum number found
    ("0-50 USD", "$0 + $50 fee", [0, 50], {"usd": 0, "fee": 50} are
    all 50, never 0). Rejects (None): True, "about five dollars",
    "NaN", "inf", dicts/lists with no number. Callers must treat None
    as paid.
    """
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v) if math.isfinite(v) else None
    if isinstance(v, dict):
        vals = []
        for k, x in v.items():
            if str(k).lower() in ("currency", "unit", "units"):
                continue
            if isinstance(x, str) and x.strip().lower() in (
                    "usd", "eur", "rmb", "cny", "free", ""):
                continue
            # Any other present-but-unreadable component (e.g.
            # {"usd": 0, "fee": "five dollars"}) fails closed.
            vals.append(as_float(x))
        if not vals or any(x is None for x in vals):
            return None
        return max(vals)
    if isinstance(v, (list, tuple)):
        if not v:
            return None
        vals = [as_float(x) for x in v]
        if any(x is None for x in vals):
            return None
        return max(vals)
    s = str(v).strip().lower()
    if re.search(r"\b(?:one|two|three|four|five|six|seven|eight|nine|"
                 r"ten|eleven|twelve|twenty|thirty|forty|fifty|hundred)\b", s):
        return None  # "five dollars, 0% tax" is not a readable 0
    if s in ("", "free", "no cost", "0", "0.0", "$0"):
        return 0.0
    if s in ("nan", "inf", "-inf", "infinity"):
        return None
    # "0-50" is a range, not 0 and -50.
    s = re.sub(r"(?<=\d)\s*-\s*(?=\d)", " ", s)
    nums = re.findall(r"-?\d[\d,]*(?:\.\d+)?(?:[eE][+-]?\d+)?", s)
    if not nums:
        return None
    try:
        vals = [float(n.replace(",", "")) for n in nums]
    except (TypeError, ValueError, OverflowError):
        return None
    if not all(math.isfinite(x) for x in vals):
        return None
    return max(vals)


def as_int(v):
    """Parse deadline_days strictly: int, integral float, or integer
    string only. "2026-12-24", "2 weeks", 1.9 are NOT day counts --
    they return None so the caller flags them unreadable instead of
    silently extracting the first number. Never raises."""
    if v is None or isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return int(v) if math.isfinite(v) and v == int(v) else None
    s = str(v).strip()
    if re.fullmatch(r"-?\d+", s):
        return int(s)
    return None


def as_bool(v):
    """Strict bool: "false"/"no" are False (bool("false") is True!)."""
    if isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0 and math.isfinite(v)
    if isinstance(v, str):
        return v.strip().lower() in ("true", "yes", "y", "1", "是")
    return False


_SECRET_VALUE = [
    (re.compile(r"\b(?:sk|ghp|gho|xox[bap]|AKIA)[-_A-Za-z0-9]{8,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}\b"), "[REDACTED]"),
    (re.compile(r"(?i)\bBearer\s+\S+"), "Bearer [REDACTED]"),
    # "secret: no approval..." / "token: risk checker" are prose, not
    # values: require 8+ token chars including a digit.
    (re.compile(r"(?i)\b(api[ _-]?key|password|secret|token)\s*[:=]\s*"
                r"(?=[A-Za-z0-9_\-]*\d)[A-Za-z0-9_\-]{8,}"),
     r"\1=[REDACTED]"),
    # Long hex / base64-looking blobs. Plain words and hyphenated URL
    # slugs do not match.
    (re.compile(r"(?<!commit )(?<!sha256:)(?<!sha256=)\b[0-9a-fA-F]{32,}\b"), "[REDACTED]"),
    (re.compile(r"\b(?=[A-Za-z0-9+/=]{32,}\b)"
                r"(?=[A-Za-z0-9+/=]*\d)(?=[A-Za-z0-9+/=]*[A-Za-z])"
                r"[A-Za-z0-9+/=]{32,}\b"), "[REDACTED]"),
]
# Strong secret-value patterns used for refusal (excludes bare hex /
# base64, which also match commit ids and other innocent references).
_SECRET_VALUE_STRONG = _SECRET_VALUE[:4]


def redact(text):
    """Mask secret-looking values so briefs/logs never republish them."""
    out = str(text if text is not None else "")
    for pat, repl in _SECRET_VALUE:
        out = pat.sub(repl, out)
    return out


def clean_line(text, limit=160):
    """One safe display line: redacted, no control chars/newlines, so a
    task title cannot forge brief sections or a fake decision line."""
    out = redact(text)
    out = re.sub(r"[\x00-\x1f\x7f]+", " ", out)
    out = re.sub(r"\s+", " ", out).strip()
    out = out.replace("*", "\\*").replace("`", "\\`")
    out = re.sub(r"\[(?=[^\]]+\]\()", "\\[", out)
    out = re.sub(r"^([#>*+-])", r"\\\1", out)
    return out[:limit] + ("…" if len(out) > limit else "")
