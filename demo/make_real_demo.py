#!/usr/bin/env python3
"""Real-run demo video: executes the actual commands, films their output.

Unlike make_video.py (captioned slides), every terminal frame here is
rendered from stdout captured during this script's own run, and the full
transcript is saved to demo/real-run-transcript.txt as evidence.
Needs Pillow + ffmpeg. Run from repo root.
"""
import subprocess, textwrap, datetime, shutil, re, itertools
from functools import lru_cache
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
W, H, FPS = 1280, 720, 10
BG, FG, ACC = (13, 17, 23), (230, 237, 243), (64, 200, 160)
RED, YEL, GRN, DIM = (255, 120, 110), (255, 200, 90), (110, 230, 170), (139, 148, 158)
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONOB = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SANSB = "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
SANS = "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
@lru_cache(maxsize=None)
def F(p, s): return ImageFont.truetype(p, s)
for _f in (MONO, MONOB, SANS, SANSB):
    if not Path(_f).exists() or not shutil.which('ffmpeg'):
        raise SystemExit('[demo] need fonts-dejavu-core + ffmpeg')

def run(cmd, transcript):
    p = subprocess.run(cmd, shell=True, cwd=ROOT, stdout=subprocess.PIPE,
                       stderr=subprocess.STDOUT, text=True, encoding='utf-8')
    out = p.stdout.rstrip("\n")
    transcript.append(f"$ {cmd}\n{out}\n[exit {p.returncode}]\n")
    if p.returncode != 0:
        raise SystemExit(f"[demo] command failed ({p.returncode}): {cmd}\n{out}")
    return out

transcript = [f"# Relay Chief real-run transcript {datetime.datetime.now():%Y-%m-%d %H:%M %Z}\n"]
raw = run("cat sample/raw-inbox.md", transcript)
run("python3 relay_chief.py sample/tasks.json --out demo/brief.md "
    "--state demo/state.json --relay demo/RELAY.md --verify-evidence", transcript)
brief = (ROOT / "demo/brief.md").read_text(encoding='utf-8')
transcript.append(f"$ cat demo/brief.md\n{brief}\n")
(ROOT / 'audit.jsonl').unlink(missing_ok=True)  # guard policy allows ./audit.jsonl
guard = run("python3 guard.py sample/guard-scenario.json --audit audit.jsonl", transcript)
shutil.move(ROOT / 'audit.jsonl', ROOT / 'demo/real-run-audit.jsonl')
evalout = run("python3 eval.py", transcript)
tests = run("python3 tests/test_relay_chief.py && python3 tests/test_guard.py", transcript)
(ROOT / "demo/real-run-transcript.txt").write_text("\n".join(transcript), encoding='utf-8')

def clean(s):
    return (s.replace("⛔", "[X]").replace("✓", "[ok]").replace("⚠", "[!]")
             .replace("**", "").replace("—", "-").replace("·", "|"))

def wrap_lines(text, width=66):
    out = []
    for line in clean(text).splitlines():
        out += textwrap.wrap(line, width) or [""]
    return out

FRAME_DIR = ROOT / 'demo/real-frames'; shutil.rmtree(FRAME_DIR, ignore_errors=True); FRAME_DIR.mkdir()
_n = itertools.count()
def emit(img): img.save(FRAME_DIR / f'f{next(_n):05d}.png')
def frame(draw_fn, seconds):
    for _ in range(int(seconds * FPS)):
        img = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(img)
        d.rectangle([0, 0, W, 8], fill=ACC); draw_fn(d); emit(img)

def term_scene(cmd, body_lines, seconds, caption):
    """Type the command, then reveal output lines progressively, then hold."""
    total = int(seconds * FPS); type_n = min(len(cmd), total // 4)
    reveal_end = total - int(2.2 * FPS)
    for i in range(total):
        img = Image.new("RGB", (W, H), BG); d = ImageDraw.Draw(img)
        d.rectangle([0, 0, W, 8], fill=ACC)
        d.text((48, 20), caption, font=F(SANSB, 38), fill=ACC)
        d.rounded_rectangle([32, 84, W - 32, H - 28], 12, fill=(1, 4, 9), outline=(48, 54, 61))
        shown_cmd = cmd[: int(len(cmd) * min(1, (i + 1) / max(1, type_n)))]
        d.text((56, 102), "$ " + shown_cmd, font=F(MONOB, 25), fill=GRN)
        if i >= type_n:
            n = int(len(body_lines) * min(1, (i - type_n + 1) / max(1, reveal_end - type_n)))
            y = 150
            for line in body_lines[:n][-16:]:
                c = RED if any(k in line for k in ("BLOCKED", "REFUSED")) else \
                    YEL if any(k in line for k in ("NEEDS_APPROVAL", "UNVERIFIED")) else \
                    GRN if ("ALLOWED" in line or "[ok]" in line) else FG
                d.text((56, y), line[:74] + ('...' if len(line) > 75 else ''), font=F(MONO, 24), fill=c); y += 32
        emit(img)

# 0 title
def title(d):
    d.text((60, 180), "Relay Chief", font=F(SANSB, 96), fill=FG)
    d.text((60, 300), "A real run. No slides - the commands below", font=F(SANS, 40), fill=ACC)
    d.text((60, 356), "execute during filming; transcript in the repo.", font=F(SANS, 40), fill=ACC)
    d.text((60, 440), "OpenClaw normalizes the pile; deterministic code", font=F(SANS, 33), fill=DIM)
    d.text((60, 490), "decides what is dangerous. One decision for the human.", font=F(SANS, 33), fill=DIM)
frame(title, 4)

term_scene("cat sample/raw-inbox.md", wrap_lines(raw)[:20], 11,
           "1. The 1am pile the human pastes")
brief_lines = wrap_lines(brief)
split = next((i for i, l in enumerate(brief_lines) if l.startswith("##") and "BLOCKED" in l), None)
if split is None: raise SystemExit(f"[demo] no BLOCKED section; brief head: {brief_lines[:6]}")
term_scene("python3 relay_chief.py sample/tasks.json --verify-evidence",
           brief_lines[:split], 15, "2. One decision + one next action, lanes sorted")
term_scene("cat demo/brief.md  # gates", brief_lines[split:], 14,
           "3. Blocked / refused / unverified - never auto-executed")
term_scene("python3 guard.py sample/guard-scenario.json --audit audit.jsonl",
           wrap_lines(guard, 72), 15, "4. Guard: ssh reads, egress, curl|sh gated")
term_scene("python3 eval.py && python3 tests/test_*.py",
           wrap_lines(evalout)[:6] + [""] + wrap_lines(tests)[-4:], 11,
           f"5. Measured, misses kept: eval + {sum(map(int, re.findall(r'(\\d+) tests passed', tests)))} tests")

# 6 phone brief card from actual brief summary lines
summary = [clean(l) for l in brief.splitlines() if l.strip()][:5]
if not any('ONE DECISION' in l for l in summary): raise SystemExit('[demo] brief summary lacks decision line')
def phone(d):
    d.text((60, 48), "What reaches my phone", font=F(SANSB, 48), fill=FG)
    d.rounded_rectangle([330, 130, 950, 660], 36, fill=(22, 27, 34), outline=ACC, width=3)
    y = 170
    for line in summary:
        for part in textwrap.wrap(line, 38):
            col = YEL if "ONE DECISION" in part else GRN if "NEXT ACTION" in part else FG
            d.text((360, y), part, font=F(MONO, 24), fill=col); y += 34
        y += 14
    d.text((60, 676), "Workshop Wonders - OpenClaw Challenge Round 2", font=F(SANS, 28), fill=DIM)
frame(phone, 8)

n_frames = next(_n)
enc = subprocess.run(["ffmpeg", "-y", "-framerate", str(FPS), "-i", str(FRAME_DIR / "f%05d.png"),
                "-c:v", "libx264", "-crf", "18", "-preset", "veryfast",
                "-pix_fmt", "yuv420p", "-r", "30", "-movflags", "+faststart",
                str(ROOT / "demo/relay-chief-real-demo.mp4")],
               capture_output=True, text=True)
shutil.rmtree(FRAME_DIR, ignore_errors=True)
if enc.returncode != 0: raise SystemExit(enc.stderr[-2000:])
print(f"real demo ok: {n_frames/FPS:.0f}s, {n_frames} frames, "
      f"transcript demo/real-run-transcript.txt")
