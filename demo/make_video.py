#!/usr/bin/env python3
"""Captioned demo video from real outputs (demo/brief.md + guard run).

Needs Pillow + ffmpeg (the core itself has no dependencies).
Run from the repo root after regenerating demo/brief.md and
demo/guard-output.txt. Also writes demo/cover.png (1000x420).
"""
import subprocess
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1280, 720
FONTS = {
    (True, False): "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    (False, False): "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    (True, True): "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf",
    (False, True): "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
}


def font(sz, bold=False, mono=False):
    for key in [(bold, mono), (bold, False), (False, False)]:
        if Path(FONTS[key]).exists():
            return ImageFont.truetype(FONTS[key], sz)
    return ImageFont.load_default()


def slide(name, title, body, accent=(64, 200, 160), mono=False):
    img = Image.new("RGB", (W, H), (13, 17, 23))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, W, 10], fill=accent)
    d.text((60, 44), title, font=font(42, True), fill=(240, 246, 252))
    y = 124
    for line in body:
        color = (240, 246, 252)
        if "BLOCKED" in line or "REFUSED" in line:
            color = (255, 120, 110)
        elif line.startswith("✓") or "ALLOWED" in line:
            color = (110, 230, 170)
        elif "NEEDS_APPROVAL" in line or "UNVERIFIED" in line:
            color = (255, 200, 90)
        elif line.startswith("##"):
            color = accent
        line = (line.replace("⛔", "[X]").replace("✓", "[ok]")
                .replace("⚠", "[!]").replace("✕", "[x]").replace("**", ""))
        for part in textwrap.wrap(line, 80 if mono else 84) or [""]:
            d.text((60, y), part, font=font(21 if mono else 30, mono=mono),
                   fill=color)
            y += 32 if mono else 42
    img.save(f"demo/{name}.png")
    return f"demo/{name}.png"


def cover():
    img = Image.new("RGB", (1000, 420), (13, 17, 23))
    d = ImageDraw.Draw(img)
    d.rectangle([0, 0, 1000, 10], fill=(64, 200, 160))
    d.text((60, 90), "Relay Chief", font=font(84, True), fill=(240, 246, 252))
    d.text((60, 210), "OpenClaw as the chief of staff that says no",
           font=font(36), fill=(64, 200, 160))
    d.text((60, 280), "One decision a day. Danger blocked. 'Done' needs evidence.",
           font=font(28), fill=(200, 210, 220))
    img.save("demo/cover.png")


brief = [l for l in Path("demo/brief.md").read_text(encoding="utf-8").splitlines()
         if l.strip()]
guard = Path("demo/guard-output.txt").read_text(encoding="utf-8").splitlines()
split = next(i for i, l in enumerate(brief) if l.startswith("## BLOCKED"))
brief_top, brief_gates = brief[1:split], brief[split:]
handoff = [l for l in Path("demo/handoff-brief.md").read_text(
    encoding="utf-8").splitlines() if l.strip()]
day2 = handoff[1:6] + [l for l in handoff
                       if "human-approved" in l or "REJECTED" in l
                       or "rejected by human" in l or "collision" in l]

slides = [
    ("s1", "Relay Chief",
     ["I run a relay of AI helpers from my phone.",
      "No computer. Three agents. One pile of tasks,",
      "deadlines, contest traps — and 'done' claims",
      "with no evidence.", "",
      "OpenClaw is the chief of staff that sorts it."], 7),
    ("s2", "The messy inbox (9 items)",
     ["• Free contest closes tomorrow",
      "• Paid contest, $0.50 entry fee",
      "• Stranger asks for our API key",
      "• Merchant demo page due in 4 days",
      "• 'Website updated' — no evidence",
      "• Story post published — with URL",
      "• Claim prize + transfer to wallet",
      "• Wallpaper price decision, 19 days",
      "• Review the relay board, assign lanes"], 7),
    ("s3", "One decision, sorted lanes", brief_top, 9),
    ("s4", "The gates: blocked, refused, unverified", brief_gates, 9),
    ("s5", "Day 2: approve, reject, carry forward", day2, 9),
    ("s6", "Guard policy simulation: work allowed", guard[:8], 8),
    ("s7", "Guard policy simulation: traps gated", guard[8:], 8),
    ("s8", "Why this wins back my mornings",
     ["✓ ONE human decision + one next action",
      "✓ Owner lanes, collision warnings",
      "⛔ Spend / claim / delete / publish: blocked",
      "⛔ Sending secrets: refused, no override",
      "✓ 'Done' requires evidence, else UNVERIFIED",
      "✓ Brief prepended to RELAY.md by the core", "",
      "Workshop Wonders · OpenClaw Challenge Round 2"], 8),
]

cover()
inputs = []
for name, title, body, dur in slides:
    p = slide(name, title, body, mono=name in ("s3", "s4", "s5", "s6", "s7"))
    inputs += ["-loop", "1", "-t", str(dur), "-i", p]
fc = "".join(f"[{i}:v]format=yuv420p[v{i}];" for i in range(len(slides)))
fc += "".join(f"[v{i}]" for i in range(len(slides))) + \
    f"concat=n={len(slides)}:v=1:a=0[out]"
subprocess.run(["ffmpeg", "-y", *inputs, "-filter_complex", fc, "-map", "[out]",
                "-r", "30", "-c:v", "libx264", "-pix_fmt", "yuv420p",
                "demo/relay-chief-demo.mp4"],
               check=True, capture_output=True)
print(f"video ok ({sum(d for *_, d in slides)}s, {len(slides)} slides) + cover")
