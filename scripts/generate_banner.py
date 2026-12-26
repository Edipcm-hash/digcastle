"""Generate the bilingual DigCastle README banner (sweet-neon edition)."""
from pathlib import Path
import math
import re

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.search(
    r'^version\s*=\s*"([^"]+)"',
    (ROOT / "Cargo.toml").read_text(encoding="utf-8"),
    re.MULTILINE,
).group(1)
OUT = ROOT / "docs" / "screenshots" / "banner.png"
ICON = ROOT / "assets" / "icon.png"
FONTS = ROOT / "assets" / "fonts"

W, H = 1280, 400
img = Image.new("RGB", (W, H))
pix = img.load()
for y in range(H):
    for x in range(W):
        # Deep aubergine diagonal gradient with pink, violet and cyan washes.
        t = (x / W) * 0.5 + (y / H) * 0.5
        r = int(31 - 19 * t)
        g = int(15 - 8 * t)
        b = int(58 - 30 * t)
        pink_glow = max(0.0, 1.0 - (((x - 1110) / 430) ** 2 + ((y - 40) / 330) ** 2))
        violet_glow = max(0.0, 1.0 - (((x - 250) / 430) ** 2 + ((y - 420) / 360) ** 2))
        cyan_glow = max(0.0, 1.0 - (((x - 1060) / 380) ** 2 + ((y - 390) / 250) ** 2))
        r += int(43 * pink_glow) + int(24 * violet_glow) + int(8 * cyan_glow)
        g += int(13 * pink_glow) + int(10 * violet_glow) + int(42 * cyan_glow)
        b += int(31 * pink_glow) + int(40 * violet_glow) + int(44 * cyan_glow)
        pix[x, y] = (min(r, 255), min(g, 255), min(b, 255))

draw = ImageDraw.Draw(img)
# Subtle decorative neon rings on the right.
for radius, color in [(330, (255, 111, 216, 34)), (240, (199, 125, 255, 40)), (150, (87, 226, 236, 44))]:
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    ld.ellipse((1180 - radius, 25 - radius, 1180 + radius, 25 + radius), outline=color, width=2)
    img.paste(Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB"))
draw = ImageDraw.Draw(img)

# Candy gradient top bar and a pink-to-cyan divider beside the icon.
stops = [(0.0, (255, 111, 216)), (0.36, (199, 125, 255)), (0.68, (87, 226, 236)), (1.0, (185, 255, 102))]


def gradient(t):
    t = max(0.0, min(1.0, t))
    for (p0, c0), (p1, c1) in zip(stops, stops[1:]):
        if t <= p1:
            local = (t - p0) / max(0.0001, p1 - p0)
            return tuple(int(round(c0[i] + (c1[i] - c0[i]) * local)) for i in range(3))
    return stops[-1][1]


for x in range(W):
    draw.line((x, 0, x, 6), fill=gradient(x / (W - 1)))
for y in range(72, 331):
    draw.line((344, y, 346, y), fill=gradient(0.25 + 0.5 * (y - 72) / 259))


def sparkle(cx, cy, radius, color, inner=0.28):
    pts = []
    for i in range(8):
        angle = -90 + i * 45
        rr = radius if i % 2 == 0 else radius * inner
        pts.append((cx + rr * math.cos(math.radians(angle)), cy + rr * math.sin(math.radians(angle))))
    draw.polygon(pts, fill=color)


# Sparkles scattered around the rings.
sparkle(1224, 72, 20, (255, 209, 102))
sparkle(1256, 348, 12, (255, 111, 216))
sparkle(1128, 358, 9, (185, 255, 102))
draw.ellipse((1064, 58, 1076, 70), fill=(87, 226, 236))
draw.ellipse((1192, 330, 1202, 340), fill=(199, 125, 255))

icon = Image.open(ICON).convert("RGBA").resize((232, 232), Image.Resampling.LANCZOS)
img.paste(icon, (68, 86), icon)
draw = ImageDraw.Draw(img)

font_title = ImageFont.truetype(str(FONTS / "Barlow-SemiBold.ttf"), 112)
font_tag = ImageFont.truetype(str(FONTS / "Barlow-Medium.ttf"), 33)
font_tr = ImageFont.truetype(str(FONTS / "Barlow-Regular.ttf"), 27)
font_mono = ImageFont.truetype(str(FONTS / "IBM-PlexMono-Regular.ttf"), 19)


def spaced(text, x, y, font, fill, spacing=1.2):
    cursor = x
    for ch in text:
        draw.text((cursor, y), ch, font=font, fill=fill)
        cursor += draw.textlength(ch, font=font) + spacing


spaced("DigCastle", 382, 54, font_title, (252, 246, 255), spacing=2.0)
draw.text((388, 194), "Post-quantum file vault & security audit", font=font_tag, fill=(233, 217, 253))
draw.text((388, 242), "Post-kuantum dosya kasası & güvenlik denetimi", font=font_tr, fill=(172, 151, 211))
draw.line((388, 298, 1188, 298), fill=(78, 56, 126), width=1)
draw.text(
    (388, 318),
    "X25519 + ML-KEM-768   /   AES-256-GCM   /   Argon2id",
    font=font_mono,
    fill=(255, 209, 102),
)
draw.text(
    (388, 350),
    f"Rust  ·  Windows / macOS / Linux  ·  MIT  ·  v{VERSION}",
    font=ImageFont.truetype(str(FONTS / "Barlow-Regular.ttf"), 20),
    fill=(151, 130, 191),
)
OUT.parent.mkdir(parents=True, exist_ok=True)
img.save(OUT, optimize=True)
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
