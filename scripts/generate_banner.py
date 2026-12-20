"""Generate the bilingual DigCastle README banner."""
from pathlib import Path
import re

from PIL import Image, ImageDraw, ImageFilter, ImageFont

ROOT = Path(__file__).resolve().parent.parent
VERSION = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "Cargo.toml").read_text(encoding="utf-8"), re.MULTILINE).group(1)
OUT = ROOT / "docs" / "screenshots" / "banner.png"
ICON = ROOT / "assets" / "icon.png"
FONTS = ROOT / "assets" / "fonts"

W, H = 1280, 400
img = Image.new("RGB", (W, H))
pix = img.load()
for y in range(H):
    for x in range(W):
        # Deep navy diagonal gradient with a soft cyan glow at the right.
        t = (x / W) * 0.55 + (y / H) * 0.45
        r = int(14 - 7 * t)
        g = int(30 - 15 * t)
        b = int(52 - 22 * t)
        glow = max(0.0, 1.0 - (((x - 1110) / 360) ** 2 + ((y - 40) / 300) ** 2))
        r += int(13 * glow)
        g += int(38 * glow)
        b += int(52 * glow)
        pix[x, y] = (r, g, b)

draw = ImageDraw.Draw(img)
# Subtle decorative rings on the right.
for radius, alpha in [(330, 24), (240, 30), (150, 38)]:
    layer = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    ld = ImageDraw.Draw(layer)
    ld.ellipse((1180 - radius, 30 - radius, 1180 + radius, 30 + radius), outline=(82, 214, 232, alpha), width=2)
    img.paste(Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB"))
draw = ImageDraw.Draw(img)

# Golden rule and top accent.
draw.rectangle((0, 0, W, 5), fill=(238, 188, 101))
draw.line((344, 72, 344, 330), fill=(238, 188, 101), width=2)

icon = Image.open(ICON).convert("RGBA").resize((224, 224), Image.Resampling.LANCZOS)
img.paste(icon, (72, 92), icon)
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


spaced("DigCastle", 382, 54, font_title, (238, 242, 250), spacing=2.0)
draw.text((388, 194), "Post-quantum file vault & security audit", font=font_tag, fill=(195, 214, 235))
draw.text((388, 242), "Post-kuantum dosya kasası & güvenlik denetimi", font=font_tr, fill=(134, 160, 190))
draw.line((388, 298, 1188, 298), fill=(40, 66, 96), width=1)
draw.text(
    (388, 318),
    "X25519 + ML-KEM-768   /   AES-256-GCM   /   Argon2id",
    font=font_mono,
    fill=(238, 188, 101),
)
draw.text(
    (388, 350),
    f"Rust  ·  Windows / macOS / Linux  ·  MIT  ·  v{VERSION}",
    font=ImageFont.truetype(str(FONTS / "Barlow-Regular.ttf"), 20),
    fill=(124, 147, 177),
)
OUT.parent.mkdir(parents=True, exist_ok=True)
img.save(OUT, optimize=True)
print(f"wrote {OUT} ({OUT.stat().st_size} bytes)")
