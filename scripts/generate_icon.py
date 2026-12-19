"""Generate the DigCastle app icon (PNG + ICO) with Pillow."""
from pathlib import Path
from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets"
OUT.mkdir(exist_ok=True)
S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))


def lerp(a, b, t):
    return int(round(a + (b - a) * t))


# Vertical navy gradient inside a rounded tile.
bg = Image.new("RGBA", (S, S))
pix = bg.load()
for y in range(S):
    t = y / (S - 1)
    for x in range(S):
        u = x / (S - 1)
        k = min(1.0, t * 0.8 + u * 0.2)
        pix[x, y] = (lerp(20, 7, k), lerp(40, 17, k), lerp(68, 31, k), 255)
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle((40, 40, S - 40, S - 40), radius=230, fill=255)
img.paste(bg, (0, 0), mask)

draw = ImageDraw.Draw(img)
# Soft gold tile border.
draw.rounded_rectangle((52, 52, S - 52, S - 52), radius=220, outline=(222, 174, 94, 210), width=12)

# Gold castle: gradient bands clipped by the castle mask.
castle_mask = Image.new("L", (S, S), 0)
cmd = ImageDraw.Draw(castle_mask)
# Side towers.
cmd.rounded_rectangle((170, 410, 340, 790), radius=24, fill=255)
cmd.rounded_rectangle((684, 410, 854, 790), radius=24, fill=255)
# Central keep.
cmd.rounded_rectangle((330, 288, 694, 790), radius=30, fill=255)
# Crenellations - side towers.
for x in (170, 226, 282):
    cmd.rounded_rectangle((x, 338, x + 42, 426), radius=10, fill=255)
for x in (684, 740, 796):
    cmd.rounded_rectangle((x, 338, x + 42, 426), radius=10, fill=255)
# Crenellations - central keep.
for x in (352, 462, 572):
    cmd.rounded_rectangle((x, 220, x + 100, 318), radius=16, fill=255)
# Wedge between central merlons is background.
for x in (452, 562):
    cmd.rectangle((x, 220, x + 10, 318), fill=0)

gold = Image.new("RGBA", (S, S))
gpx = gold.load()
for y in range(S):
    t = max(0.0, min(1.0, (y - 200) / 620))
    for x in range(S):
        shine = max(0.0, 1.0 - ((x - 410) ** 2 + (y - 260) ** 2) / 420000.0)
        r = lerp(248, 196, t) + int(22 * shine)
        g = lerp(207, 139, t) + int(18 * shine)
        b = lerp(122, 62, t) + int(8 * shine)
        gpx[x, y] = (min(r, 255), min(g, 255), min(b, 255), 255)
img.paste(gold, (0, 0), castle_mask)
draw = ImageDraw.Draw(img)

# Deep navy doorway with a cyan shield/keyhole hint.
draw.rounded_rectangle((430, 500, 594, 792), radius=82, fill=(9, 22, 39, 255))
draw.rectangle((430, 690, 594, 792), fill=(9, 22, 39, 255))
draw.ellipse((480, 572, 544, 636), fill=(83, 216, 232, 255))
draw.polygon([(496, 620), (528, 620), (538, 704), (486, 704)], fill=(83, 216, 232, 255))
# Horizontal light accents at the base.
draw.rounded_rectangle((274, 818, 750, 840), radius=11, fill=(83, 216, 232, 190))

# Gentle glow behind the castle.
glow = img.filter(ImageFilter.GaussianBlur(1.2))
final = Image.alpha_composite(glow, img) if False else img
final = final.resize((512, 512), Image.Resampling.LANCZOS)
final.save(OUT / "icon.png")
final.save(OUT / "icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print(f"wrote {OUT / 'icon.png'} and {OUT / 'icon.ico'}")
