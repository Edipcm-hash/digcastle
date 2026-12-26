"""Generate the DigCastle app icon (PNG + ICO) with Pillow.

Sweet Paranoia–inspired sweet-neon look: deep aubergine tile, candy-gradient
castle (pink -> violet -> cyan -> lime), lemon keyhole and tiny sparkles.
"""
from pathlib import Path
import math

from PIL import Image, ImageDraw, ImageFilter

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets"
OUT.mkdir(exist_ok=True)
S = 1024
img = Image.new("RGBA", (S, S), (0, 0, 0, 0))


def lerp(a, b, t):
    return int(round(a + (b - a) * t))


def gradient(t, stops):
    """Interpolate an RGB colour from [(position, (r, g, b)), ...]."""
    t = max(0.0, min(1.0, t))
    for (p0, c0), (p1, c1) in zip(stops, stops[1:]):
        if t <= p1:
            local = (t - p0) / max(0.0001, p1 - p0)
            return tuple(lerp(c0[i], c1[i], local) for i in range(3))
    return stops[-1][1]


# Diagonal aubergine gradient with a soft pink glow top-right and violet glow
# bottom-left inside a rounded tile.
bg = Image.new("RGBA", (S, S))
pix = bg.load()
for y in range(S):
    t = y / (S - 1)
    for x in range(S):
        u = x / (S - 1)
        k = min(1.0, t * 0.7 + u * 0.3)
        r = lerp(38, 12, k)
        g = lerp(20, 8, k)
        b = lerp(76, 28, k)
        pink_glow = max(0.0, 1.0 - (((x - 840) / 430) ** 2 + ((y - 160) / 390) ** 2))
        violet_glow = max(0.0, 1.0 - (((x - 170) / 380) ** 2 + ((y - 890) / 360) ** 2))
        r += int(34 * pink_glow) + int(30 * violet_glow)
        g += int(10 * pink_glow) + int(10 * violet_glow)
        b += int(24 * pink_glow) + int(42 * violet_glow)
        pix[x, y] = (min(r, 255), min(g, 255), min(b, 255), 255)
mask = Image.new("L", (S, S), 0)
ImageDraw.Draw(mask).rounded_rectangle((40, 40, S - 40, S - 40), radius=230, fill=255)
img.paste(bg, (0, 0), mask)

# Gradient neon ring around the tile (pink -> violet -> cyan -> lime).
ring_mask = Image.new("L", (S, S), 0)
ring_draw = ImageDraw.Draw(ring_mask)
ring_draw.rounded_rectangle((40, 40, S - 40, S - 40), radius=230, fill=255)
ring_draw.rounded_rectangle((58, 58, S - 58, S - 58), radius=214, fill=0)
ring = Image.new("RGBA", (S, S))
rpx = ring.load()
stops = [
    (0.0, (255, 111, 216)),
    (0.38, (199, 125, 255)),
    (0.72, (87, 226, 236)),
    (1.0, (185, 255, 102)),
]
for y in range(S):
    for x in range(S):
        u = (x / (S - 1)) * 0.68 + (y / (S - 1)) * 0.32
        rpx[x, y] = (*gradient(u, stops), 255)
img.paste(ring, (0, 0), ring_mask)

# Castle mask.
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

# Castle: horizontal sweet-neon gradient with a soft top-left shine.
candy = Image.new("RGBA", (S, S))
cpx = candy.load()
castle_stops = [
    (0.0, (255, 111, 216)),
    (0.36, (211, 125, 255)),
    (0.68, (87, 226, 236)),
    (1.0, (185, 255, 102)),
]
for y in range(S):
    for x in range(S):
        u = x / (S - 1)
        r, g, b = gradient(u, castle_stops)
        shine = max(0.0, 1.0 - ((x - 390) ** 2 + (y - 235) ** 2) / 520000.0)
        cpx[x, y] = (
            min(r + int(26 * shine), 255),
            min(g + int(26 * shine), 255),
            min(b + int(26 * shine), 255),
            255,
        )
img.paste(candy, (0, 0), castle_mask)
draw = ImageDraw.Draw(img)

# Soft violet glow over the castle base to make the tile feel luminous.
glow_mask = castle_mask.filter(ImageFilter.GaussianBlur(18))
glow = Image.new("RGBA", (S, S), (111, 80, 200, 72))
img = Image.alpha_composite(img, Image.composite(glow, Image.new("RGBA", (S, S), (0, 0, 0, 0)), glow_mask))
draw = ImageDraw.Draw(img)

# Deep aubergine doorway with a lemon-gold keyhole.
draw.rounded_rectangle((430, 500, 594, 792), radius=82, fill=(20, 11, 42, 255))
draw.rectangle((430, 690, 594, 792), fill=(20, 11, 42, 255))
draw.ellipse((480, 572, 544, 636), fill=(255, 209, 102, 255))
draw.polygon([(496, 620), (528, 620), (538, 704), (486, 704)], fill=(255, 209, 102, 255))
# Luminous mint base line.
draw.rounded_rectangle((274, 818, 750, 840), radius=11, fill=(185, 255, 102, 220))


def star(cx, cy, radius, points=4, inner=0.28):
    vertex = []
    for i in range(points * 2):
        angle = -90 + i * 180 / points
        r = radius if i % 2 == 0 else radius * inner
        vertex.append((cx + r * math.cos(math.radians(angle)),
                       cy + r * math.sin(math.radians(angle))))
    return vertex


# Little sparkles and candy dots.
draw.polygon(star(820, 170, 48), fill=(255, 209, 102, 255))
draw.ellipse((856, 618, 890, 652), fill=(87, 226, 236, 240))
draw.ellipse((132, 600, 158, 626), fill=(255, 111, 216, 240))
draw.ellipse((177, 224, 203, 250), fill=(185, 255, 102, 230))
draw.polygon(star(128, 520, 22), fill=(199, 125, 255, 230))

final = img.resize((512, 512), Image.Resampling.LANCZOS)
final.save(OUT / "icon.png")
final.save(OUT / "icon.ico", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
print(f"wrote {OUT / 'icon.png'} and {OUT / 'icon.ico'}")
