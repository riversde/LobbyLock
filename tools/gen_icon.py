#!/usr/bin/env python3
"""Draw the LobbyLock icon (shield + ping arcs) and save a multi-size .ico and a PNG for the web UI.
Usage: python3 -I gen_icon.py <out.ico> <out.png>
"""
import sys
from PIL import Image, ImageDraw

def draw(size):
    s = size * 4  # supersample
    im = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    # rounded dark tile
    d.rounded_rectangle([0, 0, s - 1, s - 1], radius=int(s * 0.22), fill=(13, 19, 32, 255))
    # shield
    cx, top, w = s / 2, s * 0.14, s * 0.58
    shield = [(cx - w / 2, top + s * 0.06), (cx, top), (cx + w / 2, top + s * 0.06),
              (cx + w / 2, top + s * 0.38), (cx, top + s * 0.72), (cx - w / 2, top + s * 0.38)]
    d.polygon(shield, fill=(60, 240, 160, 255))
    inner = [(x * 0.82 + cx * 0.18, y * 0.82 + (top + s * 0.36) * 0.18) for x, y in shield]
    d.polygon(inner, fill=(13, 19, 32, 255))
    # ping arcs + dot
    ox, oy = cx, top + s * 0.48
    for i, r in enumerate((0.09, 0.17, 0.25)):
        rr = s * r
        d.arc([ox - rr, oy - rr, ox + rr, oy + rr], start=225, end=315, fill=(60, 240, 160, 255), width=max(2, int(s * 0.045)))
    dot = s * 0.045
    d.ellipse([ox - dot, oy - dot, ox + dot, oy + dot], fill=(76, 201, 255, 255))
    return im.resize((size, size), Image.LANCZOS)

big = draw(256)
big.save(sys.argv[1], sizes=[(16, 16), (20, 20), (24, 24), (32, 32), (40, 40), (48, 48), (64, 64), (128, 128), (256, 256)])
draw(128).save(sys.argv[2])
print("ok")
