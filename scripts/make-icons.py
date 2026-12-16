"""Generate webOS app icons for the LG VPN app (no external assets)."""
import os
from PIL import Image, ImageDraw, ImageFont

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app")
SS = 4  # supersampling


def shield_points(w, h, cx, cy, scale):
    """Symmetric shield: flat top with a small peak, curved sides to a point."""
    left = cx - 0.60 * scale
    right = cx + 0.60 * scale
    top = cy - 0.70 * scale
    shoulder = cy + 0.05 * scale
    bottom = cy + 0.82 * scale
    n = 14

    pts = [(left, top), (cx, top - 0.10 * scale), (right, top), (right, shoulder)]
    curve = []
    for i in range(1, n + 1):
        t = float(i) / n
        x = right + (cx - right) * (t ** 1.6)
        y = shoulder + (bottom - shoulder) * (t ** 0.72)
        curve.append((x, y))
    pts.extend(curve)
    # Mirror the right side to guarantee a symmetric silhouette.
    for x, y in reversed(curve):
        pts.append((2 * cx - x, y))
    return pts


def make(size, path, with_text):
    w = h = size * SS
    img = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    radius = int(w * 0.235)
    d.rounded_rectangle([0, 0, w - 1, h - 1], radius=radius, fill=(15, 19, 26, 255))
    # subtle top-left glow
    glow = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    gd = ImageDraw.Draw(glow)
    gd.ellipse([-w * 0.35, -h * 0.4, w * 1.05, h * 0.55], fill=(76, 154, 255, 26))
    img = Image.alpha_composite(img, glow)
    d = ImageDraw.Draw(img)

    cx, cy = w / 2.0, h / 2.0
    scale = w * 0.30
    pts = shield_points(w, h, cx, cy - h * 0.02, scale)
    d.polygon(pts, fill=(76, 154, 255, 255))

    # check mark
    lw = max(2, int(w * 0.055))
    d.line([(cx - 0.30 * scale, cy + 0.02 * scale),
            (cx - 0.07 * scale, cy + 0.26 * scale),
            (cx + 0.34 * scale, cy - 0.24 * scale)],
           fill=(255, 255, 255, 255), width=lw, joint="curve")

    if with_text:
        try:
            font = ImageFont.truetype("C:/Windows/Fonts/segoeuib.ttf", int(w * 0.115))
        except Exception:
            font = ImageFont.load_default()
        text = "VPN"
        try:
            tw = d.textlength(text, font=font)
        except Exception:
            tw = w * 0.3
        d.text((cx - tw / 2.0, h * 0.865), text, font=font, fill=(232, 238, 247, 255))

    img = img.resize((size, size), Image.LANCZOS)
    img.save(path, "PNG")
    print("wrote", path, size)


if __name__ == "__main__":
    make(80, os.path.join(OUT, "icon.png"), False)
    make(130, os.path.join(OUT, "largeIcon.png"), False)
    make(400, os.path.join(OUT, "preview.png"), True)
