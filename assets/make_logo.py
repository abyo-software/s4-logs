#!/usr/bin/env python3
"""Generate S4 Logs marketplace logos, reusing the shared S4 cat mark.

Brand family (see ../s4, ../s4-scan, ../s4mockapi): copper-bronze curled-cat
mark + a product-specific framing motif around it.

  S4         -> bare mark (the parent)
  S4 Scan    -> scanner viewfinder corner brackets
  S4 MockAPI -> curly braces { }
  S4 Logs    -> stacked log lines flanking the mark (a log stream)

Product name in dark slate, tagline in copper letterspaced caps — matching the
S4 Scan / s4mockapi commercial siblings.
"""
from PIL import Image, ImageDraw, ImageFont

SRC = "/home/y1/git/s4/assets/marketplace/s4-logo-square.png"
OUT = "/home/y1/git/s4-logs/assets/marketplace"

COPPER_DARK = (90, 46, 26)
COPPER = (164, 86, 48)
COPPER_LIGHT = (200, 127, 79)
SLATE = (58, 52, 60)
WHITE = (255, 255, 255)

QS_BOLD = "/usr/share/fonts/truetype/quicksand/Quicksand-Bold.ttf"
QS_MED = "/usr/share/fonts/truetype/quicksand/Quicksand-Medium.ttf"


def extract_mark():
    """Crop the cat spiral mark (above the 'S4' text) and key white->transparent."""
    im = Image.open(SRC).convert("RGBA")
    W, H = im.size
    px = im.load()
    # Bounding box of non-white pixels in the top region (mark sits above ~y=0.52H).
    top_limit = int(H * 0.52)
    minx, miny, maxx, maxy = W, H, 0, 0
    for y in range(0, top_limit):
        for x in range(0, W):
            r, g, b, a = px[x, y]
            if not (r > 244 and g > 244 and b > 244):
                minx, miny = min(minx, x), min(miny, y)
                maxx, maxy = max(maxx, x), max(maxy, y)
    pad = 6
    mark = im.crop((max(0, minx - pad), max(0, miny - pad),
                    min(W, maxx + pad), min(H, maxy + pad)))
    # white -> transparent (alpha ramps with darkness for clean anti-aliased edges)
    mp = mark.load()
    mw, mh = mark.size
    for y in range(mh):
        for x in range(mw):
            r, g, b, a = mp[x, y]
            lum = (r + g + b) / 3
            if lum > 250:
                mp[x, y] = (r, g, b, 0)
            elif lum > 220:
                mp[x, y] = (r, g, b, int(255 * (250 - lum) / 30))
    return mark


def loglines(draw, box, left_edge, right_edge, color, width):
    """Stacked horizontal 'log line' bars in the gutters either side of `box`.

    Reads as lines of a log file streaming through the mark. Bars alternate
    length (full / indented) like real log records, with rounded caps.
      box        = (x0, y0, x1, y1) bounds of the mark to flank
      left_edge  = outer x of the left gutter (bars are right-aligned to x0)
      right_edge = outer x of the right gutter (bars are left-aligned to x1)
    """
    x0, y0, x1, y1 = box
    n = 4
    gap = (y1 - y0) / (n - 1)
    left_w = x0 - left_edge
    right_w = right_edge - x1
    # length pattern (fraction of gutter), evoking varied log-record widths
    frac = [1.0, 0.62, 0.85, 0.5]
    r = width / 2
    for i in range(n):
        y = y0 + i * gap
        f = frac[i]
        for xa, xb in ((x0 - left_w * f, x0), (x1, x1 + right_w * f)):
            draw.line([(xa, y), (xb, y)], fill=color, width=width)
            for cx in (xa, xb):
                draw.ellipse([cx - r, y - r, cx + r, y + r], fill=color)


def build_square(transparent: bool):
    S = 900
    bg = (0, 0, 0, 0) if transparent else (*WHITE, 255)
    canvas = Image.new("RGBA", (S, S), bg)
    draw = ImageDraw.Draw(canvas)

    mark = extract_mark()
    # scale mark to ~ 360px tall, centered horizontally, near the top
    target_h = 360
    scale = target_h / mark.height
    mw, mh = int(mark.width * scale), int(mark.height * scale)
    mark = mark.resize((mw, mh), Image.LANCZOS)
    mx = (S - mw) // 2
    my = 95
    canvas.alpha_composite(mark, (mx, my))

    # log-line motif flanking the mark
    pad = 56
    margin = 78
    box = (mx - pad, my + 40, mx + mw + pad, my + mh - 40)
    loglines(draw, box, margin, S - margin, (*COPPER, 235), width=22)

    # product name "S4 Logs"
    name_font = ImageFont.truetype(QS_BOLD, 150)
    name = "S4 Logs"
    nw = draw.textlength(name, font=name_font)
    draw.text(((S - nw) / 2, 560), name, font=name_font, fill=(*SLATE, 255))

    # tagline
    tag_font = ImageFont.truetype(QS_MED, 40)
    letterspaced(draw, (0, 745), "CLOUDWATCH LOG-COST REDUCER",
                 tag_font, (*COPPER, 255), spacing=8, anchor_center_x=S / 2)

    suffix = "square-transparent" if transparent else "square"
    canvas.save(f"{OUT}/s4-logs-logo-{suffix}.png")
    return canvas


def letterspaced(draw, xy, text, font, fill, spacing, anchor_center_x=None):
    widths = [draw.textlength(c, font=font) for c in text]
    total = sum(widths) + spacing * (len(text) - 1)
    x = (anchor_center_x - total / 2) if anchor_center_x is not None else xy[0]
    y = xy[1]
    for c, w in zip(text, widths):
        draw.text((x, y), c, font=font, fill=fill)
        x += w + spacing
    return total


def build_wide():
    W, H = 1540, 480
    canvas = Image.new("RGBA", (W, H), (*WHITE, 255))
    draw = ImageDraw.Draw(canvas)

    mark = extract_mark()
    target_h = 300
    scale = target_h / mark.height
    mw, mh = int(mark.width * scale), int(mark.height * scale)
    mark = mark.resize((mw, mh), Image.LANCZOS)
    mx, my = 170, (H - mh) // 2
    canvas.alpha_composite(mark, (mx, my))

    # log-line motif: short stacked bars in the left gutter (logs flowing in)
    n = 4
    frac = [1.0, 0.6, 0.82, 0.5]
    y0, y1 = my + 34, my + mh - 34
    gap = (y1 - y0) / (n - 1)
    xb = mx - 34
    maxlen = 96
    for i in range(n):
        y = y0 + i * gap
        xa = xb - maxlen * frac[i]
        draw.line([(xa, y), (xb, y)], fill=(*COPPER, 235), width=18)
        r = 9
        for cx in (xa, xb):
            draw.ellipse([cx - r, y - r, cx + r, y + r], fill=(*COPPER, 235))

    tx = mx + mw + 120
    name_font = ImageFont.truetype(QS_BOLD, 150)
    draw.text((tx, 120), "S4 Logs", font=name_font, fill=(*SLATE, 255))
    tag_font = ImageFont.truetype(QS_MED, 40)
    letterspaced(draw, (tx + 6, 300), "CLOUDWATCH LOG-COST REDUCER",
                 tag_font, (*COPPER, 255), spacing=7)
    canvas.save(f"{OUT}/s4-logs-logo-wide.png")
    return canvas


if __name__ == "__main__":
    import os
    os.makedirs(OUT, exist_ok=True)
    build_square(False)
    build_square(True)
    build_wide()
    print("logos written to", OUT)
