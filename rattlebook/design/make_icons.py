"""Pixel-art favicon for Rattlebook: an open book with a symbol on its pages.

Everything is drawn on a small grid (16x16 and 32x32) and scaled with nearest-neighbour,
so pixels stay crisp. Run: python3 make_icons.py OUTDIR
"""
import sys
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

PAL = {
    "O": (38, 22, 16, 255),      # outline
    "c": (122, 56, 24, 255),     # cover
    "C": (160, 78, 32, 255),     # cover highlight
    "d": (88, 38, 16, 255),      # cover shadow
    "p": (247, 234, 204, 255),   # page
    "s": (222, 199, 152, 255),   # page shade
    "e": (196, 168, 118, 255),   # page edge lines
    "#": (232, 116, 26, 255),    # symbol (site accent)
    "h": (255, 170, 80, 255),    # symbol highlight
    "o": (120, 48, 12, 255),     # symbol outline
}

# Symbols, drawn as text. '.' is transparent. Centred on the spread.
SYMBOLS_32 = {
    "check": [
        "...........oo",
        "..........o#ho",
        ".........o##o.",
        "........o##o..",
        ".oo....o##o...",
        "o#ho..o##o....",
        ".o##oo##o.....",
        "..o####o......",
        "...o##o.......",
        "....oo........",
    ],
    "lambda": [
        ".oooo.....",
        "o#hh#o....",
        ".oo##o....",
        "...o##o...",
        "...o##o...",
        "..o####o..",
        ".o##oo##o.",
        "o##o..o##o",
        "o##o..o##o",
        ".oo....oo.",
    ],
    "turnstile": [
        ".oo.........",
        "o#ho........",
        "o##o........",
        "o##oooooooo.",
        "o#hhhhhhhh#o",
        "o##########o",
        "o##oooooooo.",
        "o##o........",
        "o##o........",
        ".oo.........",
    ],
}

SYMBOLS_16 = {
    "check": [
        "......#",
        ".....##",
        "#...##.",
        "##.##..",
        ".###...",
        "..#....",
    ],
    "lambda": [
        "##...",
        ".##..",
        "..#..",
        ".###.",
        "##.##",
        "#...#",
    ],
    "turnstile": [
        "#.....",
        "#.....",
        "######",
        "#.....",
        "#.....",
    ],
}


def book(size):
    """Return a size x size grid (palette keys or None) with an open book seen from the front."""
    g = [[None] * size for _ in range(size)]

    def put(x, y, k):
        if 0 <= x < size and 0 <= y < size:
            g[y][x] = k

    if size == 32:
        lx0, lx1, rx0, rx1 = 2, 15, 16, 29
        top0, sag, height, thick, edges = 5, 4, 18, 2, 2
    else:
        lx0, lx1, rx0, rx1 = 1, 7, 8, 14
        top0, sag, height, thick, edges = 2, 2, 10, 1, 1

    def top(x):
        # 0 at the outer edge, 1 at the spine; pages curl down towards the spine.
        if x <= lx1:
            t = (x - lx0) / max(1, lx1 - lx0)
        else:
            t = (rx1 - x) / max(1, rx1 - rx0)
        return top0 + round(sag * t ** 1.7)

    # Cover: peeks out one pixel at the sides and `thick` pixels under the pages.
    for x in range(lx0 - 1, rx1 + 2):
        cx = min(max(x, lx0), rx1)
        y0 = top(cx) + 2
        y1 = top(cx) + height - 1 + thick
        for y in range(y0, y1 + 1):
            k = "d" if y == y1 else ("C" if x in (lx0 - 1, rx1 + 1) else "c")
            put(x, y, k)

    # Pages.
    for x in range(lx0, rx1 + 1):
        t = top(x)
        for y in range(t, t + height):
            k = "p"
            if x in (lx1, rx0):
                k = "s"  # the gutter
            elif x in (lx0, rx1) and size == 32:
                k = "s"  # page edge shading
            if y >= t + height - edges:
                k = "e"
            put(x, y, k)

    # Outline around everything.
    filled = [[g[y][x] is not None for x in range(size)] for y in range(size)]
    for y in range(size):
        for x in range(size):
            if filled[y][x]:
                continue
            for dx, dy in ((1, 0), (-1, 0), (0, 1), (0, -1)):
                nx, ny = x + dx, y + dy
                if 0 <= nx < size and 0 <= ny < size and filled[ny][nx]:
                    g[y][x] = "O"
                    break
    centre_y = top0 + (sag // 2) + (height - edges) // 2
    return g, (lx0, rx1, centre_y)


def stamp(g, art, cx, cy):
    h = len(art)
    w = max(len(r) for r in art)
    x0 = cx - w // 2
    y0 = cy - h // 2
    for j, row in enumerate(art):
        for i, ch in enumerate(row):
            if ch != ".":
                g[y0 + j][x0 + i] = ch


def render(symbol, size):
    g, (lx0, rx1, cy) = book(size)
    art = (SYMBOLS_32 if size == 32 else SYMBOLS_16)[symbol]
    cx = (lx0 + rx1 + 1) // 2
    stamp(g, art, cx, cy)
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    px = img.load()
    for y in range(size):
        for x in range(size):
            if g[y][x]:
                px[x, y] = PAL[g[y][x]]
    return img


def preview(outdir):
    names = list(SYMBOLS_32)
    W, H = 1500, 300 * len(names) + 80
    sheet = Image.new("RGB", (W, H), (245, 243, 238))
    d = ImageDraw.Draw(sheet)
    try:
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 28)
        small = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 18)
    except OSError:
        font = small = ImageFont.load_default()
    d.text((40, 24), "Rattlebook favicon options", fill=(30, 30, 30), font=font)
    for i, name in enumerate(names):
        y = 80 + i * 300
        d.text((40, y + 10), f"{i + 1}. {name}", fill=(30, 30, 30), font=font)
        big = render(name, 32).resize((256, 256), Image.NEAREST)
        sheet.paste(big, (40, y + 40), big)
        x = 340
        for s, scale in ((32, 4), (16, 4), (32, 2), (16, 2), (32, 1), (16, 1)):
            im = render(name, s).resize((s * scale, s * scale), Image.NEAREST)
            sheet.paste(im, (x, y + 160 - im.height // 2), im)
            d.text((x, y + 250), f"{s}px x{scale}", fill=(90, 90, 90), font=small)
            x += max(s * scale, 70) + 40
        # A fake browser tab, light and dark, at real 16px size (scaled 2x for visibility).
        for j, (bg, fg) in enumerate((((255, 255, 255), (40, 40, 40)), ((40, 42, 46), (230, 230, 230)))):
            tx, ty = 1040, y + 60 + j * 90
            d.rounded_rectangle((tx, ty, tx + 420, ty + 64), 12, fill=bg, outline=(200, 200, 200))
            ic = render(name, 16).resize((32, 32), Image.NEAREST)
            sheet.paste(ic, (tx + 16, ty + 16), ic)
            d.text((tx + 62, ty + 20), "Rattlebook - Introduction", fill=fg, font=small)
    sheet.save(outdir / "favicon-options.png")


if __name__ == "__main__":
    out = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    out.mkdir(parents=True, exist_ok=True)
    preview(out)
    for name in SYMBOLS_32:
        for s in (16, 32):
            render(name, s).save(out / f"{name}-{s}.png")
    print("ok")
