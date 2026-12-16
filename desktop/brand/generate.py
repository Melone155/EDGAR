"""Erzeugt alle Logo-Dateien des Projekts aus einer Beschreibung (benötigt Pillow).

    python desktop/brand/generate.py
"""
import io
import pathlib
import struct

from PIL import Image, ImageDraw

HERE = pathlib.Path(__file__).parent
ROOT = HERE.parent.parent
DARK, WHITE, BLUE = "#1c2021", "#ffffff", "#3cc3fa"
CLEAR = (0, 0, 0, 0)


def mark(size, height):
    """Rechtecke (x, y, b, h, Farbe) des Zeichens auf ganzen Pixeln, mittig in size."""
    bar = round(height * 0.2485)
    gap = max(1, round(height * 0.1275))
    h = 3 * bar + 2 * gap
    w = round(h * 0.83)
    x, y = (size - w) // 2, (size - h) // 2
    right = x + bar + max(1, round(height * 0.1535))
    rw = x + w - right
    return [
        (x, y, bar, h, WHITE),
        (x, y + h - bar, w, bar, WHITE),
        (right, y, rw, bar, BLUE),
        (right, y + bar + gap, rw, bar, WHITE),
    ]


def tile(size):
    """Programmsymbol: dunkles Quadrat mit runden Ecken. Das Zeichen ist größer als im
    Original, damit es in der Taskleiste (16 px) lesbar bleibt."""
    big = Image.new("RGBA", (size * 8, size * 8), CLEAR)
    ImageDraw.Draw(big).rounded_rectangle((0, 0, size * 8 - 1, size * 8 - 1), radius=size * 8 // 6, fill=DARK)
    img = big.resize((size, size), Image.LANCZOS)
    d = ImageDraw.Draw(img)
    for x, y, w, h, c in mark(size, size * 0.66):
        d.rectangle((x, y, x + w - 1, y + h - 1), fill=c)
    return img


def svg():
    rects = "".join(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" fill="{c}"/>' for x, y, w, h, c in mark(512, 512 * 0.62))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="86" fill="{DARK}"/>'
            f"{rects}</svg>\n")


def ico(sizes):
    blobs = []
    for s in sizes:
        b = io.BytesIO()
        tile(s).save(b, "PNG")
        blobs.append(b.getvalue())
    head, off = struct.pack("<HHH", 0, 1, len(sizes)), 6 + 16 * len(sizes)
    for s, b in zip(sizes, blobs):
        head += struct.pack("<BBBBHHII", s % 256, s % 256, 0, 0, 1, 32, len(b), off)
        off += len(b)
    return head + b"".join(blobs)


def menubar():
    """macOS färbt Vorlagenbilder selbst ein: nur schwarz und durchsichtig."""
    img = Image.new("RGBA", (44, 44), CLEAR)
    d = ImageDraw.Draw(img)
    for x, y, w, h, _ in mark(44, 34):
        d.rectangle((x, y, x + w - 1, y + h - 1), fill="black")
    return img


(HERE / "icon.ico").write_bytes(ico([16, 20, 24, 32, 40, 48, 64, 256]))
tile(256).save(HERE / "icon.png", optimize=True)
tile(1024).save(HERE / "icon.icns")
menubar().save(HERE / "menubar.png", optimize=True)
for p in ("docs/images/logo.svg", "web/app/src/logo.svg", "desktop/admin/launcher/logo.svg", "desktop/kiosk/frontend/logo.svg"):
    (ROOT / p).write_text(svg(), encoding="utf-8", newline="\n")
