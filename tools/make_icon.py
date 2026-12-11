"""Рисует crowdsec_waf/icon.png (128x128) в стиле APT Manager: тёмное окно с точками
заголовка и зелёным щитом с галочкой. Нужен Pillow. Рисуем в 1024 и уменьшаем, чтобы края были ровными."""
import os

from PIL import Image, ImageDraw

S = 1024
OUT_SIZE = 128
GREEN = (32, 165, 58)
BODY = (37, 41, 51)
TITLEBAR = (52, 58, 72)
DOTS = [(255, 95, 86), (255, 189, 46), (39, 201, 63)]


def shield(cx, top, w, h):
    """Контур щита: прямой верх, бока вниз, плавное сужение к острию."""
    pts = []
    half = w / 2
    pts.append((cx - half, top))
    pts.append((cx + half, top))
    steps = 24
    for i in range(steps + 1):  # правый бок: прямо до 45%, дальше дугой к острию
        t = i / steps
        y = top + h * 0.45 + h * 0.55 * t
        x = cx + half * (1 - t ** 1.6)
        pts.append((x, y))
    for i in range(steps, -1, -1):
        t = i / steps
        y = top + h * 0.45 + h * 0.55 * t
        x = cx - half * (1 - t ** 1.6)
        pts.append((x, y))
    return pts


def draw():
    img = Image.new('RGBA', (S, S), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([40, 40, S - 40, S - 40], 200, fill=TITLEBAR)
    d.rounded_rectangle([40, 190, S - 40, S - 40], 200, fill=BODY)
    d.rectangle([40, 190, S - 40, 400], fill=BODY)
    for i, c in enumerate(DOTS):
        d.ellipse([150 + i * 90, 95, 210 + i * 90, 155], fill=c)
    d.polygon(shield(S / 2, 290, 470, 600), fill=GREEN)
    d.line([(392, 590), (480, 680), (640, 500)], fill=(255, 255, 255), width=64, joint='curve')
    for x, y in ((392, 590), (640, 500)):
        d.ellipse([x - 32, y - 32, x + 32, y + 32], fill=(255, 255, 255))
    return img.resize((OUT_SIZE, OUT_SIZE), Image.LANCZOS)


if __name__ == '__main__':
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'crowdsec_waf', 'icon.png')
    draw().save(out, optimize=True)
    print(os.path.abspath(out))
