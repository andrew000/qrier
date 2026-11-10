"""Генерує icons/icon.png (RGBA 64×64) і icons/icon.ico (той самий PNG усередині ICO) без сторонніх
бібліотек. Значок — темно-синє коло з білою літерою-кільцем: заготовка до справжнього дизайну.
Запуск: python3 crates/qrier-desktop/icons/make-icons.py"""
import pathlib
import struct
import zlib

SIZE = 64
here = pathlib.Path(__file__).parent


def pixel(x, y):
    cx = cy = (SIZE - 1) / 2
    r = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
    if r > SIZE / 2 - 1:
        return (0, 0, 0, 0)
    if 13 <= r <= 19 or (x > cx + 6 and y > cy + 6 and abs((x - cx) - (y - cy)) < 3 and r < 26):
        return (255, 255, 255, 255)
    return (24, 52, 110, 255)


rows = b"".join(b"\0" + bytes(c for x in range(SIZE) for c in pixel(x, y)) for y in range(SIZE))


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 6, 0, 0, 0))
       + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))
(here / "icon.png").write_bytes(png)
ico = struct.pack("<HHH", 0, 1, 1) + struct.pack("<BBBBHHII", SIZE, SIZE, 0, 0, 1, 32, len(png), 22) + png
(here / "icon.ico").write_bytes(ico)
