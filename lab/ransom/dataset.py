#!/usr/bin/env python3
"""Datos de prueba del lab de ransomware: 400 documentos válidos (pdf, docx, jpg, png, txt) en 10 carpetas."""
import io
import os
import random
import sys
import zipfile


def doc(rng: random.Random, ext: str) -> bytes:
    if ext == ".pdf":
        return b"%PDF-1.4\n" + b"x" * rng.randint(4000, 30000) + b"\n%%EOF\n"
    if ext == ".docx":
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("word/document.xml", "texto " * rng.randint(500, 4000))
        return b.getvalue()
    if ext == ".jpg":
        return b"\xff\xd8\xff\xe0" + bytes(rng.randrange(256) for _ in range(rng.randint(4000, 20000)))
    if ext == ".png":
        return b"\x89PNG\r\n\x1a\n" + bytes(rng.randrange(256) for _ in range(rng.randint(4000, 20000)))
    return ("linea de texto " * rng.randint(200, 2000)).encode()


def main() -> int:
    top = sys.argv[1]
    rng = random.Random(7)
    for i in range(10):
        os.makedirs(f"{top}/carpeta{i}", exist_ok=True)
        for j in range(40):
            ext = rng.choice([".pdf", ".docx", ".jpg", ".png", ".txt"])
            with open(f"{top}/carpeta{i}/documento{j}{ext}", "wb") as f:
                f.write(doc(rng, ext))
    return 0


if __name__ == "__main__":
    sys.exit(main())
