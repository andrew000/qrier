"""Вектори X-Wing з тексту двох чернеток IETF у JSON.

Запуск (з каталогу спайка): python3 -I vectors/parse_drafts.py <draft-connolly-cfrg-xwing-kem-11.txt>
<draft-irtf-cfrg-concrete-hybrid-kems-04.txt> <каталог виходу>

Текст чернетки розбитий на сторінки: рядки колонтитулів («Internet-Draft …», «Connolly, et al. …
[Page N]», символ \f) викидаються, а шістнадцяткове значення поля може тягнутися на кілька рядків.
"""

import json
import re
import sys
from pathlib import Path

HEX = re.compile(r"^[0-9a-fA-F]+$")


def body_lines(text, start, end):
    lines = []
    for line in text.splitlines()[start:end]:
        line = line.replace("\f", "")
        if line.startswith(("Internet-Draft", "Connolly")):
            continue
        lines.append(line)
    return lines


def xwing_draft(text):
    """Додаток C чернетки X-Wing: поля `seed sk pk eseed ct ss` через пропуск, значення може йти рядком нижче."""
    all_lines = text.splitlines()
    start = next(i for i, l in enumerate(all_lines) if l.startswith("Appendix C.  Test vectors"))
    end = next(i for i, l in enumerate(all_lines) if l.startswith("Appendix D."))
    vectors, current, field = [], None, None
    for line in body_lines(text, start + 1, end):
        parts = line.split()
        if not parts:
            continue
        if not line.startswith(" ") and parts[0].isalpha() and (len(parts) == 1 or HEX.match(parts[1])):
            field = parts[0]
            if field == "seed":
                current = {}
                vectors.append(current)
            if current is None:
                continue
            current[field] = parts[1] if len(parts) > 1 else ""
        elif field and current is not None and all(HEX.match(p) for p in parts):
            current[field] += "".join(parts)
    return vectors


def concrete_draft(text):
    """Додаток B.2 (MLKEM768-X25519): поля `name = hex` з продовженням рядками з відступом."""
    all_lines = text.splitlines()
    starts = [i for i, l in enumerate(all_lines) if l.startswith("B.2.  MLKEM768-X25519")]
    start = starts[-1]
    end = next(i for i, l in enumerate(all_lines) if i > start and l.startswith("B.3."))
    vectors, current, field = [], None, None
    for line in body_lines(text, start + 1, end):
        m = re.match(r"^\s+([a-z_]+) = ([0-9a-fA-F]+)\s*$", line)
        if m:
            field = m.group(1)
            if field == "seed":
                current = {}
                vectors.append(current)
            current[field] = m.group(2)
            continue
        parts = line.split()
        if field and parts and all(HEX.match(p) for p in parts):
            current[field] += "".join(parts)
        elif parts:
            field = None
    return vectors


def main():
    xwing, concrete, out = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
    a = xwing_draft(xwing.read_text(encoding="utf-8"))
    b = concrete_draft(concrete.read_text(encoding="utf-8"))
    for name, vectors in (("xwing-draft-11.json", a), ("concrete-hybrid-kems-04-mlkem768-x25519.json", b)):
        for v in vectors:
            for key, value in v.items():
                if len(value) % 2:
                    raise SystemExit(f"{name}: непарна довжина поля {key}")
        (out / name).write_text(json.dumps(vectors, indent=1) + "\n", encoding="utf-8")
        print(name, len(vectors), "векторів, поля:", sorted({k for v in vectors for k in v}),
              "довжини:", {k: len(v[k]) // 2 for k in vectors[0]})


main()
