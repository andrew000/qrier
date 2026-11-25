"""Вектори HKDF-SHA-256 (RFC 5869, A.1–A.3) і HMAC-SHA-256 (RFC 4231, 4.2–4.8) з тексту RFC у JSON.

Запуск: python3 -I vectors/parse_rfcs.py <rfc5869.txt> <rfc4231.txt> <каталог виходу>
"""

import json
import re
import sys
from pathlib import Path


def clean(text):
    out = []
    for line in text.splitlines():
        line = line.replace("\f", "")
        if re.match(r"^(RFC \d+|Krawczyk|Nystrom)\b", line):
            continue
        out.append(line)
    return out


def rfc5869(text):
    lines = clean(text)
    cases = []
    for i, line in enumerate(lines):
        m = re.match(r"^A\.(\d)\.  Test Case \d", line)
        if not m or int(m.group(1)) > 3:
            continue
        case, field = {}, None
        for line2 in lines[i + 1:]:
            if re.match(r"^A\.\d\.", line2):
                break
            m2 = re.match(r"^   (Hash|IKM|salt|info|L|PRK|OKM)\s*=\s*(.*)$", line2)
            if m2:
                field, value = m2.group(1), m2.group(2)
                if field == "Hash":
                    continue
                if field == "L":
                    case["L"] = int(value)
                    field = None
                    continue
                case[field] = "" if value.startswith("(0 octets)") else re.sub(r"\s*\(\d+ octets\)", "", value).removeprefix("0x")
                continue
            m3 = re.match(r"^\s{10,}([0-9a-f]+)(\s*\(\d+ octets\))?\s*$", line2)
            if field and m3:
                case[field] += m3.group(1)
            elif line2.strip():
                field = None
        cases.append(case)
    return cases


def rfc4231(text):
    lines = clean(text)
    cases = []
    for i, line in enumerate(lines):
        m = re.match(r"^4\.(\d)\.  Test Case (\d)$", line)
        if not m:
            continue
        case, field = {"case": int(m.group(2))}, None
        for line2 in lines[i + 1:]:
            if re.match(r"^4\.\d\.  Test Case", line2) or line2.startswith("5."):
                break
            m2 = re.match(r"^   (Key|Data|HMAC-SHA-224|HMAC-SHA-256|HMAC-SHA-384|HMAC-SHA-512)\s*=?\s+([0-9a-f]+)", line2)
            if m2:
                field = m2.group(1)
                case[field] = m2.group(2)
                continue
            m3 = re.match(r"^\s{15,}([0-9a-f]+)", line2)
            if field and m3:
                case[field] += m3.group(1)
            elif line2.strip() and not line2.strip().startswith("("):
                field = None
        cases.append({"case": case["case"], "key": case["Key"], "data": case["Data"], "mac": case["HMAC-SHA-256"]})
    return cases


a = rfc5869(Path(sys.argv[1]).read_text(encoding="utf-8"))
b = rfc4231(Path(sys.argv[2]).read_text(encoding="utf-8"))
out = Path(sys.argv[3])
(out / "rfc5869-sha256.json").write_text(json.dumps(a, indent=1) + "\n", encoding="utf-8")
(out / "rfc4231-sha256.json").write_text(json.dumps(b, indent=1) + "\n", encoding="utf-8")
for c in a:
    print("5869", {k: (len(v) // 2 if isinstance(v, str) else v) for k, v in c.items()})
for c in b:
    print("4231", c["case"], len(c["key"]) // 2, len(c["data"]) // 2, len(c["mac"]) // 2)
