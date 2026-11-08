"""Вартість зустрічі від розміру сховищ: графік для docs/research/simulation.md.

Вхід: timing-<зерно>.csv симулятора (стовпці start_s, a, b, meeting_us, transfers, journal_us,
bundles_a, bundles_b). Вихід: PDF і SVG поряд із вхідним файлом. Перший рядок CSV (сценарій, зерно,
commit) іде в заголовок графіка, як вимагає РС7.

Запуск: docker compose run --rm plots python3 -I docs/research/plots/meeting_cost.py <timing.csv>
"""

import csv
import statistics
import sys
from pathlib import Path

import matplotlib.pyplot as plt

BIN = 50  # ширина кошика за сумою bundle обох сховищ


def load(path: Path):
    with path.open(encoding="utf-8") as handle:
        header = handle.readline().strip().lstrip("# ")
        rows = list(csv.DictReader(handle))
    points = [
        (int(row["bundles_a"]) + int(row["bundles_b"]), int(row["meeting_us"]) / 1000.0)
        for row in rows
    ]
    return header, points


def binned(points):
    bins = {}
    for size, ms in points:
        bins.setdefault(size // BIN * BIN, []).append(ms)
    out = []
    for start in sorted(bins):
        values = sorted(bins[start])
        p95 = values[max(0, -(-95 * len(values) // 100) - 1)]
        out.append((start + BIN / 2, statistics.median(values), p95, len(values)))
    return out


def main() -> None:
    path = Path(sys.argv[1])
    header, points = load(path)
    rows = binned(points)
    fig, ax = plt.subplots(figsize=(7, 4.2))
    ax.scatter([p[0] for p in points], [p[1] for p in points], s=2, alpha=0.15, color="#7f7f7f",
               label="зустріч")
    ax.plot([r[0] for r in rows], [r[1] for r in rows], color="#1f77b4", label="медіана кошика")
    ax.plot([r[0] for r in rows], [r[2] for r in rows], color="#d62728", linestyle="--",
            label="p95 кошика")
    ax.set_xlabel("bundle в обох сховищах перед зустріччю")
    ax.set_ylabel("час зустрічі, мс")
    ax.set_title("Вартість зустрічі від розміру сховищ", fontsize=11)
    fig.text(0.01, 0.005, header, fontsize=5, color="#555555")
    ax.legend(loc="upper left", fontsize=8)
    ax.grid(alpha=0.3)
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    for suffix in (".pdf", ".svg"):
        fig.savefig(path.with_name(path.stem + "-cost" + suffix), metadata={"CreationDate": None}
                    if suffix == ".pdf" else {"Date": None})
    with path.with_name(path.stem + "-cost.tsv").open("w", encoding="utf-8") as out:
        out.write(f"# {header}\n# кошик\tмедіана_мс\tp95_мс\tзустрічей\n")
        for center, median, p95, count in rows:
            out.write(f"{center:.0f}\t{median:.3f}\t{p95:.3f}\t{count}\n")


if __name__ == "__main__":
    main()
