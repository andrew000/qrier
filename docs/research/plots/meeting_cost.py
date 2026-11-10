"""Вартість зустрічі від часу прогону і від розміру сховищ: графік для docs/research/simulation.md.

Вхід: timing-<зерно>.csv симулятора (стовпці start_s, a, b, meeting_us, transfers, journal_us,
bundles_a, bundles_b і, з коміту після 9814e2d, acked_a, acked_b). Вихід поряд із вхідним файлом:
<назва>-cost.pdf і .svg (панель на кожну вісь) та <назва>-cost.tsv (медіана й p95 за кошиками). Перший рядок CSV (сценарій, зерно,
commit) іде в підпис графіка, як вимагає РС7. Третій аргумент, якщо заданий, — шлях PNG для
перегляду; у репозиторій PNG не кладеться.

Запуск: docker compose run --rm plots python3 -I docs/research/plots/meeting_cost.py <timing.csv> [png]
"""

import csv
import statistics
import sys
from pathlib import Path

import matplotlib.pyplot as plt

BUNDLE_BIN = 25  # ширина кошика за сумою bundle обох сховищ
ACKED_BIN = 25  # ширина кошика за сумою рядків acked обох сховищ
HOURS_BIN = 6  # ширина кошика за часом від початку прогону, год


def load(path: Path):
    with path.open(encoding="utf-8") as handle:
        header = handle.readline().strip().lstrip("# ")
        rows = list(csv.DictReader(handle))
    points = [
        (
            int(row["start_s"]) / 3600.0,
            int(row["bundles_a"]) + int(row["bundles_b"]),
            int(row["meeting_us"]) / 1000.0,
            int(row["acked_a"]) + int(row["acked_b"]) if "acked_a" in row else None,
        )
        for row in rows
    ]
    return header, points


def nearest_rank(values, percent):
    """Перцентиль за найближчим рангом, як у report.rs симулятора."""
    values = sorted(values)
    return values[max(0, -(-percent * len(values) // 100) - 1)]


def binned(pairs, width):
    bins = {}
    for key, ms in pairs:
        bins.setdefault(int(key // width) * width, []).append(ms)
    return [
        (start + width / 2, statistics.median(v), nearest_rank(v, 95), len(v))
        for start, v in sorted(bins.items())
    ]


def panel(ax, xs, ys, rows, xlabel):
    ax.scatter(xs, ys, s=2, alpha=0.15, color="#7f7f7f", label="зустріч", rasterized=True)
    ax.plot([r[0] for r in rows], [r[1] for r in rows], color="#1f77b4", label="медіана кошика")
    ax.plot([r[0] for r in rows], [r[2] for r in rows], color="#d62728", linestyle="--",
            label="p95 кошика")
    ax.set_xlabel(xlabel)
    ax.set_ylabel("час зустрічі, мс")
    ax.grid(alpha=0.3)
    ax.legend(loc="upper left", fontsize=8)


def main() -> None:
    path = Path(sys.argv[1])
    header, points = load(path)
    by_time = binned([(h, ms) for h, _, ms, _ in points], HOURS_BIN)
    by_size = binned([(n, ms) for _, n, ms, _ in points], BUNDLE_BIN)
    with_acked = all(p[3] is not None for p in points)
    by_acked = binned([(k, ms) for _, _, ms, k in points], ACKED_BIN) if with_acked else []
    fig, axes = plt.subplots(1, 3 if with_acked else 2, figsize=(16 if with_acked else 11, 4.2))
    panel(axes[0], [p[0] / 24 for p in points], [p[2] for p in points],
          [(c / 24, m, q, n) for c, m, q, n in by_time], "доба прогону")
    axes[0].set_title("а) від часу прогону", fontsize=10)
    panel(axes[1], [p[1] for p in points], [p[2] for p in points], by_size,
          "bundle в обох сховищах перед зустріччю")
    axes[1].set_title("б) від кількості bundle", fontsize=10)
    if with_acked:
        panel(axes[2], [p[3] for p in points], [p[2] for p in points], by_acked,
              "рядків acked в обох сховищах перед зустріччю")
        axes[2].set_title("в) від кількості доказів ACK", fontsize=10)
    fig.suptitle("Вартість однієї зустрічі зі справжнім стеком", fontsize=11)
    fig.text(0.01, 0.005, header, fontsize=5, color="#555555")
    fig.tight_layout(rect=(0, 0.02, 1, 1))
    stem = path.with_name(path.stem + "-cost")
    fig.savefig(stem.with_suffix(".pdf"), dpi=150, metadata={"CreationDate": None})
    fig.savefig(stem.with_suffix(".svg"), dpi=150, metadata={"Date": None})
    if len(sys.argv) > 2:
        fig.savefig(sys.argv[2], dpi=110)
    with stem.with_suffix(".tsv").open("w", encoding="utf-8") as out:
        out.write(f"# {header}\n")
        out.write(f"# а) кошик за часом, год (ширина {HOURS_BIN})\tмедіана_мс\tp95_мс\tзустрічей\n")
        for center, median, p95, count in by_time:
            out.write(f"{center:.0f}\t{median:.3f}\t{p95:.3f}\t{count}\n")
        out.write(f"# б) кошик за bundle (ширина {BUNDLE_BIN})\tмедіана_мс\tp95_мс\tзустрічей\n")
        for center, median, p95, count in by_size:
            out.write(f"{center:.1f}\t{median:.3f}\t{p95:.3f}\t{count}\n")
        if with_acked:
            out.write(f"# в) кошик за рядками acked (ширина {ACKED_BIN})\tмедіана_мс\tp95_мс\tзустрічей\n")
            for center, median, p95, count in by_acked:
                out.write(f"{center:.1f}\t{median:.3f}\t{p95:.3f}\t{count}\n")


if __name__ == "__main__":
    main()
