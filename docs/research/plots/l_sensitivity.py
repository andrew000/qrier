"""Чутливість до L (S7 на S1): доставка, копій на доставку і p95 затримки від L, графік для
docs/research/simulation.md.

Вхід: каталоги прогонів, кожен із criterion.md симулятора (таблиця за зернами). L береться з рядка
`direct_copies` у scenario.toml каталогу. Точка — медіана за зернами, вуса — мінімум і максимум.
Вихід: <out>.pdf, <out>.svg і <out>.tsv; рядки заголовків criterion.md (сценарій, commit) ідуть у
підпис графіка, як вимагає РС7. Останній аргумент *.png, якщо заданий, — копія для перегляду; у
репозиторій PNG не кладеться.

Запуск: docker compose run --rm plots python3 -I docs/research/plots/l_sensitivity.py <out> <run>... [png]
"""

import re
import statistics
import sys
from pathlib import Path

import matplotlib.pyplot as plt

# Стовпці таблиці criterion.md (від нуля, без першого порожнього поля між «|»).
DELIVERY = 4
P95 = 7
COPIES = 9


def load(run: Path):
    copies = re.search(r"^direct_copies\s*=\s*(\d+)", (run / "scenario.toml").read_text(encoding="utf-8"), re.M)
    lines = (run / "criterion.md").read_text(encoding="utf-8").splitlines()
    header = lines[0].lstrip("# ")
    rows = []
    for line in lines:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) > COPIES and cells[0].isdigit():
            rows.append((float(cells[DELIVERY]), float(cells[COPIES]), float(cells[P95])))
    return int(copies.group(1)), header, rows


def summary(values):
    return statistics.median(values), min(values), max(values)


def main():
    args = sys.argv[1:]
    png = args.pop() if args[-1].endswith(".png") else None
    out = Path(args[0])
    runs = sorted((load(Path(p)) for p in args[1:]), key=lambda r: r[0])
    table = []
    for l, header, rows in runs:
        table.append((l, header, [summary([r[i] for r in rows]) for i in range(3)], len(rows)))

    fig, axes = plt.subplots(1, 3, figsize=(13, 4.2))
    titles = ("Доставка, %", "Копій на доставку", "Затримка p95, год")
    for i, (ax, title) in enumerate(zip(axes, titles)):
        xs = [t[0] for t in table]
        med = [t[2][i][0] for t in table]
        low = [t[2][i][0] - t[2][i][1] for t in table]
        high = [t[2][i][2] - t[2][i][0] for t in table]
        ax.errorbar(xs, med, yerr=[low, high], marker="o", capsize=4, color="#1f77b4")
        ax.set_xlabel("L (копій direct)")
        ax.set_title(title)
        ax.set_xticks(xs)
        ax.grid(alpha=0.3)
    axes[0].axhline(90, color="#d62728", linestyle="--", linewidth=1, label="поріг критерію S1")
    axes[0].legend(loc="lower right")
    seeds = {t[3] for t in table}
    caption = "; ".join(
        f"L={t[0]}: " + re.sub(r"commit=([0-9a-f]{7})[0-9a-f]*", r"commit=\1", t[1].split(" rustc=")[0])
        for t in table
    )
    fig.suptitle(f"S7: чутливість до L на сліді S1, медіана за {'/'.join(map(str, sorted(seeds)))} зернами, вуса — min/max")
    fig.text(0.01, 0.01, caption, fontsize=6)
    fig.tight_layout(rect=(0, 0.05, 1, 0.95))
    if png:
        fig.savefig(png, dpi=110)
    for suffix in ("pdf", "svg"):
        fig.savefig(out.with_suffix(f".{suffix}"), metadata={"Date": None} if suffix == "svg" else {"CreationDate": None})

    with out.with_suffix(".tsv").open("w", encoding="utf-8") as handle:
        handle.write("# " + caption + "\n")
        handle.write("L\tдоставка_med\tдоставка_min\tдоставка_max\tкопій_med\tкопій_min\tкопій_max\tp95_med\tp95_min\tp95_max\n")
        for l, _, (d, c, p), _ in table:
            handle.write("\t".join(str(v) for v in (l, *d, *c, *p)) + "\n")


if __name__ == "__main__":
    main()
