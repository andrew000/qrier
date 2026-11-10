"""Сценарії С-В (S1, S4–S6, S8, S8b, S9): доставка і копій на доставку за зернами, графік для
docs/research/simulation.md.

Вхід: пари `<підпис>=<каталог прогону>`, кожен каталог із criterion.md симулятора (таблиця за
зернами). Точка — зерно, риска — медіана. Вихід: <out>.pdf, <out>.svg і <out>.tsv; рядки заголовків
criterion.md (сценарій, commit) ідуть у підпис графіка, як вимагає РС7. Останній аргумент *.png,
якщо заданий, — копія для перегляду; у репозиторій PNG не кладеться.

Запуск: docker compose run --rm plots python3 -I docs/research/plots/sv_scenarios.py <out> <підпис>=<run>... [png]
"""

import re
import statistics
import sys
from pathlib import Path

import matplotlib.pyplot as plt

# Стовпці таблиці criterion.md (від нуля, без першого порожнього поля між «|»).
DELIVERY = 4
COPIES = 9


def load(run: Path):
    lines = (run / "criterion.md").read_text(encoding="utf-8").splitlines()
    header = lines[0].lstrip("# ")
    rows = []
    for line in lines:
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) > COPIES and cells[0].isdigit():
            rows.append((float(cells[DELIVERY]), float(cells[COPIES])))
    return header, rows


def main():
    args = sys.argv[1:]
    png = args.pop() if args[-1].endswith(".png") else None
    out = Path(args[0])
    runs = []
    for arg in args[1:]:
        label, path = arg.split("=", 1)
        runs.append((label, *load(Path(path))))

    fig, axes = plt.subplots(1, 2, figsize=(13, 4.4))
    titles = ("Доставка, %", "Копій на доставку")
    xs = range(len(runs))
    for i, (ax, title) in enumerate(zip(axes, titles)):
        for x, (_, _, rows) in zip(xs, runs):
            values = [r[i] for r in rows]
            ax.scatter([x] * len(values), values, s=14, alpha=0.6, color="#1f77b4")
            ax.hlines(statistics.median(values), x - 0.3, x + 0.3, color="#1f77b4", linewidth=2)
        ax.set_xticks(list(xs), [r[0] for r in runs])
        ax.set_title(title)
        ax.grid(alpha=0.3, axis="y")
    axes[0].axhline(90, color="#d62728", linestyle="--", linewidth=1, label="поріг критерію S1")
    axes[0].legend(loc="lower center")
    axes[1].axhline(8, color="#7f7f7f", linestyle=":", linewidth=1, label="L = 8")
    axes[1].legend(loc="lower left")
    seeds = {len(r[2]) for r in runs}
    caption = "; ".join(
        f"{label}: " + re.sub(r"commit=([0-9a-f]{7})[0-9a-f]*", r"commit=\1", header.split(" rustc=")[0])
        for label, header, _ in runs
    )
    fig.suptitle(
        f"С-В: spray_prophet, L = 8, {'/'.join(map(str, sorted(seeds)))} зерен; точка — зерно, риска — медіана"
    )
    # Підпис у два рядки, щоб не обрізався праворуч.
    parts = caption.split("; ")
    half = (len(parts) + 1) // 2
    fig.text(0.01, 0.01, "; ".join(parts[:half]) + "\n" + "; ".join(parts[half:]), fontsize=6)
    fig.tight_layout(rect=(0, 0.06, 1, 0.95))
    if png:
        fig.savefig(png, dpi=110)
    for suffix in ("pdf", "svg"):
        fig.savefig(out.with_suffix(f".{suffix}"), metadata={"Date": None} if suffix == "svg" else {"CreationDate": None})

    with out.with_suffix(".tsv").open("w", encoding="utf-8") as handle:
        handle.write("# " + caption + "\n")
        handle.write("сценарій\tзерно\tдоставка\tкопій\n")
        for label, _, rows in runs:
            for seed, (delivery, copies) in enumerate(rows, start=1):
                handle.write(f"{label}\t{seed}\t{delivery}\t{copies}\n")


if __name__ == "__main__":
    main()
