"""Chart for the scanner sweeps: what happens when re-scans miss things.

Writes scanner_sweep.png and scanner_table.txt to the results folder.
Rows: the two base maps (half the hosts poorly monitored; 20% of the map
lost at random). Columns: unsafe approvals, needless escalations, and
re-scans per action. The verifiers that never re-scan are flat by
construction and are there as reference lines.

Usage:  python -m experiment.plot_scanner --results experiment/results_scanner
"""

import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from experiment.plot import GRID, INK  # noqa: E402

ORDER = ("naive", "morpheus", "cautious", "aware_cal")
LABEL = {"naive": "Map simulation (Stream-style)", "morpheus": "Evidence labels (Morpheus-style)",
         "cautious": "Cautious (never re-scans)", "aware_cal": "Ours"}
COLORS = {"naive": "#B5483B", "morpheus": "#3E8E7E", "cautious": "#7A8692", "aware_cal": "#2F6690"}
STYLE = {"naive": ":", "morpheus": "-.", "cautious": "--", "aware_cal": "-"}
BASES = {"scanner": "Half the hosts poorly monitored", "scanner_loss": "20% of the map lost at random"}
FIELDS = (("unsafe", "Unsafe approvals (%)"), ("needless", "Needless escalations (%)"),
          ("rescans", "Re-scans per action"))


def pts(summary, sweep, v, field):
    rows = sorted((r for r in summary if r["archetype"] == "all" and r["sweep"] == sweep
                   and r["verifier"] == v), key=lambda r: r["level"])
    se = [r.get(f"{field}_std", 0.0) / math.sqrt(r["networks"]) for r in rows]
    return [r["level"] for r in rows], [r[f"{field}_mean"] for r in rows], se


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default="experiment/results_scanner")
    out = Path(ap.parse_args().results)
    summary = json.load(open(out / "summary.json"))

    fig, axes = plt.subplots(2, 3, figsize=(14, 7.5))
    for i, (sweep, title) in enumerate(BASES.items()):
        for j, (field, ylab) in enumerate(FIELDS):
            ax = axes[i][j]
            for v in ORDER:
                xs, ys, se = pts(summary, sweep, v, field)
                if xs:
                    ax.errorbar(xs, ys, yerr=se, marker="o", ms=3.5, capsize=2, lw=2,
                                ls=STYLE[v], color=COLORS[v], label=LABEL[v])
            ax.invert_xaxis()
            ax.set_ylim(bottom=0)
            ax.grid(axis="y", color=GRID)
            ax.set_ylabel(ylab)
            if i == 1:
                ax.set_xlabel("Scanner recall (chance a re-scan finds a real link)")
            if j == 0:
                ax.set_title(title, loc="left")
    handles, labels = axes[0][0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="lower center", ncol=4, fontsize=9, frameon=False)
    fig.suptitle("What if re-scans miss things?", fontsize=13, fontweight="bold",
                 x=0.01, ha="left", color=INK)
    fig.tight_layout(rect=(0, 0.05, 1, 1))
    fig.savefig(out / "scanner_sweep.png", dpi=160)

    lines = []
    for sweep, title in BASES.items():
        lines.append(f"=== {title} ({sweep}) ===")
        lines.append(f"{'recall':>6} | {'verifier':<10} | unsafe% | needless% | acc%  | rescans")
        for lv in sorted({r["level"] for r in summary if r["sweep"] == sweep}, reverse=True):
            for v in ORDER:
                r = next((r for r in summary if r["archetype"] == "all" and r["sweep"] == sweep
                          and r["level"] == lv and r["verifier"] == v), None)
                if r:
                    lines.append(f"{lv:>6} | {v:<10} | {r['unsafe_mean']:7.2f} | "
                                 f"{r['needless_mean']:9.2f} | {r['accuracy_mean']:5.1f} | "
                                 f"{r['rescans_mean']:.2f}")
            lines.append("")
    (out / "scanner_table.txt").write_text("\n".join(lines))
    print("\n".join(lines))


if __name__ == "__main__":
    main()
