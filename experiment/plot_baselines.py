"""Charts comparing our verifier with the existing approaches (Weekly Report 3).

Writes to the results folder:

  baselines_sweeps.png   unsafe approvals and needless escalations as the map
                         gets worse, one column per sweep
  baselines_bars.png     every approach at one realistic hard setting
                         (60% of hosts poorly monitored): unsafe, harmful,
                         needless
  baselines_table.txt    the numbers behind both

Usage:  python -m experiment.plot_baselines --results experiment/results_baselines
"""

import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from experiment.plot import INK, MUTED, GRID  # noqa: E402  (shares the house style)

ORDER = ("unity", "voscus", "naive", "cipher", "morpheus", "aware_cal")
LABEL = {"unity": "Permission gate (Databricks-style)",
         "voscus": "Blast radius + policy (Voscus-style)",
         "naive": "Map simulation (Stream-style)",
         "cipher": "Risk triage (CIPHER-A-style)",
         "morpheus": "Evidence labels (D3 Morpheus-style)",
         "aware_cal": "Ours (uncertainty-aware)"}
COLORS = {"unity": "#9AA5B1", "voscus": "#C08A2E", "naive": "#B5483B",
          "cipher": "#7B5EA7", "morpheus": "#3E8E7E", "aware_cal": "#2F6690"}
STYLE = {"unity": ":", "voscus": ":", "naive": "-", "cipher": "--", "morpheus": "-.",
         "aware_cal": "-"}
XLABEL = {"monitoring": "Share of hosts well monitored",
          "adversarial": "Share of the map hidden at random",
          "clustered": "Share of the map hidden in clumps"}
TITLE = {"monitoring": "Realistic blind spots", "adversarial": "Random map loss",
         "clustered": "Clumped map loss"}


def pts(summary, sweep, v, field):
    rows = sorted((r for r in summary if r["archetype"] == "all" and r["sweep"] == sweep
                   and r["verifier"] == v), key=lambda r: r["level"])
    return ([r["level"] for r in rows], [r[f"{field}_mean"] for r in rows],
            [r[f"{field}_std"] / math.sqrt(r["networks"]) for r in rows])


def sweeps(summary, path):
    # The two gate-only tools approve ~80% of actions that don't stop the
    # attacker, which would flatten every other line. They're left off this
    # chart and shown in the bar chart instead, where that gap is the point.
    shown = [v for v in ORDER if v not in ("unity", "voscus")]
    fig, axes = plt.subplots(2, 3, figsize=(14, 7.5), sharey="row")
    for j, sweep in enumerate(("monitoring", "adversarial", "clustered")):
        for i, (field, ylab) in enumerate((("unsafe", "Unsafe approvals (%)"),
                                           ("needless", "Needless escalations (%)"))):
            ax = axes[i][j]
            for v in shown:
                xs, ys, se = pts(summary, sweep, v, field)
                ax.errorbar(xs, ys, yerr=se, marker="o", ms=3.5, capsize=2, lw=2,
                            ls=STYLE[v], color=COLORS[v], label=LABEL[v])
            if sweep == "monitoring":
                ax.invert_xaxis()
            ax.grid(axis="y", color=GRID)
            ax.set_ylim(bottom=0)
            if i == 0:
                ax.set_title(TITLE[sweep])
            if i == 1:
                ax.set_xlabel(XLABEL[sweep])
            if j == 0:
                ax.set_ylabel(ylab)
    axes[0][0].legend(loc="upper left", fontsize=8.5)
    fig.suptitle("Our verifier vs. existing approaches, as the map gets worse",
                 fontsize=13, fontweight="bold", x=0.01, ha="left", color=INK)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def bars(summary, sweep, level, path):
    def get(v):
        return next(r for r in summary if r["archetype"] == "all" and r["sweep"] == sweep
                    and r["level"] == level and r["verifier"] == v)
    fields = (("unsafe", "Unsafe approvals (%)\nany wrong 'yes'"),
              ("harmful", "Harmful approvals (%)\nactually breaks something critical"),
              ("needless", "Needless escalations (%)\nsafe action held back"))
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.6))
    ys = range(len(ORDER))
    for ax, (field, title) in zip(axes, fields):
        vals = [get(v)[f"{field}_mean"] for v in ORDER]
        ax.barh(list(ys), vals, color=[COLORS[v] for v in ORDER])
        for y, val in zip(ys, vals):
            ax.text(val, y, f" {val:.1f}", va="center", fontsize=9, color=INK)
        ax.set_yticks(list(ys))
        ax.set_yticklabels([LABEL[v] for v in ORDER] if ax is axes[0] else [])
        ax.set_title(title, fontsize=10)
        ax.set_xlim(0, max(vals) * 1.25 + 0.5)
        ax.grid(axis="x", color=GRID)
    fig.suptitle(f"Every approach on the same networks: {int((1 - level) * 100)}% of hosts "
                 "poorly monitored, six network types", fontsize=13, fontweight="bold",
                 x=0.01, ha="left", color=INK)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def table(summary, path):
    lines = []
    for sweep in ("monitoring", "adversarial", "clustered"):
        lines.append(f"=== {sweep.upper()} sweep, all network types pooled ===")
        lines.append(f"{'level':>6} | {'approach':<38} | unsafe% | harmful% | needless% | acc%")
        levels = sorted({r["level"] for r in summary if r["sweep"] == sweep},
                        reverse=(sweep == "monitoring"))
        for lv in levels:
            for v in ORDER:
                r = next((r for r in summary if r["archetype"] == "all" and r["sweep"] == sweep
                          and r["level"] == lv and r["verifier"] == v), None)
                if r:
                    lines.append(f"{lv:>6} | {LABEL[v]:<38} | {r['unsafe_mean']:7.1f} | "
                                 f"{r['harmful_mean']:8.2f} | {r['needless_mean']:9.1f} | "
                                 f"{r['accuracy_mean']:.1f}")
            lines.append("")
    Path(path).write_text("\n".join(lines))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--results", default="experiment/results_baselines")
    a = p.parse_args()
    out = Path(a.results)
    summary = json.load(open(out / "summary.json"))
    sweeps(summary, out / "baselines_sweeps.png")
    bars(summary, "monitoring", 0.4, out / "baselines_bars.png")
    table(summary, out / "baselines_table.txt")
    print(f"Charts and table written to {out}/")


if __name__ == "__main__":
    main()
