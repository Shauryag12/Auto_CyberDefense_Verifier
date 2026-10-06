"""Turn the experiment summary into charts and a plain-text results table.

Two figures, one per sweep. Each shows the unsafe-approval rate, the
needless-escalation rate and the overall accuracy as the map gets worse, with
error bars (standard error of the mean across networks).

Usage:  python -m experiment.plot --results experiment/results
"""

import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Same colours as the slide deck, so the two tell one story.
COLORS = {"naive": "#B5483B", "cautious": "#7A8692", "aware": "#2F6690"}
LABEL = {"naive": "Naive", "cautious": "Cautious", "aware": "Aware (ours)"}
ORDER = ("naive", "cautious", "aware")


def load(results):
    return json.load(open(Path(results) / "summary.json"))


def series(summary, sweep, verifier, field):
    rows = [r for r in summary if r["sweep"] == sweep and r["verifier"] == verifier]
    rows.sort(key=lambda r: r["level"], reverse=(sweep == "monitoring"))
    xs = [r["level"] for r in rows]
    ys = [r[f"{field}_mean"] for r in rows]
    se = [r.get(f"{field}_std", 0.0) / math.sqrt(r["networks"]) for r in rows]
    return xs, ys, se


def figure(summary, sweep, xlabel, subtitle, path):
    fields = [("unsafe", "Unsafe approvals (%)"),
              ("needless", "Needless escalations (%)"),
              ("accuracy", "Accuracy (%)")]
    fig, axes = plt.subplots(1, 3, figsize=(13.5, 4.2))
    fig.suptitle(subtitle, fontsize=13, fontweight="bold", x=0.02, ha="left")

    for ax, (field, ytitle) in zip(axes, fields):
        for v in ORDER:
            xs, ys, se = series(summary, sweep, v, field)
            ax.errorbar(xs, ys, yerr=se, marker="o", ms=4, capsize=2.5, lw=1.8,
                        color=COLORS[v], label=LABEL[v])
        ax.set_xlabel(xlabel)
        ax.set_title(ytitle, fontsize=11)
        ax.grid(True, lw=0.5, alpha=0.4)
        if sweep == "monitoring":
            ax.invert_xaxis()  # map gets worse to the right
        if field != "accuracy":
            ax.set_ylim(bottom=-0.5)
    axes[0].legend(frameon=False, fontsize=9, loc="upper left")
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(path, dpi=150)
    plt.close(fig)
    print("wrote", path)


def table(summary, path):
    lines = []
    for sweep, xlabel in (("monitoring", "visibility"), ("adversarial", "hidden")):
        lines.append(f"=== {sweep.upper()} sweep ===")
        lines.append(f"{xlabel:>10} | verifier  | unsafe%      | needless%    | acc%")
        lines.append("-" * 62)
        levels = sorted({r["level"] for r in summary if r["sweep"] == sweep},
                        reverse=(sweep == "monitoring"))
        for lv in levels:
            for v in ORDER:
                r = next(x for x in summary if x["sweep"] == sweep
                         and x["level"] == lv and x["verifier"] == v)
                lines.append(
                    f"{lv:>10.1f} | {v:9} | "
                    f"{r['unsafe_mean']:5.1f} +/-{r['unsafe_std']:4.1f} | "
                    f"{r['needless_mean']:5.1f} +/-{r['needless_std']:4.1f} | "
                    f"{r['accuracy_mean']:5.1f}")
            lines.append("")
    text = "\n".join(lines)
    Path(path).write_text(text + "\n")
    print(text)
    print("wrote", path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default="experiment/results")
    args = parser.parse_args()
    summary = load(args.results)
    out = Path(args.results)

    figure(summary, "monitoring", "Monitoring visibility (fraction of hosts well monitored)",
           "Realistic sweep: blind spots on poorly-monitored hosts",
           out / "sweep_monitoring.png")
    figure(summary, "adversarial", "Fraction of relationships hidden (on well-monitored hosts too)",
           "Adversarial sweep: blind spots on well-monitored hosts",
           out / "sweep_adversarial.png")
    table(summary, out / "results_table.txt")


if __name__ == "__main__":
    main()
