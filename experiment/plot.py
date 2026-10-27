"""Turn the experiment results into charts and a plain-text results table.

Charts written to the results folder:

  sweep_monitoring.png    realistic sweep, all six network types pooled
  sweep_adversarial.png   random map loss, all six network types pooled
  sweep_clustered.png     clumped map loss, all six network types pooled
  by_network_*.png        unsafe approvals per network type, one panel each
  calibration.png         does the confidence score mean what it says?
  ablation.png            what each fix to the confidence score is worth

Error bars are the standard error of the mean across networks.

Usage:  python -m experiment.plot --results experiment/results
"""

import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

# Same colours as the slide deck. The old Aware version is amber AND dashed,
# so it can be told apart without relying on colour. The current verifier is
# the calibrated one; the uncalibrated run makes almost identical decisions,
# so it appears only in the calibration chart and the table.
COLORS = {"naive": "#B5483B", "cautious": "#7A8692", "aware_v1": "#C08A2E",
          "aware": "#8FB8DE", "aware_cal": "#2F6690"}
LABEL = {"naive": "Naive", "cautious": "Cautious", "aware_v1": "Aware v1 (coverage only)",
         "aware": "Aware, raw score", "aware_cal": "Aware (current)"}
STYLE = {"naive": "-", "cautious": "-", "aware_v1": "--", "aware": ":", "aware_cal": "-"}
ORDER = ("naive", "cautious", "aware_v1", "aware_cal")
TABLE_ORDER = ("naive", "cautious", "aware_v1", "aware", "aware_cal")
NETWORK_LABEL = {"enterprise": "Enterprise", "small_office": "Small office",
                 "cloud_saas": "Cloud / SaaS", "hospital": "Hospital",
                 "university": "University", "manufacturing": "Manufacturing (IT/OT)"}
INK, MUTED, GRID = "#1F2933", "#5F6B7A", "#E4E7EB"

plt.rcParams.update({
    "font.size": 10, "axes.edgecolor": MUTED, "axes.labelcolor": INK,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False,
    "axes.spines.right": False, "axes.titlesize": 11, "axes.titleweight": "bold",
    "axes.titlecolor": INK, "legend.frameon": False,
})


def load(results, name):
    return json.load(open(Path(results) / name))


def series(summary, archetype, sweep, verifier, field):
    rows = [r for r in summary if r["archetype"] == archetype and r["sweep"] == sweep
            and r["verifier"] == verifier]
    rows.sort(key=lambda r: r["level"], reverse=(sweep == "monitoring"))
    xs = [r["level"] for r in rows]
    ys = [r[f"{field}_mean"] for r in rows]
    se = [r.get(f"{field}_std", 0.0) / math.sqrt(r["networks"]) for r in rows]
    return xs, ys, se


def _line(ax, summary, archetype, sweep, v, field):
    xs, ys, se = series(summary, archetype, sweep, v, field)
    if xs:
        ax.errorbar(xs, ys, yerr=se, marker="o", ms=4, capsize=2, lw=2, ls=STYLE[v],
                    color=COLORS[v], label=LABEL[v])


XLABEL = {"monitoring": "Share of hosts well monitored",
          "adversarial": "Share of the map hidden at random",
          "clustered": "Share of the map hidden in clumps"}


def figure_pooled(summary, sweep, title, path):
    fields = [("unsafe", "Unsafe approvals (%)"), ("needless", "Needless escalations (%)"),
              ("accuracy", "Accuracy (%)")]
    fig, axes = plt.subplots(1, 3, figsize=(14, 4.4))
    fig.suptitle(title, fontsize=13, fontweight="bold", x=0.01, ha="left", color=INK)
    for ax, (field, ytitle) in zip(axes, fields):
        for v in ORDER:
            _line(ax, summary, "all", sweep, v, field)
        ax.set_title(ytitle, loc="left")
        ax.set_xlabel(XLABEL[sweep])
        ax.grid(True, color=GRID, lw=0.8)
        if sweep == "monitoring":
            ax.invert_xaxis()
        if field != "accuracy":
            ax.set_ylim(bottom=-0.3)
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper right", ncol=4, fontsize=9.5, bbox_to_anchor=(0.995, 0.995))
    fig.tight_layout(rect=[0, 0, 1, 0.90])
    fig.savefig(path, dpi=160)
    plt.close(fig)
    print("wrote", path)


def figure_by_network(summary, sweep, field, title, path):
    nets = [n for n in NETWORK_LABEL if any(r["archetype"] == n for r in summary)]
    cols = 3
    rows_n = math.ceil(len(nets) / cols)
    fig, axes = plt.subplots(rows_n, cols, figsize=(14, 3.6 * rows_n), sharey=True, squeeze=False)
    fig.suptitle(title, fontsize=13, fontweight="bold", x=0.01, ha="left", color=INK)
    for ax, net in zip(axes.flat, nets):
        for v in ORDER:
            _line(ax, summary, net, sweep, v, field)
        ax.set_title(NETWORK_LABEL[net], loc="left")
        ax.grid(True, color=GRID, lw=0.8)
        if sweep == "monitoring":
            ax.invert_xaxis()
        ax.set_ylim(bottom=-0.3)
    for ax in axes.flat[len(nets):]:
        ax.axis("off")
    for ax in axes[-1]:
        ax.set_xlabel(XLABEL[sweep])
    for ax in axes[:, 0]:
        ax.set_ylabel(f"{field.capitalize()} (%)")
    handles, labels = axes.flat[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc="upper right", ncol=4, fontsize=9.5, bbox_to_anchor=(0.995, 0.995))
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(path, dpi=160)
    plt.close(fig)
    print("wrote", path)


def figure_calibration(cal, path):
    sweeps = [s for s in ("monitoring", "adversarial", "clustered") if s in cal]
    titles = {"monitoring": "Realistic sweep", "adversarial": "Random map loss",
              "clustered": "Clumped map loss (never trained on)"}
    fig, axes = plt.subplots(1, len(sweeps), figsize=(15, 4.8), squeeze=False, sharey=True)
    fig.suptitle("Calibration: when the verifier says it is X% sure, is its best guess right X% of the time?",
                 fontsize=13, fontweight="bold", x=0.01, ha="left", color=INK)
    for ax, sweep in zip(axes[0], sweeps):
        ax.plot([0, 1], [0, 1], color=MUTED, lw=1, ls=":", label="Perfect calibration")
        for v in ("aware", "aware_cal"):
            if v not in cal[sweep]:
                continue
            bins = [b for b in cal[sweep][v]["bins"] if b["rounds"] >= 20]
            xs = [b["mean_confidence"] for b in bins]
            ys = [b["accuracy"] for b in bins]
            ece = cal[sweep][v]["ece"]
            name = "Raw score" if v == "aware" else "Calibrated score"
            ax.plot(xs, ys, marker="o", ms=6, lw=2, ls="-" if v == "aware_cal" else "--",
                    color=COLORS["aware_cal"] if v == "aware_cal" else "#C08A2E",
                    label=f"{name}  (error {ece:.2f})")
        ax.set_xlim(0, 1)
        ax.set_ylim(0, 1.02)
        ax.set_xlabel("Confidence the verifier used")
        ax.set_title(titles[sweep], loc="left")
        ax.grid(True, color=GRID, lw=0.8)
        ax.legend(fontsize=8.5, loc="lower right")
    axes[0][0].set_ylabel("How often the best guess was right")
    fig.tight_layout(rect=[0, 0, 1, 0.91])
    fig.savefig(path, dpi=160)
    plt.close(fig)
    print("wrote", path)


ABL_ORDER = ("aware_v1", "aware_no_peer", "aware_no_learn", "aware")
ABL_LABEL = {"aware_v1": "v1\n(coverage only)", "aware_no_peer": "without\npeer check",
             "aware_no_learn": "without\nlearned miss rate", "aware": "current\n(both fixes)"}


def figure_ablation(ablation, path):
    conds = [("monitoring", 0.5, "Realistic, 50% well monitored"),
             ("adversarial", 0.2, "20% of map hidden at random"),
             ("adversarial", 0.4, "40% of map hidden at random"),
             ("clustered", 0.2, "20% of map hidden in clumps")]
    conds = [c for c in conds if any(r["sweep"] == c[0] for r in ablation)]
    fig, axes = plt.subplots(1, len(conds), figsize=(4.4 * len(conds), 4.6), sharey=True, squeeze=False)
    axes = axes[0]
    fig.suptitle("Ablation: what each fix to the confidence score is worth (all network types pooled)",
                 fontsize=13, fontweight="bold", x=0.01, ha="left", color=INK)
    width = 0.38
    for ax, (sweep, level, title) in zip(axes, conds):
        rows = {r["verifier"]: r for r in ablation if r["archetype"] == "all"
                and r["sweep"] == sweep and abs(r["level"] - level) < 1e-9}
        xs = range(len(ABL_ORDER))
        uns = [rows[v]["unsafe_mean"] for v in ABL_ORDER]
        ned = [rows[v]["needless_mean"] for v in ABL_ORDER]
        b1 = ax.bar([x - width / 2 - 0.01 for x in xs], uns, width, color="#B5483B", label="Unsafe approvals")
        b2 = ax.bar([x + width / 2 + 0.01 for x in xs], ned, width, color="#7A8692", label="Needless escalations")
        for bars in (b1, b2):
            for bar in bars:
                ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.1,
                        f"{bar.get_height():.1f}", ha="center", va="bottom", fontsize=8, color=INK)
        ax.set_xticks(list(xs))
        ax.set_xticklabels([ABL_LABEL[v] for v in ABL_ORDER], fontsize=8)
        ax.set_title(title, loc="left")
        ax.grid(True, axis="y", color=GRID, lw=0.8)
    axes[0].set_ylabel("% of actions")
    axes[0].legend(fontsize=9, loc="upper right")
    fig.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(path, dpi=160)
    plt.close(fig)
    print("wrote", path)


def table(summary, cal, ablation, path):
    lines = []

    def row(r):
        return (f"{r['unsafe_mean']:5.1f} +/-{r['unsafe_std']:4.1f} | "
                f"{r['needless_mean']:5.1f} +/-{r['needless_std']:4.1f} | "
                f"{r['accuracy_mean']:5.1f} | {r['rescans_mean']:4.2f}")

    for sweep, xlabel in (("monitoring", "visibility"), ("adversarial", "hidden"), ("clustered", "hidden")):
        lines.append(f"=== {sweep.upper()} sweep, all network types pooled ===")
        lines.append(f"{xlabel:>10} | verifier  | unsafe%       | needless%     | acc%  | rescans/action")
        lines.append("-" * 82)
        levels = sorted({r["level"] for r in summary if r["sweep"] == sweep},
                        reverse=(sweep == "monitoring"))
        for lv in levels:
            for v in TABLE_ORDER:
                r = next((x for x in summary if x["archetype"] == "all" and x["sweep"] == sweep
                          and x["level"] == lv and x["verifier"] == v), None)
                if r:
                    lines.append(f"{lv:>10.1f} | {v:9} | {row(r)}")
            lines.append("")

    lines.append("=== Per network type (unsafe% / needless%) at key points ===")
    nets = [n for n in NETWORK_LABEL if any(r["archetype"] == n for r in summary)]
    for sweep, lv in (("monitoring", 1.0), ("monitoring", 0.4), ("adversarial", 0.2),
                      ("adversarial", 0.4), ("clustered", 0.2), ("clustered", 0.4)):
        lines.append(f"-- {sweep} {lv}")
        lines.append(f"{'network':16}" + "".join(f"{v:>16}" for v in ORDER))
        for net in nets:
            cells = []
            for v in ORDER:
                r = next((x for x in summary if x["archetype"] == net and x["sweep"] == sweep
                          and x["level"] == lv and x["verifier"] == v), None)
                cells.append(f"{r['unsafe_mean']:5.1f} / {r['needless_mean']:4.1f}" if r else "")
            lines.append(f"{net:16}" + "".join(f"{c:>16}" for c in cells))
        lines.append("")

    if cal:
        lines.append("=== Calibration error (rounds where the three pictures disagreed) ===")
        for sweep, by in cal.items():
            for v, info in by.items():
                if info["rounds"]:
                    lines.append(f"{sweep:12} {v:9} ECE {info['ece']:.3f} over {info['rounds']} rounds")
        lines.append("")

    if ablation:
        lines.append("=== Ablation (all network types pooled: unsafe% / needless% / rescans) ===")
        for sweep, lv in (("monitoring", 0.5), ("adversarial", 0.2), ("adversarial", 0.4),
                          ("clustered", 0.2)):
            lines.append(f"-- {sweep} {lv}")
            for v in ABL_ORDER:
                r = next((x for x in ablation if x["archetype"] == "all" and x["sweep"] == sweep
                          and abs(x["level"] - lv) < 1e-9 and x["verifier"] == v), None)
                if r:
                    lines.append(f"   {v:15} {r['unsafe_mean']:5.1f} / {r['needless_mean']:5.1f} / {r['rescans_mean']:.2f}")
        lines.append("")

    text = "\n".join(lines)
    Path(path).write_text(text + "\n")
    print(text)
    print("wrote", path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", default="experiment/results")
    args = parser.parse_args()
    out = Path(args.results)
    summary = load(out, "summary.json")
    cal = load(out, "calibration.json") if (out / "calibration.json").exists() else {}
    ablation = load(out, "ablation.json") if (out / "ablation.json").exists() else []

    figure_pooled(summary, "monitoring",
                  "Realistic sweep: holes on poorly-monitored hosts (6 types)",
                  out / "sweep_monitoring.png")
    figure_pooled(summary, "adversarial",
                  "Random map loss: holes even on well-monitored hosts (6 types)",
                  out / "sweep_adversarial.png")
    if any(r["sweep"] == "clustered" for r in summary):
        figure_pooled(summary, "clustered",
                      "Clumped map loss: similar hosts lose records together (6 types)",
                      out / "sweep_clustered.png")
    figure_by_network(summary, "monitoring", "unsafe",
                      "Unsafe approvals by network type, realistic sweep",
                      out / "by_network_monitoring.png")
    figure_by_network(summary, "adversarial", "unsafe",
                      "Unsafe approvals by network type, random map loss",
                      out / "by_network_adversarial.png")
    if any(r["sweep"] == "clustered" for r in summary):
        figure_by_network(summary, "clustered", "unsafe",
                          "Unsafe approvals by network type, clumped map loss",
                          out / "by_network_clustered.png")
    if cal:
        figure_calibration(cal, out / "calibration.png")
    if ablation:
        figure_ablation(ablation, out / "ablation.png")
    table(summary, cal, ablation, out / "results_table.txt")


if __name__ == "__main__":
    main()
