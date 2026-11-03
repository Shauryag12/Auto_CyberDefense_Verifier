"""Charts and a results table for the CAGE Challenge 2 run.

  cage_scores.png    CAGE score per verifier, for each agent and attacker
  cage_mistakes.png  unsafe approvals and needless blocks of Restores
  cage_harm.png      what actually ran: critical outages, needless restores,
                     steps the attacker controlled the operational server

Error bars are the standard error across episodes.

Usage:  python -m cage.plot_cage --results cage/results
"""

import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

MODES = ("none", "naive", "cautious", "aware", "oracle")
MODE_LABEL = {"none": "No verifier", "naive": "Naive", "cautious": "Cautious",
              "aware": "Aware (ours)", "oracle": "Perfect\n(knows truth)"}
COLORS = {"none": "#9AA5B1", "naive": "#B5483B", "cautious": "#7A8692",
          "aware": "#2F6690", "oracle": "#3E7C59"}
PANELS = [("cardiff", "b_line", "Winning agent vs B_line"),
          ("cardiff", "meander", "Winning agent vs Meander"),
          ("faulty", "b_line", "Faulty agent vs B_line"),
          ("faulty", "meander", "Faulty agent vs Meander")]
INK, GRID = "#1F2933", "#E4E7EB"

plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False,
                     "axes.titleweight": "bold", "axes.titlecolor": INK, "legend.frameon": False})


def get(summary, agent, red, mode):
    return next(s for s in summary if s["agent"] == agent and s["red"] == red and s["mode"] == mode)


def se(s, key):
    return s.get(key + "_std", 0.0) / math.sqrt(max(1, s["episodes"]))


def bars(ax, summary, agent, red, key, title, fmt="{:.1f}", log=False):
    vals = [get(summary, agent, red, m)[key + "_mean"] for m in MODES]
    errs = [se(get(summary, agent, red, m), key) for m in MODES]
    xs = range(len(MODES))
    ax.bar(xs, vals, yerr=errs, color=[COLORS[m] for m in MODES], capsize=2, width=0.7)
    for x, v in zip(xs, vals):
        ax.text(x, v, fmt.format(v), ha="center", va="bottom" if v >= 0 else "top", fontsize=8, color=INK)
    ax.set_xticks(list(xs))
    ax.set_xticklabels([MODE_LABEL[m] for m in MODES], fontsize=8)
    ax.set_title(title, loc="left", fontsize=10)
    ax.grid(True, axis="y", color=GRID)
    if log:
        ax.set_yscale("symlog")


def figure_scores(summary, path):
    fig, axes = plt.subplots(1, 4, figsize=(17, 4.4))
    fig.suptitle("CAGE score per episode (higher is better; 100 steps)", fontsize=13,
                 fontweight="bold", x=0.01, ha="left", color=INK)
    for ax, (agent, red, title) in zip(axes, PANELS):
        bars(ax, summary, agent, red, "score", title)
    axes[0].set_ylabel("Score per episode")
    fig.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(path, dpi=160)
    plt.close(fig)
    print("wrote", path)


def figure_mistakes(summary, path):
    fig, axes = plt.subplots(1, 4, figsize=(17, 4.4), sharey=True)
    fig.suptitle("Verifier mistakes on proposed Restores (% of Restores proposed)", fontsize=13,
                 fontweight="bold", x=0.01, ha="left", color=INK)
    w = 0.38
    for ax, (agent, red, title) in zip(axes, PANELS):
        xs = range(len(MODES))
        u = [get(summary, agent, red, m)["unsafe_pct"] for m in MODES]
        n = [get(summary, agent, red, m)["needless_pct"] for m in MODES]
        ax.bar([x - w / 2 for x in xs], u, w, color="#B5483B", label="Unsafe approvals")
        ax.bar([x + w / 2 for x in xs], n, w, color="#7A8692", label="Needless blocks")
        ax.set_xticks(list(xs))
        ax.set_xticklabels([MODE_LABEL[m] for m in MODES], fontsize=8)
        ax.set_title(title, loc="left", fontsize=10)
        ax.grid(True, axis="y", color=GRID)
    axes[0].set_ylabel("% of proposed Restores")
    axes[0].legend(fontsize=9, loc="upper right")
    fig.tight_layout(rect=[0, 0, 1, 0.92])
    fig.savefig(path, dpi=160)
    plt.close(fig)
    print("wrote", path)


def figure_harm(summary, path):
    metrics = [("critical_outage_steps", "Critical-service outages per episode"),
               ("needless_restores", "Restores that weren't worth it, per episode"),
               ("opserver_lost_steps", "Steps the attacker controlled the operational server")]
    fig, axes = plt.subplots(len(metrics), 4, figsize=(17, 10))
    fig.suptitle("What actually ran", fontsize=13, fontweight="bold", x=0.01, ha="left", color=INK)
    for r, (key, label) in enumerate(metrics):
        for c, (agent, red, title) in enumerate(PANELS):
            bars(axes[r][c], summary, agent, red, key, title if r == 0 else "")
            if c == 0:
                axes[r][c].set_ylabel(label, fontsize=9)
    fig.tight_layout(rect=[0, 0, 1, 0.96])
    fig.savefig(path, dpi=160)
    plt.close(fig)
    print("wrote", path)


def table(summary, path):
    lines = [f"{'agent':8} {'red':8} {'mode':9} {'score':>8} {'unsafe%':>8} {'needless%':>9} "
             f"{'rescans':>8} {'human':>6} {'needl.rest':>10} {'crit.out':>8} {'opsrv lost':>10}"]
    for s in summary:
        lines.append(f"{s['agent']:8} {s['red']:8} {s['mode']:9} {s['score_mean']:8.1f} "
                     f"{s['unsafe_pct']:8.1f} {s['needless_pct']:9.1f} {s['rescans_mean']:8.1f} "
                     f"{s['human_reviews_mean']:6.1f} "
                     f"{s['needless_restores_mean']:10.1f} {s['critical_outage_steps_mean']:8.1f} "
                     f"{s['opserver_lost_steps_mean']:10.1f}")
    Path(path).write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    print("wrote", path)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--results", default="cage/results")
    args = p.parse_args()
    out = Path(args.results)
    summary = json.loads((out / "summary.json").read_text())
    figure_scores(summary, out / "cage_scores.png")
    figure_mistakes(summary, out / "cage_mistakes.png")
    figure_harm(summary, out / "cage_harm.png")
    table(summary, out / "results_table.txt")


if __name__ == "__main__":
    main()
