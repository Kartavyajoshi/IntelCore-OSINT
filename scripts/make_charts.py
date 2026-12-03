"""Render the documentation charts from real scan reports.

Usage:
    python scripts/make_charts.py [--reports reports] [--out docs/charts]

Charts are greyscale to match the black-and-grey console theme. Data comes from
`reports/*_report.json`; run a few scans first if the folder is empty.
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import MaxNLocator

BG = "#060606"
PANEL = "#0F0F0F"
FG = "#F5F5F5"
MUTED = "#9A9A9A"
GRID = "#2A2A2A"

SEV_COLORS = {
    "CRITICAL": "#FFFFFF",
    "HIGH": "#C9C9C9",
    "MEDIUM": "#969696",
    "LOW": "#6E6E6E",
    "SAFE": "#4A4A4A",
}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"]


def frame(rows: int, title: str, subtitle: str, left: float = 0.22):
    height = 0.42 * rows + 2.9
    fig = plt.figure(figsize=(9, height), dpi=200, facecolor=BG)
    fig.text(0.015, 0.972, title, color=FG, fontsize=15, fontweight="bold", va="top")
    fig.text(0.015, 0.916, subtitle, color=MUTED, fontsize=9.5, va="top")
    ax = fig.add_axes([left, 0.11, 0.97 - left, 0.74])
    return fig, ax


def style_axes(ax) -> None:
    ax.set_facecolor(PANEL)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=9)
    ax.grid(axis="x", color=GRID, linewidth=0.7, alpha=0.9)
    ax.set_axisbelow(True)


def footer(fig) -> None:
    fig.text(0.015, 0.018, "IntelCore OSINT", color=MUTED, fontsize=8, ha="left")


def load_reports(reports_dir: pathlib.Path) -> list[dict]:
    out = []
    for path in sorted(reports_dir.glob("*_report.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # pragma: no cover - defensive
            print(f"skip {path.name}: {exc}")
            continue
        if not data.get("findings"):
            continue
        out.append(data)
    return out


def risk_posture(reports: list[dict], out: pathlib.Path) -> None:
    rows = []
    for r in reports:
        score = (r.get("risk_score") or {}).get("score")
        if score is None:
            continue
        rows.append((r.get("target", "?"), int(score), (r.get("risk_score") or {}).get("level", "LOW")))
    if not rows:
        return
    rows.sort(key=lambda x: x[1])

    fig, ax = frame(
        len(rows),
        "Risk posture",
        "Composite severity × confidence score per target (0-100) from sample scans",
        left=0.27,
    )
    names = [r[0] for r in rows]
    scores = [r[1] for r in rows]
    colors = [SEV_COLORS.get(r[2].upper(), SEV_COLORS["LOW"]) for r in rows]

    bars = ax.barh(names, scores, color=colors, height=0.52, zorder=3)
    for bar, (_, score, level) in zip(bars, rows):
        ax.text(
            bar.get_width() + 1.6, bar.get_y() + bar.get_height() / 2,
            f"{score}  {level}", va="center", ha="left",
            color=FG, fontsize=9, fontfamily="monospace",
            bbox=dict(facecolor=BG, edgecolor="none", pad=1.6),
        )

    ax.set_xlim(0, 100)
    ax.xaxis.set_major_locator(MaxNLocator(nbins=6))
    ax.set_xlabel("risk score", color=MUTED, fontsize=9)
    style_axes(ax)
    footer(fig)
    fig.savefig(out, facecolor=BG)
    plt.close(fig)
    print(f"  wrote {out}")


def findings_by_module(reports: list[dict], out: pathlib.Path) -> None:
    table: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for r in reports:
        for f in r.get("findings", []):
            cat = str(f.get("category") or "unknown")
            sev = str(f.get("severity") or "LOW").upper()
            table[cat][sev] += 1
    if not table:
        return

    cats = sorted(table, key=lambda c: sum(table[c].values()))
    fig, ax = frame(
        len(cats),
        "Findings by module and severity",
        "Aggregated across the sample scan set; bars are stacked by severity",
    )

    left = [0] * len(cats)
    for sev in SEV_ORDER:
        vals = [table[c].get(sev, 0) for c in cats]
        if not any(vals):
            continue
        ax.barh(
            cats, vals, left=left, color=SEV_COLORS[sev],
            height=0.6, label=sev, zorder=3,
            edgecolor=PANEL, linewidth=1.2,
        )
        left = [a + b for a, b in zip(left, vals)]

    for i, cat in enumerate(cats):
        ax.text(left[i] + 0.12, i, str(sum(table[cat].values())),
                va="center", ha="left", color=FG, fontsize=9, fontfamily="monospace",
                bbox=dict(facecolor=BG, edgecolor="none", pad=1.2))

    ax.set_xlim(0, max(left) * 1.08)
    ax.xaxis.set_major_locator(MaxNLocator(integer=True))
    ax.set_xlabel("findings", color=MUTED, fontsize=9)
    style_axes(ax)
    ax.legend(
        loc="lower right", bbox_to_anchor=(1.0, 1.035), frameon=False,
        fontsize=8.5, labelcolor=FG, ncol=5,
    )
    footer(fig)
    fig.savefig(out, facecolor=BG)
    plt.close(fig)
    print(f"  wrote {out}")


def collection_layers(out: pathlib.Path) -> None:
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
    from functions.external_tools import TOOL_SPECS
    from functions.probes_extra import PROBES
    from wrapper import BUILTIN_MODULES

    total_tools = len(TOOL_SPECS)
    native = sum(1 for spec in TOOL_SPECS.values() if spec.get("native_fallback"))
    rows = [
        ("Built-in modules", len(BUILTIN_MODULES), len(BUILTIN_MODULES), "run in-process, no binaries"),
        ("Extra probes", len(PROBES), len(PROBES), "HTTP/DNS file and policy checks"),
        ("External tools", total_tools, native, "native equivalent when binary is missing"),
    ]

    fig, ax = frame(3, "Collection layers",
                    "Bright bar = capabilities that always run; dark bar = declared total",
                    left=0.20)
    names = [r[0] for r in rows]
    totals = [r[1] for r in rows]
    covered = [r[2] for r in rows]

    ax.barh(names, totals, color="#2E2E2E", height=0.46, zorder=2)
    ax.barh(names, covered, color="#DFDFDF", height=0.46, zorder=3)
    for i, (name, total, cov, note) in enumerate(rows):
        ax.text(total + 0.5, i + 0.14, f"{cov}/{total} ready",
                va="center", color=FG, fontsize=9.5, fontfamily="monospace")
        ax.text(total + 0.5, i - 0.16, note, va="center", color=MUTED, fontsize=8)

    ax.set_xlim(0, max(totals) * 1.62)
    style_axes(ax)
    ax.set_xlabel("capabilities", color=MUTED, fontsize=9)
    footer(fig)
    fig.savefig(out, facecolor=BG)
    plt.close(fig)
    print(f"  wrote {out}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", default="reports")
    ap.add_argument("--out", default="docs/charts")
    args = ap.parse_args()

    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "axes.facecolor": PANEL,
        "figure.facecolor": BG,
        "savefig.facecolor": BG,
    })

    reports = load_reports(pathlib.Path(args.reports))
    print(f"{len(reports)} report(s) loaded")
    risk_posture(reports, out / "risk-posture.png")
    findings_by_module(reports, out / "findings-by-module.png")
    collection_layers(out / "collection-layers.png")


if __name__ == "__main__":
    main()
