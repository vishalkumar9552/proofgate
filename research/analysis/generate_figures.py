#!/usr/bin/env python3
"""Pure-stdlib SVG figure generator for ProofGate research results (zero pip dependencies)."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
RES_DIR = ROOT / "research" / "results"
FIG_DIR = RES_DIR / "figures"


def _bar_chart_svg(title: str, rows: list[tuple[str, float, float]], width: int = 760) -> str:
    row_h = 46
    top_pad = 58
    left_pad = 210
    bar_max_w = width - left_pad - 120
    height = top_pad + len(rows) * row_h + 40
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="20" y="30" font-family="Segoe UI, Arial, sans-serif" font-size="16" font-weight="bold" fill="#111827">{title}</text>',
        '<text x="210" y="48" font-family="Segoe UI, Arial, sans-serif" font-size="11" fill="#2563eb">■ Recall (%)</text>',
        '<text x="310" y="48" font-family="Segoe UI, Arial, sans-serif" font-size="11" fill="#dc2626">■ False-Positive Rate (%)</text>',
    ]
    for idx, (label, rec, fpr) in enumerate(rows):
        y = top_pad + idx * row_h
        rec_w = max(2.0, bar_max_w * rec)
        fpr_w = max(2.0, bar_max_w * fpr) if fpr > 0 else 0.0
        parts.append(
            f'<text x="{left_pad - 10}" y="{y + 20}" text-anchor="end" font-family="Consolas, monospace" font-size="11" fill="#1f2937">{label}</text>'
        )
        parts.append(f'<rect x="{left_pad}" y="{y + 6}" width="{rec_w:.1f}" height="14" rx="3" fill="#2563eb"/>')
        parts.append(
            f'<text x="{left_pad + rec_w + 6:.1f}" y="{y + 17}" font-family="Segoe UI, Arial, sans-serif" font-size="11" fill="#1e3a8a">{rec * 100:.1f}%</text>'
        )
        if fpr_w > 0:
            parts.append(f'<rect x="{left_pad}" y="{y + 24}" width="{fpr_w:.1f}" height="10" rx="2" fill="#dc2626"/>')
            parts.append(
                f'<text x="{left_pad + fpr_w + 6:.1f}" y="{y + 33}" font-family="Segoe UI, Arial, sans-serif" font-size="10" fill="#991b1b">FPR {fpr * 100:.1f}%</text>'
            )
        else:
            parts.append(
                f'<text x="{left_pad + 4}" y="{y + 33}" font-family="Segoe UI, Arial, sans-serif" font-size="10" fill="#15803d">FPR 0.0%</text>'
            )
    parts.append("</svg>")
    return "\n".join(parts) + "\n"


def main() -> int:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    metrics = json.loads((RES_DIR / "metrics.json").read_text(encoding="utf-8"))

    base_rows = [(k, v["recall"], v["fpr"]) for k, v in metrics["baseline_comparison_25"].items()]
    abl_rows = [(k, v["recall"], v["fpr"]) for k, v in metrics["ablation_studies_25"].items()]

    (FIG_DIR / "baseline_comparison.svg").write_text(
        _bar_chart_svg("ProofGate v5.14.1 — Baseline Comparison (n=25 Paired Executable Repos)", base_rows),
        encoding="utf-8",
    )
    (FIG_DIR / "ablation_study.svg").write_text(
        _bar_chart_svg("ProofGate v5.14.1 — Ablation Studies (n=25 Paired Executable Repos)", abl_rows),
        encoding="utf-8",
    )
    print("Generated SVG figures in research/results/figures/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
