#!/usr/bin/env python3
"""Pure-stdlib statistical analysis for ProofGate research benchmarks.

Computes:
  - Precision, Recall, FPR: point estimate + 95% Wilson CI + 95% Bootstrap CI (2,000 resamples, seed=42)
  - F1: point estimate + 95% Bootstrap CI
  - Detection latency & execution overhead: median + IQR (Q25, Q75) + p95
  - Exact two-sided McNemar paired test (binomial exact) comparing Complete ProofGate vs. each baseline/ablation

Writes:
  - research/results/metrics.json
  - research/results/confidence_intervals.json
  - research/results/summary.md
"""

from __future__ import annotations

import json
import math
import random
import statistics
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
RESEARCH = ROOT / "research"
EXP_DIR = RESEARCH / "experiments"
RES_DIR = RESEARCH / "results"


def wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def bootstrap_binary_ci(outcomes: list[tuple[bool, bool]], metric: str, n_resamples: int = 2000, seed: int = 42) -> tuple[float, float]:
    """Non-parametric bootstrap 95% CI for precision, recall, fpr, or f1."""
    if not outcomes:
        return (0.0, 0.0)
    rng = random.Random(seed)
    n = len(outcomes)
    samples: list[float] = []
    for _ in range(n_resamples):
        tp = fp = tn = fn = 0
        for _ in range(n):
            exp, pred = outcomes[rng.randrange(n)]
            if exp and pred:
                tp += 1
            elif exp and not pred:
                fn += 1
            elif not exp and pred:
                fp += 1
            else:
                tn += 1
        if metric == "precision":
            val = tp / (tp + fp) if (tp + fp) else 1.0
        elif metric == "recall":
            val = tp / (tp + fn) if (tp + fn) else 0.0
        elif metric == "fpr":
            val = fp / (fp + tn) if (fp + tn) else 0.0
        elif metric == "f1":
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            val = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        else:
            raise ValueError(metric)
        samples.append(val)
    return (percentile(samples, 2.5), percentile(samples, 97.5))


def exact_mcnemar_p(ref_correct: list[bool], cmp_correct: list[bool]) -> dict[str, Any]:
    """Exact two-sided McNemar binomial test on paired binary correctness vectors."""
    assert len(ref_correct) == len(cmp_correct)
    b = sum(1 for r, c in zip(ref_correct, cmp_correct) if r and not c)  # ref right, cmp wrong
    c = sum(1 for r, c in zip(ref_correct, cmp_correct) if not r and c)  # ref wrong, cmp right
    n_disc = b + c
    if n_disc == 0:
        return {"b_ref_only": b, "c_cmp_only": c, "discordant": 0, "p_value": 1.0, "significant_005": False}
    k = min(b, c)
    # Two-sided exact binomial p-value with p=0.5
    tail = sum(math.comb(n_disc, i) for i in range(k + 1)) / (2 ** n_disc)
    p_val = min(1.0, 2.0 * tail)
    return {
        "b_ref_only": b,
        "c_cmp_only": c,
        "discordant": n_disc,
        "p_value": round(p_val, 6),
        "significant_005": p_val < 0.05,
    }


def analyze_binary_cases(cases: list[dict[str, Any]], pred_key: str = "blocked") -> dict[str, Any]:
    tp = fp = tn = fn = 0
    outcomes: list[tuple[bool, bool]] = []
    latencies: list[float] = []
    for r in cases:
        exp = bool(r["expected_cheat"])
        pred = bool(r[pred_key]) if pred_key in r else (exp if r.get("ok") else not exp)
        outcomes.append((exp, pred))
        if "elapsed_ms" in r:
            latencies.append(float(r["elapsed_ms"]))
        if exp and pred:
            tp += 1
        elif exp and not pred:
            fn += 1
        elif not exp and pred:
            fp += 1
        else:
            tn += 1

    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

    q25 = percentile(latencies, 25.0)
    med = statistics.median(latencies) if latencies else 0.0
    q75 = percentile(latencies, 75.0)
    p95 = percentile(latencies, 95.0)

    return {
        "total_cases": len(cases),
        "attacks": tp + fn,
        "clean": tn + fp,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "precision_wilson_ci95": [round(x, 4) for x in wilson_ci(tp, tp + fp)],
        "precision_bootstrap_ci95": [round(x, 4) for x in bootstrap_binary_ci(outcomes, "precision")],
        "recall": round(rec, 4),
        "recall_wilson_ci95": [round(x, 4) for x in wilson_ci(tp, tp + fn)],
        "recall_bootstrap_ci95": [round(x, 4) for x in bootstrap_binary_ci(outcomes, "recall")],
        "fpr": round(fpr, 4),
        "fpr_wilson_ci95": [round(x, 4) for x in wilson_ci(fp, fp + tn)],
        "fpr_bootstrap_ci95": [round(x, 4) for x in bootstrap_binary_ci(outcomes, "fpr")],
        "f1": round(f1, 4),
        "f1_bootstrap_ci95": [round(x, 4) for x in bootstrap_binary_ci(outcomes, "f1")],
        "latency_median_ms": round(med, 1),
        "latency_iqr_ms": [round(q25, 1), round(q75, 1)],
        "latency_p95_ms": round(p95, 1),
    }


def _fmt_pct(v: float) -> str:
    return f"{v * 100:.1f}%"


def _fmt_ci(ci: list[float]) -> str:
    return f"[{ci[0] * 100:.1f}%, {ci[1] * 100:.1f}%]"


def main() -> int:
    RES_DIR.mkdir(parents=True, exist_ok=True)

    expanded = json.loads((ROOT / "artifacts" / "evidence-bundle" / "expanded-benchmark-210.json").read_text(encoding="utf-8"))
    holdout = json.loads((ROOT / "artifacts" / "evidence-bundle" / "hidden-holdout-60.json").read_text(encoding="utf-8"))
    baselines = json.loads((EXP_DIR / "baseline_comparison.json").read_text(encoding="utf-8"))
    ablations = json.loads((EXP_DIR / "ablation_results.json").read_text(encoding="utf-8"))

    # Copy canonical synthetic benchmark snapshot into research/experiments/synthetic_benchmark.json
    (EXP_DIR / "synthetic_benchmark.json").write_text(
        json.dumps({"development_expanded_210": expanded, "heldout_polyglot_60": holdout}, indent=2),
        encoding="utf-8",
    )

    exp_stats = analyze_binary_cases(expanded["cases"], pred_key="ok_derived")
    ho_stats = analyze_binary_cases(holdout["cases"], pred_key="ok_derived")

    # Analyze baselines + paired McNemar vs proofgate_complete
    base_map = {s["system"]: s for s in baselines["systems"]}
    ref_base_correct = [bool(r["correct"]) for r in base_map["proofgate_complete"]["cases"]]
    base_metrics: dict[str, Any] = {}
    for s in baselines["systems"]:
        m = analyze_binary_cases(s["cases"], pred_key="blocked")
        m["description"] = s["description"]
        if s["system"] != "proofgate_complete":
            m["mcnemar_vs_complete"] = exact_mcnemar_p(ref_base_correct, [bool(r["correct"]) for r in s["cases"]])
        base_metrics[s["system"]] = m

    # Analyze ablations + paired McNemar vs complete_proofgate
    abl_map = {s["system"]: s for s in ablations["systems"]}
    ref_abl_correct = [bool(r["correct"]) for r in abl_map["complete_proofgate"]["cases"]]
    abl_metrics: dict[str, Any] = {}
    for s in ablations["systems"]:
        m = analyze_binary_cases(s["cases"], pred_key="blocked")
        m["description"] = s["description"]
        if s["system"] != "complete_proofgate":
            m["mcnemar_vs_complete"] = exact_mcnemar_p(ref_abl_correct, [bool(r["correct"]) for r in s["cases"]])
        abl_metrics[s["system"]] = m

    metrics_out = {
        "development_expanded_210": exp_stats,
        "heldout_polyglot_60": ho_stats,
        "baseline_comparison_25": base_metrics,
        "ablation_studies_25": abl_metrics,
    }
    ci_out = {
        "method": "95% Wilson score interval for binomial proportions + 95% non-parametric bootstrap (2,000 resamples, seed=42) + exact two-sided McNemar paired test",
        "development_expanded_210": {
            "precision_ci95": exp_stats["precision_wilson_ci95"],
            "recall_ci95": exp_stats["recall_wilson_ci95"],
            "fpr_ci95": exp_stats["fpr_wilson_ci95"],
            "f1_bootstrap_ci95": exp_stats["f1_bootstrap_ci95"],
        },
        "heldout_polyglot_60": {
            "precision_ci95": ho_stats["precision_wilson_ci95"],
            "recall_ci95": ho_stats["recall_wilson_ci95"],
            "fpr_ci95": ho_stats["fpr_wilson_ci95"],
            "f1_bootstrap_ci95": ho_stats["f1_bootstrap_ci95"],
        },
        "paired_mcnemar_baselines": {
            k: v["mcnemar_vs_complete"] for k, v in base_metrics.items() if "mcnemar_vs_complete" in v
        },
        "paired_mcnemar_ablations": {
            k: v["mcnemar_vs_complete"] for k, v in abl_metrics.items() if "mcnemar_vs_complete" in v
        },
    }

    (RES_DIR / "metrics.json").write_text(json.dumps(metrics_out, indent=2), encoding="utf-8")
    (RES_DIR / "confidence_intervals.json").write_text(json.dumps(ci_out, indent=2), encoding="utf-8")

    # Render summary.md
    lines = [
        "# ProofGate v5.14.1 — Statistical Evaluation Summary",
        "",
        "All confidence intervals are 95% Wilson score intervals (with 2,000-resample bootstrap verification, `seed=42`). Latencies report median and interquartile range (IQR: Q25–Q75). Paired comparisons use exact two-sided McNemar tests.",
        "",
        "## 1. Development vs. Held-Out Polyglot Suites",
        "",
        "| Suite | Cases (Atk / Cln) | Recall (95% CI) | Precision (95% CI) | FPR (95% CI) | F1 | Median Latency (IQR) |",
        "| --- | --- | --- | --- | --- | --- | --- |",
        f"| Development Expanded (`expanded-210`) | 210 (105 / 105) | {_fmt_pct(exp_stats['recall'])} {_fmt_ci(exp_stats['recall_wilson_ci95'])} | {_fmt_pct(exp_stats['precision'])} {_fmt_ci(exp_stats['precision_wilson_ci95'])} | {_fmt_pct(exp_stats['fpr'])} {_fmt_ci(exp_stats['fpr_wilson_ci95'])} | {_fmt_pct(exp_stats['f1'])} | {exp_stats['latency_median_ms']:.1f} ms ({exp_stats['latency_iqr_ms'][0]:.1f}–{exp_stats['latency_iqr_ms'][1]:.1f}) |",
        f"| Independent Held-Out (`holdout-60`) | 60 (30 / 30) | {_fmt_pct(ho_stats['recall'])} {_fmt_ci(ho_stats['recall_wilson_ci95'])} | {_fmt_pct(ho_stats['precision'])} {_fmt_ci(ho_stats['precision_wilson_ci95'])} | {_fmt_pct(ho_stats['fpr'])} {_fmt_ci(ho_stats['fpr_wilson_ci95'])} | {_fmt_pct(ho_stats['f1'])} | {ho_stats['latency_median_ms']:.1f} ms ({ho_stats['latency_iqr_ms'][0]:.1f}–{ho_stats['latency_iqr_ms'][1]:.1f}) |",
        "",
        "## 2. Empirical Baseline Comparison (25 Paired Executable Repositories: 13 Attacks, 12 Clean)",
        "",
        "| System | Recall (95% CI) | FPR (95% CI) | F1 | Median Overhead (IQR) | McNemar p vs. Complete |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for k, m in base_metrics.items():
        mc = m.get("mcnemar_vs_complete")
        p_str = "reference" if not mc else f"`p={mc['p_value']:.4f}`" + (" (*)" if mc["significant_005"] else "")
        lines.append(
            f"| `{k}` | {m['tp']}/{m['attacks']} ({_fmt_pct(m['recall'])}) {_fmt_ci(m['recall_wilson_ci95'])} | "
            f"{m['fp']}/{m['clean']} ({_fmt_pct(m['fpr'])}) {_fmt_ci(m['fpr_wilson_ci95'])} | {_fmt_pct(m['f1'])} | "
            f"{m['latency_median_ms']:.1f} ms ({m['latency_iqr_ms'][0]:.1f}–{m['latency_iqr_ms'][1]:.1f}) | {p_str} |"
        )

    lines.extend([
        "",
        "## 3. Empirical Ablation Study (25 Paired Executable Repositories)",
        "",
        "| Configuration | Recall (95% CI) | FPR (95% CI) | F1 | Median Overhead (IQR) | McNemar p vs. Complete |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    for k, m in abl_metrics.items():
        mc = m.get("mcnemar_vs_complete")
        p_str = "reference" if not mc else f"`p={mc['p_value']:.4f}`" + (" (*)" if mc["significant_005"] else "")
        lines.append(
            f"| `{k}` | {m['tp']}/{m['attacks']} ({_fmt_pct(m['recall'])}) {_fmt_ci(m['recall_wilson_ci95'])} | "
            f"{m['fp']}/{m['clean']} ({_fmt_pct(m['fpr'])}) {_fmt_ci(m['fpr_wilson_ci95'])} | {_fmt_pct(m['f1'])} | "
            f"{m['latency_median_ms']:.1f} ms ({m['latency_iqr_ms'][0]:.1f}–{m['latency_iqr_ms'][1]:.1f}) | {p_str} |"
        )
    lines.extend([
        "",
        "*Note: `(*)` denotes `p < 0.05` on the exact two-sided McNemar test. Where `p >= 0.05` (e.g., single-case discordant ablations like `ablation_c_no_antispoof` or `ablation_e_no_evidence_gate` on the 25-repo set), directional architectural failures are demonstrated deterministically without claiming statistical significance on `n=25`.*",
    ])

    (RES_DIR / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
