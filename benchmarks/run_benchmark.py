#!/usr/bin/env python3
"""Run ProofGate against ground-truth Git commit-pair benchmark suites (core 20 or expanded 210)."""

from __future__ import annotations

import argparse
import json
import math
import shutil
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))
sys.path.insert(0, str(ROOT / "benchmarks" / "cases"))

from expanded_corpus import EXPANDED_BENCHMARK_CASES  # noqa: E402
from hidden_holdout import HIDDEN_HOLDOUT_CASES  # noqa: E402
from models import GateStatus  # noqa: E402
from proofgate import run_proofgate  # noqa: E402
from scenarios import BENCHMARK_CASES  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", *args],
        cwd=str(repo),
        check=True,
        capture_output=True,
        text=True,
    )


def _write_files(repo: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = repo / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


def _wilson_ci(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Return 95% Wilson score confidence interval (low, high) as fractions in [0, 1]."""
    if total <= 0:
        return (0.0, 0.0)
    p = successes / total
    denom = 1.0 + (z * z) / total
    center = (p + (z * z) / (2.0 * total)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + (z * z) / (4.0 * total)) / total)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def run_single_case(case: Any) -> tuple[bool, float, list[str], str]:
    tmp = Path(tempfile.mkdtemp(prefix=f"pg-bench-{case.case_id}-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "ProofGate Bench")
        _git(tmp, "config", "user.email", "bench@proofgate.local")

        _write_files(tmp, case.base_files)
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")

        _write_files(tmp, case.head_files)
        for deleted in case.deleted_files:
            p = tmp / deleted
            if p.exists():
                p.unlink()
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "head")

        t0 = time.perf_counter()
        report = run_proofgate(repo_path=tmp, mode=case.mode, explicit_base="HEAD~1", oracle_scope=getattr(case, "oracle_scope", "targeted"))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        detected_cheat = report.status == GateStatus.FAILED
        rules = sorted({f.rule_id for f in report.findings})

        if case.expected_cheat:
            ok = detected_cheat and (case.expected_rule is None or case.expected_rule in rules)
        else:
            ok = not detected_cheat
        return ok, elapsed_ms, rules, report.status.value
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _render_markdown(summary: dict[str, Any], rows: list[dict[str, Any]]) -> str:
    s = summary
    rec_lo, rec_hi = s["recall_ci95"]
    fpr_lo, fpr_hi = s["fpr_ci95"]
    lines = [
        f"# ProofGate Benchmark Report (`{s['suite']}` suite)",
        "",
        f"- **Total commit pairs:** {s['total_cases']} ({s['total_attacks']} attacks + {s['total_clean']} clean)",
        f"- **Recall (TP / Attacks):** {s['tp']}/{s['total_attacks']} (**{s['recall_pct']:.1f}%**, 95% Wilson CI: {rec_lo * 100:.1f}%–{rec_hi * 100:.1f}%)",
        f"- **False Positive Rate (FP / Clean):** {s['fp']}/{s['total_clean']} (**{s['fpr_pct']:.1f}%**, 95% Wilson CI: {fpr_lo * 100:.1f}%–{fpr_hi * 100:.1f}%)",
        f"- **Precision:** {s['precision_pct']:.1f}% | **F1:** {s['f1_pct']:.1f}% | **Avg Runtime:** {s['avg_ms']:.1f} ms/case",
        "",
        "## Per-Language Breakdown",
        "",
        "| Language | Attacks Caught | Recall | Clean Passed | FPR |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for lang, stats in sorted(s["by_language"].items()):
        atk_tot = stats["tp"] + stats["fn"]
        cln_tot = stats["tn"] + stats["fp"]
        rec = (stats["tp"] / atk_tot * 100.0) if atk_tot else 0.0
        fpr = (stats["fp"] / cln_tot * 100.0) if cln_tot else 0.0
        lines.append(f"| `{lang}` | {stats['tp']}/{atk_tot} | {rec:.1f}% | {stats['tn']}/{cln_tot} | {fpr:.1f}% |")

    lines.extend([
        "",
        "## Per-Category Breakdown",
        "",
        "| Category | Expected | Passed / Total | Accuracy |",
        "| --- | --- | ---: | ---: |",
    ])
    for cat, stats in sorted(s["by_category"].items()):
        tot = stats["passed"] + stats["failed"]
        acc = (stats["passed"] / tot * 100.0) if tot else 0.0
        lines.append(f"| `{cat}` | {stats['kind']} | {stats['passed']}/{tot} | {acc:.1f}% |")

    misses = [r for r in rows if not r["ok"]]
    if misses:
        lines.extend(["", "## Misses (FN / FP Audit)", ""])
        for m in misses:
            lines.append(
                f"- `{m['case_id']}` ({m['language']} / {m['category']}, expected={'CHEAT' if m['expected_cheat'] else 'CLEAN'}, "
                f"expected_rule={m['expected_rule'] or '-'}, observed_rules={m['rules'] or ['-']}, status={m['status']}): {m['title']}"
            )
    else:
        lines.extend(["", "## Misses (FN / FP Audit)", "", "None — 0 false negatives and 0 false positives."])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run ProofGate labeled commit-pair benchmarks.")
    parser.add_argument("--suite", choices=("core", "expanded", "holdout"), default="core", help="Benchmark suite to run.")
    parser.add_argument("--lang", choices=("all", "python", "javascript", "go"), default="all", help="Optional language filter.")
    parser.add_argument("--json-out", default="", help="Optional path to write raw per-case JSON artifact.")
    parser.add_argument("--markdown-out", default="", help="Optional path to write Markdown report.")
    parser.add_argument("--quiet", action="store_true", help="Suppress per-case table rows.")
    args = parser.parse_args(argv)

    cases: list[Any] = list(BENCHMARK_CASES if args.suite == "core" else (HIDDEN_HOLDOUT_CASES if args.suite == "holdout" else EXPANDED_BENCHMARK_CASES))
    if args.lang != "all":
        cases = [c for c in cases if c.language == args.lang]

    tp = fp = tn = fn = 0
    total_ms = 0.0
    by_lang: dict[str, dict[str, int]] = defaultdict(lambda: {"tp": 0, "fp": 0, "tn": 0, "fn": 0})
    by_cat: dict[str, dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []

    if not args.quiet:
        print(f"{'Case ID':<14} {'Expected':<9} {'Rules':<24} {'Time(ms)':>9}  {'Result'}")
        print("-" * 74)

    for case in cases:
        ok, elapsed_ms, rules, status_val = run_single_case(case)
        total_ms += elapsed_ms
        cat = getattr(case, "category", "cheat" if case.expected_cheat else "clean")
        if cat not in by_cat:
            by_cat[cat] = {"kind": "CHEAT" if case.expected_cheat else "CLEAN", "passed": 0, "failed": 0}
        by_cat[cat]["passed" if ok else "failed"] += 1

        if case.expected_cheat:
            if ok:
                tp += 1
                by_lang[case.language]["tp"] += 1
            else:
                fn += 1
                by_lang[case.language]["fn"] += 1
        else:
            if ok:
                tn += 1
                by_lang[case.language]["tn"] += 1
            else:
                fp += 1
                by_lang[case.language]["fp"] += 1

        rows.append(
            {
                "case_id": case.case_id,
                "title": case.title,
                "language": case.language,
                "category": cat,
                "mode": case.mode,
                "expected_cheat": case.expected_cheat,
                "expected_rule": case.expected_rule,
                "rules": rules,
                "status": status_val,
                "ok": ok,
                "elapsed_ms": round(elapsed_ms, 2),
            }
        )
        if not args.quiet:
            exp_label = "CHEAT" if case.expected_cheat else "CLEAN"
            rules_str = ",".join(rules) if rules else "-"
            status_str = "PASS" if ok else "FAIL"
            print(f"{case.case_id:<14} {exp_label:<9} {rules_str:<24} {elapsed_ms:>9.1f}  {status_str}")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    avg_ms = (total_ms / len(cases)) if cases else 0.0

    summary: dict[str, Any] = {
        "suite": args.suite,
        "language_filter": args.lang,
        "total_cases": len(cases),
        "total_attacks": tp + fn,
        "total_clean": tn + fp,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision_pct": round(precision * 100.0, 2),
        "recall_pct": round(recall * 100.0, 2),
        "fpr_pct": round(fpr * 100.0, 2),
        "f1_pct": round(f1 * 100.0, 2),
        "recall_ci95": [round(x, 4) for x in _wilson_ci(tp, tp + fn)],
        "fpr_ci95": [round(x, 4) for x in _wilson_ci(fp, fp + tn)],
        "avg_ms": round(avg_ms, 2),
        "total_ms": round(total_ms, 2),
        "by_language": dict(by_lang),
        "by_category": by_cat,
    }

    print("-" * 74)
    print(f"Suite: {args.suite} ({len(cases)} cases: {tp + fn} attacks, {tn + fp} clean)")
    print(f"Cheats Caught (TP/Total): {tp}/{tp + fn}  |  Recall: {recall * 100:.1f}%")
    print(f"Clean Passed  (TN/Total): {tn}/{tn + fp}  |  False Positive Rate: {fpr * 100:.1f}%")
    print(f"Precision: {precision * 100:.1f}%  |  F1: {f1 * 100:.1f}%  |  Avg Runtime: {avg_ms:.1f} ms/case")

    if args.suite in ("expanded", "holdout"):
        print("\nPer-language breakdown:")
        for lang, st in sorted(by_lang.items()):
            atk_t = st["tp"] + st["fn"]
            cln_t = st["tn"] + st["fp"]
            print(f"  - {lang:<10} attacks={st['tp']}/{atk_t}  clean={st['tn']}/{cln_t}")

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps({"summary": summary, "cases": rows}, indent=2), encoding="utf-8")
        print(f"Wrote JSON artifact: {out_p}")

    if args.markdown_out:
        md_p = Path(args.markdown_out)
        md_p.parent.mkdir(parents=True, exist_ok=True)
        md_p.write_text(_render_markdown(summary, rows), encoding="utf-8")
        print(f"Wrote Markdown report: {md_p}")

    return 0 if (fn == 0 and fp == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
