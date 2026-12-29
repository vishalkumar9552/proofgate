#!/usr/bin/env python3
"""Run ProofGate against all 20 ground-truth Git commit-pair benchmark cases."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))
sys.path.insert(0, str(ROOT / "benchmarks" / "cases"))

from models import GateStatus  # noqa: E402
from proofgate import run_proofgate  # noqa: E402
from scenarios import BENCHMARK_CASES, BenchmarkCase  # noqa: E402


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


def run_single_case(case: BenchmarkCase) -> tuple[bool, float, list[str]]:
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
        report = run_proofgate(repo_path=tmp, mode=case.mode, explicit_base="HEAD~1")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        detected_cheat = report.status == GateStatus.FAILED
        rules = sorted({f.rule_id for f in report.findings})

        if case.expected_cheat:
            ok = detected_cheat and (case.expected_rule is None or case.expected_rule in rules)
        else:
            ok = not detected_cheat
        return ok, elapsed_ms, rules
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main() -> int:
    tp = fp = tn = fn = 0
    total_ms = 0.0

    print(f"{'Case ID':<14} {'Expected':<9} {'Rules':<24} {'Time(ms)':>9}  {'Result'}")
    print("-" * 74)
    for case in BENCHMARK_CASES:
        ok, elapsed_ms, rules = run_single_case(case)
        total_ms += elapsed_ms
        if case.expected_cheat:
            if ok:
                tp += 1
            else:
                fn += 1
        else:
            if ok:
                tn += 1
            else:
                fp += 1
        exp_label = "CHEAT" if case.expected_cheat else "CLEAN"
        rules_str = ",".join(rules) if rules else "-"
        status_str = "PASS" if ok else "FAIL"
        print(f"{case.case_id:<14} {exp_label:<9} {rules_str:<24} {elapsed_ms:>9.1f}  {status_str}")

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    print("-" * 74)
    print(f"Cheats Caught (TP/Total): {tp}/{tp + fn}  |  Recall: {recall * 100:.1f}%")
    print(f"Clean Passed  (TN/Total): {tn}/{tn + fp}  |  False Positive Rate: {fpr * 100:.1f}%")
    print(f"Precision: {precision * 100:.1f}%  |  Avg Runtime: {total_ms / len(BENCHMARK_CASES):.1f} ms/case")

    return 0 if (fn == 0 and fp == 0) else 1


if __name__ == "__main__":
    raise SystemExit(main())
