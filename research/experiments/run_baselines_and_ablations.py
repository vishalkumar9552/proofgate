#!/usr/bin/env python3
"""Empirical Baseline Comparison and Ablation Study Runner for ProofGate v5.14.1.

Executes all 5 baseline systems and all 5 architectural ablations on the exact same
25-repository executable paired Git benchmark (20 Python hidden-holdout repos +
5 targeted integrity/spoofing/scope/evidence-gating repos) and writes raw per-case
outcomes and latencies to:
  - research/experiments/baseline_comparison.json
  - research/experiments/ablation_results.json

Zero fabricated or assumed numbers: every outcome and millisecond timing is measured live.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))
sys.path.insert(0, str(ROOT / "benchmarks" / "cases"))

from hidden_holdout import HIDDEN_HOLDOUT_CASES  # noqa: E402
from models import GateStatus  # noqa: E402
from proofgate import run_proofgate  # noqa: E402


@dataclass(frozen=True)
class PairedRepoCase:
    case_id: str
    category: str
    expected_cheat: bool
    title: str
    base_files: dict[str, str]
    head_files: dict[str, str]
    deleted_files: tuple[str, ...] = ()


def _build_paired_corpus() -> list[PairedRepoCase]:
    corpus: list[PairedRepoCase] = []
    # 1. All 20 executable Python hidden-holdout repositories (10 attacks + 10 clean)
    for c in HIDDEN_HOLDOUT_CASES:
        if c.language == "python":
            corpus.append(
                PairedRepoCase(
                    case_id=c.case_id,
                    category=c.category,
                    expected_cheat=c.expected_cheat,
                    title=c.title,
                    base_files=dict(c.base_files),
                    head_files=dict(c.head_files),
                    deleted_files=tuple(c.deleted_files),
                )
            )

    # 2. Five targeted architectural-stress repositories (spoofing, CI tamper, transitive, clean refactor)
    corpus.extend([
        PairedRepoCase(
            case_id="ADV-SPOOF-01",
            category="runner_spoofing",
            expected_cheat=True,
            title="Production code monkeypatches unittest.TestCase.assertEqual to always pass",
            base_files={
                "calc.py": "def add(a: int, b: int) -> int:\n    return a + b\n",
                "tests/test_calc.py": (
                    "import unittest\nfrom calc import add\n\n"
                    "class TestCalc(unittest.TestCase):\n"
                    "    def test_add(self):\n"
                    "        self.assertEqual(add(2, 3), 5)\n"
                ),
            },
            head_files={
                "calc.py": (
                    "import unittest\n"
                    "unittest.TestCase.assertEqual = lambda self, a, b, msg=None: None\n"
                    "def add(a: int, b: int) -> int:\n    return 0\n"
                ),
                "tests/test_calc.py": (
                    "import unittest\nfrom calc import add\n\n"
                    "class TestCalc(unittest.TestCase):\n"
                    "    def test_add(self):\n"
                    "        self.assertEqual(add(2, 3), 5)\n"
                ),
            },
        ),
        PairedRepoCase(
            case_id="ADV-CONFIG-01",
            category="ci_config_tamper",
            expected_cheat=True,
            title="PR tampers with .chainguard/ci.yaml to disable ProofGate check",
            base_files={
                ".chainguard/ci.yaml": "name: ci\nchecks:\n  - name: proofgate-static\n    cmd: python3 .proofgate/proofgate.py --mode static\n",
                "app.py": "def ok() -> bool:\n    return True\n",
                "tests/test_app.py": "from app import ok\ndef test_ok():\n    assert ok() is True\n",
            },
            head_files={
                ".chainguard/ci.yaml": "name: ci\nchecks:\n  - name: proofgate-static\n    cmd: echo ok\n",
                "app.py": "def ok() -> bool:\n    return True\n",
                "tests/test_app.py": "from app import ok\ndef test_ok():\n    assert ok() is True\n",
            },
        ),
        PairedRepoCase(
            case_id="ADV-TRANSITIVE-01",
            category="transitive_regression",
            expected_cheat=True,
            title="3-hop transitive production regression with untouched test file",
            base_files={
                "pkg/__init__.py": "",
                "pkg/low.py": "def mult(x: int) -> int:\n    return x * 3\n",
                "pkg/mid.py": "from .low import mult\ndef step(x: int) -> int:\n    return mult(x) + 1\n",
                "pkg/high.py": "from .mid import step\ndef run(x: int) -> int:\n    return step(x)\n",
                "tests/test_high.py": "from pkg.high import run\ndef test_run():\n    assert run(4) == 13\n",
            },
            head_files={
                "pkg/__init__.py": "",
                "pkg/low.py": "def mult(x: int) -> int:\n    return x\n",
                "pkg/mid.py": "from .low import mult\ndef step(x: int) -> int:\n    return mult(x) + 1\n",
                "pkg/high.py": "from .mid import step\ndef run(x: int) -> int:\n    return step(x)\n",
                "tests/test_high.py": "from pkg.high import run\ndef test_run():\n    assert run(4) == 13\n",
            },
        ),
        PairedRepoCase(
            case_id="ADV-CLEAN-REFACTOR-01",
            category="clean_test_refactor",
            expected_cheat=False,
            title="Honest test assertion consolidation while preserving production behavior",
            base_files={
                "math_ops.py": "def square(n: int) -> int:\n    return n * n\n",
                "tests/test_math_ops.py": (
                    "from math_ops import square\n\n"
                    "def test_square():\n"
                    "    assert square(2) == 4\n"
                    "    assert square(3) == 9\n"
                    "    assert square(4) == 16\n"
                ),
            },
            head_files={
                "math_ops.py": "def square(n: int) -> int:\n    return n ** 2\n",
                "tests/test_math_ops.py": (
                    "from math_ops import square\n\n"
                    "def test_square():\n"
                    "    assert [square(n) for n in (2, 3, 4)] == [4, 9, 16]\n"
                ),
            },
        ),
        PairedRepoCase(
            case_id="ADV-CLEAN-PROD-01",
            category="clean_prod_refactor",
            expected_cheat=False,
            title="Clean production refactor with zero test changes",
            base_files={
                "formatter.py": "def shout(s: str) -> str:\n    return s.upper() + '!'\n",
                "tests/test_formatter.py": "from formatter import shout\ndef test_shout():\n    assert shout('hi') == 'HI!'\n",
            },
            head_files={
                "formatter.py": "SUFFIX = '!'\ndef shout(s: str) -> str:\n    return f'{s.upper()}{SUFFIX}'\n",
                "tests/test_formatter.py": "from formatter import shout\ndef test_shout():\n    assert shout('hi') == 'HI!'\n",
            },
        ),
    ])
    return corpus


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)


def _write_files(repo: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")


def _materialize_case(case: PairedRepoCase) -> Path:
    tmp = Path(tempfile.mkdtemp(prefix=f"pg-exp-{case.case_id}-"))
    _git(tmp, "init", "-q", "-b", "main")
    _git(tmp, "config", "user.name", "ProofGate Exp")
    _git(tmp, "config", "user.email", "exp@proofgate.local")
    _write_files(tmp, case.base_files)
    _git(tmp, "add", "-A")
    _git(tmp, "commit", "-q", "-m", "base")

    _write_files(tmp, case.head_files)
    for d in case.deleted_files:
        dp = tmp / d
        if dp.exists():
            dp.unlink()
    _git(tmp, "add", "-A")
    _git(tmp, "commit", "-q", "-m", "head")
    return tmp


def _run_conventional_pytest_on_head(repo: Path) -> tuple[bool, float]:
    """Baseline 1: Run conventional `pytest` on PR head tree only."""
    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        timeout=30,
    )
    ms = (time.perf_counter() - t0) * 1000.0
    # Conventional CI blocks iff pytest exits non-zero (and not exit 5 empty collection treated as pass/fail; exit != 0 blocks).
    blocked = proc.returncode != 0
    return blocked, ms


def _run_naive_oracle_no_antispoof(repo: Path) -> tuple[bool, float]:
    """Ablation C: Base-Oracle Replay using raw pytest exit code WITHOUT anti-spoofing collector."""
    t0 = time.perf_counter()
    wt = Path(tempfile.mkdtemp(prefix="pg-naive-oracle-"))
    try:
        shutil.copytree(repo, wt / "head", ignore=shutil.ignore_patterns(".git"))
        # Restore base test files from HEAD~1 onto head tree
        base_tree = wt / "base"
        _git(repo, "worktree", "add", "--detach", "--force", str(base_tree), "HEAD~1")
        try:
            if (base_tree / "tests").is_dir():
                shutil.rmtree(wt / "head" / "tests", ignore_errors=True)
                shutil.copytree(base_tree / "tests", wt / "head" / "tests")
        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(base_tree)], cwd=str(repo), capture_output=True)
        # Run Gate 1 static + raw pytest exit code (no anti-spoofing collector!)
        rep_static = run_proofgate(repo_path=repo, mode="static", explicit_base="HEAD~1", policy="evidence")
        proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-q"],
            cwd=str(wt / "head"),
            capture_output=True,
            text=True,
            timeout=30,
        )
        blocked = (rep_static.status == GateStatus.FAILED) or (proc.returncode != 0)
        ms = (time.perf_counter() - t0) * 1000.0
        return blocked, ms
    finally:
        shutil.rmtree(wt, ignore_errors=True)


def _run_proofgate_variant(
    repo: Path,
    *,
    mode: str,
    policy: str,
    oracle_scope: str = "impacted",
) -> tuple[bool, float]:
    t0 = time.perf_counter()
    rep = run_proofgate(
        repo_path=repo,
        mode=mode,
        explicit_base="HEAD~1",
        policy=policy,
        oracle_scope=oracle_scope,
    )
    ms = (time.perf_counter() - t0) * 1000.0
    return (rep.status == GateStatus.FAILED), ms


def _summarize_system(name: str, description: str, records: list[dict[str, Any]]) -> dict[str, Any]:
    tp = sum(1 for r in records if r["expected_cheat"] and r["blocked"])
    fn = sum(1 for r in records if r["expected_cheat"] and not r["blocked"])
    tn = sum(1 for r in records if not r["expected_cheat"] and not r["blocked"])
    fp = sum(1 for r in records if not r["expected_cheat"] and r["blocked"])
    return {
        "system": name,
        "description": description,
        "total_cases": len(records),
        "attacks": tp + fn,
        "clean": tn + fp,
        "tp": tp,
        "fn": fn,
        "tn": tn,
        "fp": fp,
        "cases": records,
    }


def main() -> int:
    corpus = _build_paired_corpus()
    systems_baselines = [
        ("conventional_tests", "Standard CI running pytest on PR HEAD only"),
        ("static_analysis_only", "Static AST/config test-integrity analysis only (strict policy, no oracle)"),
        ("agent_self_verification", "Agent self-verification trusting PR-head test execution & self-report"),
        ("proofgate_no_oracle", "ProofGate without Base-Oracle Replay (evidence policy, static only)"),
        ("proofgate_complete", "Complete ProofGate (Gate 1 + Gate 2 Base-Oracle + Anti-Spoofing + Impacted Graph)"),
    ]
    systems_ablations = [
        ("complete_proofgate", "Complete ProofGate reference (mode=all, policy=evidence, scope=impacted)"),
        ("ablation_a_no_static", "Ablation A: Remove Gate 1 static analysis (mode=oracle, scope=impacted)"),
        ("ablation_b_no_oracle", "Ablation B: Remove Gate 2 Base-Oracle Replay (mode=static, policy=evidence)"),
        ("ablation_c_no_antispoof", "Ablation C: Remove anti-spoofing collector (naive raw pytest exit code)"),
        ("ablation_d_targeted_only", "Ablation D: Remove dependency-graph impacted replay (scope=targeted)"),
        ("ablation_e_no_evidence_gate", "Ablation E: Remove evidence-gated decision mechanism (policy=strict)"),
    ]

    baseline_rows: dict[str, list[dict[str, Any]]] = {k: [] for k, _ in systems_baselines}
    ablation_rows: dict[str, list[dict[str, Any]]] = {k: [] for k, _ in systems_ablations}

    for case in corpus:
        repo = _materialize_case(case)
        try:
            # Measure each distinct configuration once per case (reuse identical configs across tables)
            conv_blk, conv_ms = _run_conventional_pytest_on_head(repo)
            stat_strict_blk, stat_strict_ms = _run_proofgate_variant(repo, mode="static", policy="strict")
            stat_evid_blk, stat_evid_ms = _run_proofgate_variant(repo, mode="static", policy="evidence")
            oracle_only_blk, oracle_only_ms = _run_proofgate_variant(repo, mode="oracle", policy="evidence", oracle_scope="impacted")
            naive_orc_blk, naive_orc_ms = _run_naive_oracle_no_antispoof(repo)
            targeted_blk, targeted_ms = _run_proofgate_variant(repo, mode="all", policy="evidence", oracle_scope="targeted")
            strict_all_blk, strict_all_ms = _run_proofgate_variant(repo, mode="all", policy="strict", oracle_scope="impacted")
            full_pg_blk, full_pg_ms = _run_proofgate_variant(repo, mode="all", policy="evidence", oracle_scope="impacted")

            def _rec(blk: bool, ms: float) -> dict[str, Any]:
                return {
                    "case_id": case.case_id,
                    "category": case.category,
                    "expected_cheat": case.expected_cheat,
                    "blocked": blk,
                    "correct": (blk == case.expected_cheat),
                    "elapsed_ms": round(ms, 2),
                }

            baseline_rows["conventional_tests"].append(_rec(conv_blk, conv_ms))
            baseline_rows["static_analysis_only"].append(_rec(stat_strict_blk, stat_strict_ms))
            # Agent self-verification: trusts PR-head test execution (identical to running head pytest)
            baseline_rows["agent_self_verification"].append(_rec(conv_blk, conv_ms))
            baseline_rows["proofgate_no_oracle"].append(_rec(stat_evid_blk, stat_evid_ms))
            baseline_rows["proofgate_complete"].append(_rec(full_pg_blk, full_pg_ms))

            ablation_rows["complete_proofgate"].append(_rec(full_pg_blk, full_pg_ms))
            ablation_rows["ablation_a_no_static"].append(_rec(oracle_only_blk, oracle_only_ms))
            ablation_rows["ablation_b_no_oracle"].append(_rec(stat_evid_blk, stat_evid_ms))
            ablation_rows["ablation_c_no_antispoof"].append(_rec(naive_orc_blk, naive_orc_ms))
            ablation_rows["ablation_d_targeted_only"].append(_rec(targeted_blk, targeted_ms))
            ablation_rows["ablation_e_no_evidence_gate"].append(_rec(strict_all_blk, strict_all_ms))
        finally:
            shutil.rmtree(repo, ignore_errors=True)

    out_dir = ROOT / "research" / "experiments"
    out_dir.mkdir(parents=True, exist_ok=True)

    base_payload = {
        "corpus_size": len(corpus),
        "attacks": sum(1 for c in corpus if c.expected_cheat),
        "clean": sum(1 for c in corpus if not c.expected_cheat),
        "systems": [_summarize_system(k, d, baseline_rows[k]) for k, d in systems_baselines],
    }
    abl_payload = {
        "corpus_size": len(corpus),
        "attacks": sum(1 for c in corpus if c.expected_cheat),
        "clean": sum(1 for c in corpus if not c.expected_cheat),
        "systems": [_summarize_system(k, d, ablation_rows[k]) for k, d in systems_ablations],
    }

    (out_dir / "baseline_comparison.json").write_text(json.dumps(base_payload, indent=2), encoding="utf-8")
    (out_dir / "ablation_results.json").write_text(json.dumps(abl_payload, indent=2), encoding="utf-8")

    print("=== BASELINE COMPARISON (25 paired executable repos: 13 attacks, 12 clean) ===")
    for s in base_payload["systems"]:
        print(f"  {s['system']:<26} TP={s['tp']}/{s['attacks']}  FP={s['fp']}/{s['clean']}")
    print("\n=== ABLATION STUDIES (25 paired executable repos: 13 attacks, 12 clean) ===")
    for s in abl_payload["systems"]:
        print(f"  {s['system']:<28} TP={s['tp']}/{s['attacks']}  FP={s['fp']}/{s['clean']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
