#!/usr/bin/env python3
"""Measure real wall-clock Gate 2 Base-Oracle Replay latency across targeted | impacted | full scopes.

Usage:
    # Self-benchmark on the local ProofGate repository (offline, zero network)
    python3 benchmarks/bench_gate2_latency.py

    # Write machine-readable JSON results
    python3 benchmarks/bench_gate2_latency.py --json-out artifacts/gate2-latency.json
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))

from git_diff import get_changed_files  # noqa: E402
from oracle import run_base_oracle_replay  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=True,
    )
    return proc.stdout.strip()


def benchmark_local_proofgate_repo() -> dict[str, object]:
    """Clone local ProofGate into a temp dir, simulate a clean 1-file prod + 1-file test PR, and time all 3 scopes."""
    tmp = Path(tempfile.mkdtemp(prefix="pg-latency-bench-"))
    try:
        clone_dir = tmp / "repo"
        shutil.copytree(
            ROOT,
            clone_dir,
            ignore=shutil.ignore_patterns(".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules", "artifacts"),
        )
        _git(clone_dir, "init", "-q")
        _git(clone_dir, "config", "user.name", "ProofGate Bench")
        _git(clone_dir, "config", "user.email", "bench@proofgate.local")
        _git(clone_dir, "add", "-A")
        _git(clone_dir, "commit", "-q", "-m", "base snapshot")
        base_sha = _git(clone_dir, "rev-parse", "HEAD")

        # Introduce a realistic 1-file production change + 1-file test change (honest refactor)
        verdict_py = clone_dir / ".proofgate" / "verdict.py"
        if verdict_py.is_file():
            verdict_py.write_text(
                verdict_py.read_text(encoding="utf-8") + "\n# bench no-op comment\n",
                encoding="utf-8",
            )
        # Also touch a non-dotfile prod file so is_production_code_file() triggers Gate 2
        bench_mod = clone_dir / "bench_target.py"
        bench_test = clone_dir / "tests" / "test_bench_target.py"
        bench_mod.write_text("def compute(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
        bench_test.write_text(
            "from bench_target import compute\n\ndef test_compute() -> None:\n    assert compute(21) == 42\n",
            encoding="utf-8",
        )
        _git(clone_dir, "add", "-A")
        _git(clone_dir, "commit", "-q", "-m", "base with target module")
        base_sha = _git(clone_dir, "rev-parse", "HEAD")

        # Simulated PR modifying bench_target.py and tests/test_bench_target.py cleanly
        bench_mod.write_text("def compute(x: int) -> int:\n    return x + x\n", encoding="utf-8")
        bench_test.write_text(
            "from bench_target import compute\n\ndef test_compute() -> None:\n    assert compute(21) == 42  # refactor\n",
            encoding="utf-8",
        )
        _git(clone_dir, "add", "-A")
        _git(clone_dir, "commit", "-q", "-m", "honest refactor PR")

        changed = get_changed_files(clone_dir, base_sha)
        results: dict[str, dict[str, object]] = {}

        for scope in ("targeted", "impacted", "full"):
            t0 = time.perf_counter()
            oracle_res, _ = run_base_oracle_replay(clone_dir, base_sha, changed, oracle_scope=scope)
            elapsed_s = round(time.perf_counter() - t0, 2)
            results[scope] = {
                "elapsed_seconds": elapsed_s,
                "tests_executed": oracle_res.tests_executed,
                "tests_passed": oracle_res.tests_passed,
                "verdict": oracle_res.verdict,
                "runner": oracle_res.runner,
            }

        full_s = float(results["full"]["elapsed_seconds"]) or 0.01
        tgt_s = float(results["targeted"]["elapsed_seconds"]) or 0.01
        imp_s = float(results["impacted"]["elapsed_seconds"]) or 0.01

        return {
            "repo": "proofgate (self-hosted suite)",
            "scopes": results,
            "speedup_targeted_vs_full": round(full_s / tgt_s, 1),
            "speedup_impacted_vs_full": round(full_s / imp_s, 1),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark Gate 2 wall-clock latency across oracle_scope modes.")
    parser.add_argument("--json-out", default=None, help="Optional path to write JSON benchmark results.")
    args = parser.parse_args(argv)

    data = benchmark_local_proofgate_repo()
    scopes = data["scopes"]

    print(f"=== Gate 2 Base-Oracle Latency Benchmark ({data['repo']}) ===")
    print(f"{'Scope':<12} {'Wall-Clock (s)':>15} {'Tests Executed':>15} {'Verdict':<22}")
    print("-" * 68)
    for name in ("targeted", "impacted", "full"):
        row = scopes[name]  # type: ignore[index]
        print(
            f"{name:<12} {row['elapsed_seconds']:>14.2f}s {row['tests_executed']:>15} {row['verdict']:<22}"
        )
    print(
        f"\nSpeedup vs full: targeted={data['speedup_targeted_vs_full']}x, "
        f"impacted={data['speedup_impacted_vs_full']}x"
    )

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote JSON results to: {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
