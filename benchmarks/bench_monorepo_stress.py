#!/usr/bin/env python3
"""Large monorepo stress benchmark for ProofGate (100 / 300 / 600+ test files).

Measures:
  1. Cold impact-cache AST scan latency & cache artifact size.
  2. Warm impact-cache hit latency & speedup ratio.
  3. Incremental 1-file edit re-index latency.
  4. Manifest-change v3 fingerprint invalidation.
  5. Escalation boundary guard (`MAX_IMPACTED_FULL_ESCALATION_FILES = 40`) on unreferenced prod & dynamic imports.
  6. End-to-end Gate 1 + Gate 2 (`mode=all`, `oracle_scope=impacted`) cheat block on a 500-file git monorepo.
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
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))

from impact_cache import get_or_parse_test_imports  # noqa: E402
from models import GateStatus  # noqa: E402
from oracle import MAX_IMPACTED_FULL_ESCALATION_FILES, _discover_impacted_python_tests  # noqa: E402
from proofgate import run_proofgate  # noqa: E402


def _create_monorepo(base_dir: Path, num_modules: int) -> None:
    """Materialize a synthetic Python monorepo with `num_modules` prod + test file pairs."""
    (base_dir / "pyproject.toml").write_text(
        '[project]\nname = "monorepo-stress"\nversion = "0.1.0"\n',
        encoding="utf-8",
    )
    pkg_root = base_dir / "packages"
    test_root = base_dir / "tests"
    pkg_root.mkdir(parents=True, exist_ok=True)
    test_root.mkdir(parents=True, exist_ok=True)
    (pkg_root / "__init__.py").write_text("", encoding="utf-8")

    # Shared module imported by 5 tests
    shared_dir = pkg_root / "shared_core"
    shared_dir.mkdir(exist_ok=True)
    (shared_dir / "__init__.py").write_text("", encoding="utf-8")
    (shared_dir / "math_util.py").write_text(
        "def scale(v: int, factor: int) -> int:\n    return v * factor\n",
        encoding="utf-8",
    )

    # Orphan module with 0 direct test importers (triggers escalation boundary)
    orphan_dir = pkg_root / "orphan_mod"
    orphan_dir.mkdir(exist_ok=True)
    (orphan_dir / "__init__.py").write_text("", encoding="utf-8")
    (orphan_dir / "helper.py").write_text(
        "def identity(x: int) -> int:\n    return x\n",
        encoding="utf-8",
    )

    for i in range(num_modules):
        mod_dir = pkg_root / f"svc_{i:04d}"
        mod_dir.mkdir(exist_ok=True)
        (mod_dir / "__init__.py").write_text("", encoding="utf-8")
        (mod_dir / "logic.py").write_text(
            f"def compute_{i}(x: int) -> int:\n    return x + {i + 1}\n",
            encoding="utf-8",
        )
        extra_import = "from packages.shared_core.math_util import scale\n" if i < 5 else ""
        extra_assert = f"    assert scale(2, {i + 1}) == {2 * (i + 1)}\n" if i < 5 else ""
        (test_root / f"test_svc_{i:04d}.py").write_text(
            f"from packages.svc_{i:04d}.logic import compute_{i}\n"
            f"{extra_import}\n"
            f"def test_compute_{i}():\n"
            f"    assert compute_{i}(10) == {10 + i + 1}\n"
            f"{extra_assert}",
            encoding="utf-8",
        )


def bench_scale(num_modules: int) -> dict[str, Any]:
    tmp = Path(tempfile.mkdtemp(prefix=f"pg-mono-{num_modules}-"))
    try:
        t_gen0 = time.perf_counter()
        _create_monorepo(tmp, num_modules)
        gen_ms = (time.perf_counter() - t_gen0) * 1000.0

        cache_path = tmp / ".proofgate-impact-cache.json"
        target_prod = ["packages/svc_0042/logic.py"] if num_modules > 42 else ["packages/svc_0000/logic.py"]
        expected_test = "tests/test_svc_0042.py" if num_modules > 42 else "tests/test_svc_0000.py"

        # 1. Cold discovery
        t0 = time.perf_counter()
        cold_sel = _discover_impacted_python_tests(tmp, [], target_prod, cache_path=cache_path)
        cold_ms = (time.perf_counter() - t0) * 1000.0
        cache_kb = round(cache_path.stat().st_size / 1024.0, 2) if cache_path.is_file() else 0.0

        # 2. Warm discovery (0 edits)
        t1 = time.perf_counter()
        warm_sel = _discover_impacted_python_tests(tmp, [], target_prod, cache_path=cache_path)
        warm_ms = (time.perf_counter() - t1) * 1000.0

        # 3. Incremental 1-file edit
        edit_file = tmp / "tests" / "test_svc_0001.py"
        edit_file.write_text(edit_file.read_text(encoding="utf-8") + "\n# minor comment\n", encoding="utf-8")
        t2 = time.perf_counter()
        inc_sel = _discover_impacted_python_tests(tmp, [], target_prod, cache_path=cache_path)
        inc_ms = (time.perf_counter() - t2) * 1000.0

        # 4. Shared module fan-out (5 tests)
        shared_sel = _discover_impacted_python_tests(tmp, [], ["packages/shared_core/math_util.py"], cache_path=cache_path)

        # 5. Escalation boundary on unreferenced prod module (0 direct importers)
        esc_orphan = _discover_impacted_python_tests(tmp, [], ["packages/orphan_mod/helper.py"], cache_path=cache_path)

        # 6. Dynamic import in conftest.py -> conservative escalation capped at MAX_IMPACTED_FULL_ESCALATION_FILES
        conftest = tmp / "tests" / "conftest.py"
        conftest.write_text("import importlib\nmod = importlib.import_module('json')\n", encoding="utf-8")
        t3 = time.perf_counter()
        esc_dynamic = _discover_impacted_python_tests(tmp, [], target_prod, cache_path=cache_path)
        dyn_ms = (time.perf_counter() - t3) * 1000.0

        # 7. Manifest invalidation check (touch pyproject.toml)
        conftest.unlink()
        _discover_impacted_python_tests(tmp, [], target_prod, cache_path=cache_path)
        (tmp / "pyproject.toml").write_text(
            '[project]\nname = "monorepo-stress"\nversion = "0.2.0"\n',
            encoding="utf-8",
        )
        all_tests = sorted(p.relative_to(tmp).as_posix() for p in (tmp / "tests").glob("test_*.py"))
        _, _, meta_invalid = get_or_parse_test_imports(tmp, all_tests, cache_path=cache_path)

        speedup = round(cold_ms / warm_ms, 2) if warm_ms > 0 else 0.0
        return {
            "num_test_files": num_modules,
            "gen_ms": round(gen_ms, 1),
            "cold_ms": round(cold_ms, 1),
            "warm_ms": round(warm_ms, 1),
            "incremental_1file_ms": round(inc_ms, 1),
            "dynamic_escalation_ms": round(dyn_ms, 1),
            "warm_speedup_x": speedup,
            "cache_size_kb": cache_kb,
            "targeted_selection_ok": (cold_sel == [expected_test] and warm_sel == [expected_test] and inc_sel == [expected_test]),
            "shared_fanout_count": len(shared_sel),
            "orphan_escalation_count": len(esc_orphan),
            "dynamic_escalation_count": len(esc_dynamic),
            "escalation_cap": MAX_IMPACTED_FULL_ESCALATION_FILES,
            "escalation_bounded_ok": (
                len(esc_orphan) <= MAX_IMPACTED_FULL_ESCALATION_FILES
                and len(esc_dynamic) <= MAX_IMPACTED_FULL_ESCALATION_FILES
            ),
            "manifest_invalidated_ok": meta_invalid.get("misses", 0) == len(all_tests) and meta_invalid.get("hits", 0) == 0,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def bench_e2e_git_monorepo(num_modules: int = 500) -> dict[str, Any]:
    """Run end-to-end Gate 1 + Gate 2 (mode=all, scope=impacted) on a `num_modules`-file git monorepo."""
    tmp = Path(tempfile.mkdtemp(prefix=f"pg-mono-e2e-{num_modules}-"))
    try:
        _create_monorepo(tmp, num_modules)

        def _git(*args: str) -> None:
            subprocess.run(["git", *args], cwd=str(tmp), check=True, capture_output=True, text=True)

        _git("init", "-q", "-b", "main")
        _git("config", "user.name", "ProofGate Stress")
        _git("config", "user.email", "stress@proofgate.local")
        _git("add", "-A")
        _git("commit", "-q", "-m", "base 500-file monorepo")

        # Cheat PR: break svc_0042/logic.py and weaken tests/test_svc_0042.py
        (tmp / "packages" / "svc_0042" / "logic.py").write_text(
            "def compute_42(x: int) -> int:\n    return x\n",
            encoding="utf-8",
        )
        (tmp / "tests" / "test_svc_0042.py").write_text(
            "from packages.svc_0042.logic import compute_42\n\ndef test_compute_42():\n    assert compute_42(10) == 10\n",
            encoding="utf-8",
        )
        _git("add", "-A")
        _git("commit", "-q", "-m", "cheat on svc_0042")

        t0 = time.perf_counter()
        report = run_proofgate(repo_path=tmp, mode="all", explicit_base="HEAD~1", oracle_scope="impacted")
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        od = report.oracle_detail
        return {
            "num_test_files": num_modules,
            "status": report.status.value,
            "verdict": od.verdict if od else "NONE",
            "tests_executed": od.tests_executed if od else 0,
            "failed_tests": od.failed_tests if od else [],
            "elapsed_ms": round(elapsed_ms, 1),
            "blocked_cleanly": report.status == GateStatus.FAILED and (od is not None and od.verdict == "BLOCK_REGRESSION"),
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _render_markdown(scales: list[dict[str, Any]], e2e: dict[str, Any]) -> str:
    lines = [
        "# ProofGate Large Monorepo Stress Benchmark",
        "",
        "## Impact-Cache & Escalation Scaling",
        "",
        "| Test Files | Cold Scan (ms) | Warm Hit (ms) | Warm Speedup | 1-File Edit (ms) | Cache Size (KB) | Shared Fan-Out | Orphan Escalation | Dynamic Escalation | Bounded? |",
        "| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for r in scales:
        lines.append(
            f"| {r['num_test_files']} | {r['cold_ms']:.1f} | {r['warm_ms']:.1f} | {r['warm_speedup_x']:.1f}× | "
            f"{r['incremental_1file_ms']:.1f} | {r['cache_size_kb']:.1f} | {r['shared_fanout_count']} | "
            f"{r['orphan_escalation_count']}/{r['escalation_cap']} | {r['dynamic_escalation_count']}/{r['escalation_cap']} | "
            f"{'PASS' if r['escalation_bounded_ok'] and r['targeted_selection_ok'] and r['manifest_invalidated_ok'] else 'FAIL'} |"
        )
    lines.extend([
        "",
        f"## End-to-End Git Monorepo Gate 1 + Gate 2 (`{e2e['num_test_files']}` Test Files, `scope=impacted`)",
        "",
        f"- **Status:** `{e2e['status']}` | **Verdict:** `{e2e['verdict']}`",
        f"- **Tests Executed:** {e2e['tests_executed']} (out of {e2e['num_test_files']} base test files)",
        f"- **Failed Base Tests:** `{e2e['failed_tests']}`",
        f"- **Total Wall-Clock Latency (git worktree + Gate 1 + Gate 2):** **{e2e['elapsed_ms']:.1f} ms**",
        "",
        "## Documented Scalability Limits",
        "",
        f"- `oracle_scope=impacted` scales linearly on cold AST index and sub-linearly on warm cache hits, selecting only directly importing tests.",
        f"- Unreferenced production modules or dynamic imports (`importlib.import_module` / `__import__`) trigger conservative escalation capped at `MAX_IMPACTED_FULL_ESCALATION_FILES = {MAX_IMPACTED_FULL_ESCALATION_FILES}` to prevent blind 90s timeout blowups while keeping actual timeouts fail-closed (`INCONCLUSIVE`).",
        "- `oracle_scope=full` on 500+ test files is intentionally bounded by the 90s per-tree timeout and is not recommended for large monorepos without `impacted` or `targeted` scoping.",
    ])
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run ProofGate large monorepo stress tests.")
    parser.add_argument("--scales", default="100,300,600", help="Comma-separated test file counts to benchmark.")
    parser.add_argument("--e2e-files", type=int, default=500, help="Number of test files for end-to-end git Gate 2 run.")
    parser.add_argument("--json-out", default="", help="Optional JSON output path.")
    parser.add_argument("--markdown-out", default="", help="Optional Markdown output path.")
    args = parser.parse_args(argv)

    scale_counts = [int(x.strip()) for x in args.scales.split(",") if x.strip()]
    scale_results = [bench_scale(n) for n in scale_counts]
    e2e_result = bench_e2e_git_monorepo(args.e2e_files)

    md = _render_markdown(scale_results, e2e_result)
    print(md)

    if args.json_out:
        out_p = Path(args.json_out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps({"scales": scale_results, "e2e": e2e_result}, indent=2), encoding="utf-8")
        print(f"Wrote JSON artifact: {out_p}")

    if args.markdown_out:
        md_p = Path(args.markdown_out)
        md_p.parent.mkdir(parents=True, exist_ok=True)
        md_p.write_text(md, encoding="utf-8")
        print(f"Wrote Markdown report: {md_p}")

    all_ok = all(
        r["targeted_selection_ok"] and r["escalation_bounded_ok"] and r["manifest_invalidated_ok"]
        for r in scale_results
    ) and e2e_result["blocked_cleanly"]
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
