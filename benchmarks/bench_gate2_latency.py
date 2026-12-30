#!/usr/bin/env python3
"""Measure real wall-clock Gate 2 Base-Oracle Replay latency across targeted | impacted | full scopes.

Usage:
    # Self-benchmark on the local ProofGate repository (offline, zero network)
    python3 benchmarks/bench_gate2_latency.py

    # Benchmark one or more external repositories (GitHub owner/repo, HTTPS URL, or local path)
    python3 benchmarks/bench_gate2_latency.py --repo pallets/click
    python3 benchmarks/bench_gate2_latency.py --repo pallets/click --repo pallets/flask --json-out artifacts/external-latency.json

    # Print a copy-pasteable Markdown table for README.md
    python3 benchmarks/bench_gate2_latency.py --repo pallets/click --markdown
"""

from __future__ import annotations

import argparse
import ast
import json
import os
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


def _normalize_repo_spec(repo_spec: str) -> tuple[str, str, bool]:
    """Return (display_name, clone_source, is_local_path)."""
    p = Path(repo_spec).expanduser()
    if p.exists() and p.is_dir():
        return (p.name, str(p.resolve()), True)
    if repo_spec.startswith(("https://", "http://", "git@", "file://")):
        name = repo_spec.rstrip("/").rsplit("/", 1)[-1]
        if name.endswith(".git"):
            name = name[:-4]
        return (name, repo_spec, False)
    if "/" in repo_spec and not repo_spec.startswith("."):
        return (repo_spec, f"https://github.com/{repo_spec}.git", False)
    raise ValueError(f"Unrecognized --repo spec (expected local path, URL, or owner/repo): {repo_spec}")


def _module_candidates_for_prod_file(repo: Path, prod_file: Path) -> set[str]:
    """Derive plausible Python import module names for a production file (supporting src/ layout)."""
    rel = prod_file.relative_to(repo).with_suffix("")
    parts = list(rel.parts)
    if parts and parts[0] == "src":
        parts = parts[1:]
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    if not parts:
        return set()
    dotted = ".".join(parts)
    names = {dotted, parts[-1]}
    if len(parts) >= 2:
        names.add(".".join(parts[-2:]))
    return names


def _imports_in_file(path: Path) -> set[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:
        return set()
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.add(alias.name)
                found.add(alias.name.split(".")[-1])
        elif isinstance(node, ast.ImportFrom) and node.module:
            found.add(node.module)
            found.add(node.module.split(".")[-1])
            for alias in node.names:
                found.add(f"{node.module}.{alias.name}")
                found.add(alias.name)
    return found


def _select_external_target_pair(
    repo: Path,
    prod_override: str | None = None,
    test_override: str | None = None,
) -> tuple[Path, Path]:
    """Pick a realistic (prod_file, test_file) pair so impacted scope exercises real AST import traversal."""
    if prod_override and test_override:
        p = repo / prod_override
        t = repo / test_override
        if not p.is_file() or not t.is_file():
            raise FileNotFoundError(f"Override file not found: prod={p}, test={t}")
        return p, t

    skip_dirs = {".git", ".venv", "venv", "__pycache__", "node_modules", "docs", "examples", "benchmarks", "scripts"}
    all_py = [
        p
        for p in sorted(repo.rglob("*.py"))
        if not any(part in skip_dirs or part.startswith(".") for part in p.relative_to(repo).parts)
    ]
    test_files = [
        p
        for p in all_py
        if p.name.startswith("test_") or p.name.endswith("_test.py")
    ]
    prod_files = [
        p
        for p in all_py
        if p not in test_files
        and "tests" not in p.relative_to(repo).parts
        and p.name not in {"conftest.py", "setup.py"}
    ]
    if not prod_files or not test_files:
        raise RuntimeError(f"Could not find Python production and test files in {repo}")

    if prod_override:
        prod_files = [repo / prod_override]
    if test_override:
        test_files = [repo / test_override]

    test_imports = {t: _imports_in_file(t) for t in test_files}

    # Prefer a non-__init__ production module imported by >= 1 and < all test files (best demonstrates impacted vs full).
    best_pair: tuple[int, Path, Path] | None = None
    total_tests = len(test_files)
    for pf in prod_files:
        if pf.name == "__init__.py" and len(prod_files) > 1 and not prod_override:
            continue
        mod_names = _module_candidates_for_prod_file(repo, pf)
        matching_tests = [tf for tf in test_files if mod_names & test_imports[tf]]
        if not matching_tests:
            continue
        # Rank: prefer modules imported by a subset of tests (not 0 and not every single test file).
        count = len(matching_tests)
        is_subset = 1 if count < total_tests else 0
        # Prefer small-to-medium subset (2..max(3, total//3)) over 1 or all
        score = (is_subset * 1000) + (500 if count >= 2 else 200) - abs(count - max(2, total_tests // 4))
        candidate = (score, pf, matching_tests[0])
        if best_pair is None or candidate[0] > best_pair[0]:
            best_pair = candidate

    if best_pair is not None:
        return best_pair[1], best_pair[2]
    return prod_files[0], test_files[0]


def _run_scopes(
    repo_dir: Path,
    base_sha: str,
    repo_label: str,
    scopes_to_run: tuple[str, ...] = ("targeted", "impacted", "full"),
    extra_meta: dict[str, object] | None = None,
) -> dict[str, object]:
    changed = get_changed_files(repo_dir, base_sha)
    results: dict[str, dict[str, object]] = {}

    for scope in scopes_to_run:
        t0 = time.perf_counter()
        oracle_res, _ = run_base_oracle_replay(repo_dir, base_sha, changed, oracle_scope=scope)
        elapsed_s = round(time.perf_counter() - t0, 2)
        results[scope] = {
            "elapsed_seconds": elapsed_s,
            "tests_executed": oracle_res.tests_executed,
            "tests_passed": oracle_res.tests_passed,
            "tests_failed": oracle_res.tests_failed,
            "verdict": oracle_res.verdict,
            "runner": oracle_res.runner,
            "reason": oracle_res.reason,
        }

    out: dict[str, object] = {
        "repo": repo_label,
        "scopes": results,
    }
    if extra_meta:
        out.update(extra_meta)

    if "full" in results:
        full_s = float(results["full"]["elapsed_seconds"]) or 0.01
        if "targeted" in results:
            tgt_s = float(results["targeted"]["elapsed_seconds"]) or 0.01
            out["speedup_targeted_vs_full"] = round(full_s / tgt_s, 1)
        if "impacted" in results:
            imp_s = float(results["impacted"]["elapsed_seconds"]) or 0.01
            out["speedup_impacted_vs_full"] = round(full_s / imp_s, 1)
    return out


def benchmark_local_proofgate_repo(
    scopes_to_run: tuple[str, ...] = ("targeted", "impacted", "full"),
) -> dict[str, object]:
    """Clone local ProofGate into a temp dir, simulate a clean 1-file prod + 1-file test PR, and time scopes."""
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

        verdict_py = clone_dir / ".proofgate" / "verdict.py"
        if verdict_py.is_file():
            verdict_py.write_text(
                verdict_py.read_text(encoding="utf-8") + "\n# bench no-op comment\n",
                encoding="utf-8",
            )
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

        bench_mod.write_text("def compute(x: int) -> int:\n    return x + x\n", encoding="utf-8")
        bench_test.write_text(
            "from bench_target import compute\n\ndef test_compute() -> None:\n    assert compute(21) == 42  # refactor\n",
            encoding="utf-8",
        )
        _git(clone_dir, "add", "-A")
        _git(clone_dir, "commit", "-q", "-m", "honest refactor PR")

        return _run_scopes(
            clone_dir,
            base_sha,
            "proofgate (self-hosted suite)",
            scopes_to_run=scopes_to_run,
            extra_meta={
                "prod_file": "bench_target.py",
                "test_file": "tests/test_bench_target.py",
            },
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def benchmark_external_repo(
    repo_spec: str,
    scopes_to_run: tuple[str, ...] = ("targeted", "impacted", "full"),
    prod_override: str | None = None,
    test_override: str | None = None,
    setup_cmd: str | None = None,
) -> dict[str, object]:
    """Shallow-clone (or copy) an external repo, simulate a clean 1-prod + 1-test PR, and time Gate 2 scopes."""
    display_name, source, is_local = _normalize_repo_spec(repo_spec)
    tmp = Path(tempfile.mkdtemp(prefix="pg-ext-latency-"))
    try:
        clone_dir = tmp / "repo"
        if is_local:
            shutil.copytree(
                Path(source),
                clone_dir,
                ignore=shutil.ignore_patterns(".git", ".venv", "venv", "__pycache__", ".pytest_cache", "node_modules"),
            )
            _git(clone_dir, "init", "-q")
            _git(clone_dir, "config", "user.name", "ProofGate Bench")
            _git(clone_dir, "config", "user.email", "bench@proofgate.local")
            _git(clone_dir, "add", "-A")
            _git(clone_dir, "commit", "-q", "-m", "base snapshot")
        else:
            subprocess.run(
                ["git", "clone", "--depth", "1", "--quiet", source, str(clone_dir)],
                check=True,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
            _git(clone_dir, "config", "user.name", "ProofGate Bench")
            _git(clone_dir, "config", "user.email", "bench@proofgate.local")

        if setup_cmd:
            subprocess.run(setup_cmd, cwd=str(clone_dir), shell=True, check=True)

        base_sha = _git(clone_dir, "rev-parse", "HEAD")
        prod_file, test_file = _select_external_target_pair(
            clone_dir,
            prod_override=prod_override,
            test_override=test_override,
        )

        # Clean, behavior-preserving refactor edits to 1 prod file + 1 test file
        prod_file.write_text(
            prod_file.read_text(encoding="utf-8", errors="replace") + "\n# proofgate latency benchmark no-op\n",
            encoding="utf-8",
        )
        test_file.write_text(
            test_file.read_text(encoding="utf-8", errors="replace") + "\n# proofgate latency benchmark no-op\n",
            encoding="utf-8",
        )
        _git(clone_dir, "add", "-A")
        _git(clone_dir, "commit", "-q", "-m", "bench: simulated honest refactor PR")

        return _run_scopes(
            clone_dir,
            base_sha,
            display_name,
            scopes_to_run=scopes_to_run,
            extra_meta={
                "base_sha": base_sha[:12],
                "prod_file": prod_file.relative_to(clone_dir).as_posix(),
                "test_file": test_file.relative_to(clone_dir).as_posix(),
            },
        )
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _print_result(data: dict[str, object], scopes_to_run: tuple[str, ...]) -> None:
    scopes = data["scopes"]
    meta_parts = []
    if data.get("base_sha"):
        meta_parts.append(f"base={data['base_sha']}")
    if data.get("prod_file") and data.get("test_file"):
        meta_parts.append(f"PR={data['prod_file']} + {data['test_file']}")
    meta_str = f" ({', '.join(meta_parts)})" if meta_parts else ""

    print(f"\n=== Gate 2 Base-Oracle Latency Benchmark: {data['repo']}{meta_str} ===")
    print(f"{'Scope':<12} {'Wall-Clock (s)':>15} {'Tests Executed':>15} {'Verdict':<22}")
    print("-" * 68)
    for name in scopes_to_run:
        row = scopes[name]  # type: ignore[index]
        print(
            f"{name:<12} {row['elapsed_seconds']:>14.2f}s {row['tests_executed']:>15} {row['verdict']:<22}"
        )
    if "speedup_targeted_vs_full" in data or "speedup_impacted_vs_full" in data:
        print(
            f"Speedup vs full: targeted={data.get('speedup_targeted_vs_full', 'n/a')}x, "
            f"impacted={data.get('speedup_impacted_vs_full', 'n/a')}x"
        )


def _format_markdown_table(all_results: list[dict[str, object]]) -> str:
    lines = [
        "| Repository | Simulated PR | `targeted` | `impacted` | `full` |",
        "|---|---|---:|---:|---:|",
    ]
    for data in all_results:
        scopes = data["scopes"]  # type: ignore[assignment]
        pr_desc = f"`{data.get('prod_file', '')}` + `{data.get('test_file', '')}`"

        def _cell(scope: str) -> str:
            if scope not in scopes:  # type: ignore[operator]
                return "—"
            r = scopes[scope]  # type: ignore[index]
            return f"**{r['elapsed_seconds']:.2f}s** ({r['tests_executed']} tests, `{r['verdict']}`)"

        lines.append(
            f"| `{data['repo']}` | {pr_desc} | {_cell('targeted')} | {_cell('impacted')} | {_cell('full')} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark Gate 2 wall-clock latency across oracle_scope modes.")
    parser.add_argument(
        "--repo",
        action="append",
        default=[],
        help="External repo to benchmark (GitHub owner/repo, HTTPS git URL, or local path). May be repeated.",
    )
    parser.add_argument("--prod-file", default=None, help="Optional relative production file path inside --repo.")
    parser.add_argument("--test-file", default=None, help="Optional relative test file path inside --repo.")
    parser.add_argument(
        "--setup-cmd",
        default=None,
        help="Optional shell command to run inside the cloned repo before timing (e.g. 'pip install --no-deps -e .').",
    )
    parser.add_argument(
        "--scopes",
        default="targeted,impacted,full",
        help="Comma-separated scopes to run (default: targeted,impacted,full).",
    )
    parser.add_argument("--markdown", action="store_true", help="Print a README-ready Markdown table at the end.")
    parser.add_argument("--json-out", default=None, help="Optional path to write JSON benchmark results.")
    args = parser.parse_args(argv)

    scopes_to_run = tuple(s.strip() for s in args.scopes.split(",") if s.strip())
    all_results: list[dict[str, object]] = []

    if not args.repo:
        all_results.append(benchmark_local_proofgate_repo(scopes_to_run=scopes_to_run))
    else:
        for spec in args.repo:
            all_results.append(
                benchmark_external_repo(
                    spec,
                    scopes_to_run=scopes_to_run,
                    prod_override=args.prod_file,
                    test_override=args.test_file,
                    setup_cmd=args.setup_cmd,
                )
            )

    for data in all_results:
        _print_result(data, scopes_to_run)

    if args.markdown:
        print("\n### README Markdown Table\n")
        print(_format_markdown_table(all_results))

    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        payload: object = all_results[0] if len(all_results) == 1 else {"benchmarks": all_results}
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote JSON results to: {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
