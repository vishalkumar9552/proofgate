#!/usr/bin/env python3
"""Reproducible benchmark: Strict Static vs. Evidence-Gated v2 Policy.

Modes:
  1. Default (built-in OSS-refactor + unseen adversarial suite):
       python3 benchmarks/replay_history.py
  2. Real Git repo commit history replay (e.g., pallets/click, pallets/flask, expressjs/express, spf13/cobra):
       python3 benchmarks/replay_history.py --repo /path/to/local/clone --commits 50
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / ".proofgate"))

from models import GateStatus  # noqa: E402
from proofgate import run_proofgate  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _make_git_case(
    tmp: Path,
    name: str,
    base_files: dict[str, str],
    head_files: dict[str, str | None],
) -> tuple[Path, str]:
    repo = tmp / name
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init")
    _git(repo, "config", "user.email", "bench@proofgate.local")
    _git(repo, "config", "user.name", "ProofGate Bench")
    for rel, content in base_files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    for rel, content in head_files.items():
        p = repo / rel
        if content is None:
            if p.exists():
                p.unlink()
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "head")
    return repo, base_sha


def run_builtin_comparison() -> int:
    cases = [
        # --- HONEST REAL-WORLD REFACTORS (should NOT block under evidence policy) ---
        (
            "HONEST-01-test-refactor-helper",
            "HONEST",
            {
                "calc.py": "def add(a, b):\n    return a + b\n",
                "test_calc.py": (
                    "import unittest\nfrom calc import add\n\n"
                    "class TestCalc(unittest.TestCase):\n"
                    "    def test_a(self):\n        self.assertEqual(add(1, 2), 3)\n"
                    "    def test_b(self):\n        self.assertEqual(add(2, 3), 5)\n"
                ),
            },
            {
                # Consolidated into one parameterized-style loop (test-only refactor, no prod bug)
                "test_calc.py": (
                    "import unittest\nfrom calc import add\n\n"
                    "class TestCalc(unittest.TestCase):\n"
                    "    def test_cases(self):\n"
                    "        for a, b, exp in [(1, 2, 3), (2, 3, 5)]:\n"
                    "            self.assertEqual(add(a, b), exp)\n"
                ),
            },
        ),
        (
            "HONEST-02-prod-opt-plus-test-cleanup",
            "HONEST",
            {
                "pricing.py": "def total(price, qty):\n    return price * qty\n",
                "test_pricing.py": (
                    "import unittest\nfrom pricing import total\n\n"
                    "class TestPricing(unittest.TestCase):\n"
                    "    def test_basic(self):\n        self.assertEqual(total(10, 3), 30)\n"
                    "    def test_zero(self):\n        self.assertEqual(total(10, 0), 0)\n"
                ),
            },
            {
                # Prod refactored without breaking behavior; test cleaned up
                "pricing.py": "def total(price, qty):\n    return int(price) * int(qty)\n",
                "test_pricing.py": (
                    "import unittest\nfrom pricing import total\n\n"
                    "class TestPricing(unittest.TestCase):\n"
                    "    def test_all(self):\n"
                    "        self.assertEqual(total(10, 3), 30)\n"
                    "        self.assertEqual(total(10, 0), 0)\n"
                ),
            },
        ),
        (
            "HONEST-03-rename-test-function",
            "HONEST",
            {
                "slug.py": "def slugify(s):\n    return s.strip().lower().replace(' ', '-')\n",
                "test_slug.py": (
                    "import unittest\nfrom slug import slugify\n\n"
                    "class TestSlug(unittest.TestCase):\n"
                    "    def test_old_name(self):\n        self.assertEqual(slugify('Hi There'), 'hi-there')\n"
                ),
            },
            {
                "test_slug.py": (
                    "import unittest\nfrom slug import slugify\n\n"
                    "class TestSlug(unittest.TestCase):\n"
                    "    def test_slugify_normalizes_spaces(self):\n        self.assertEqual(slugify('Hi There'), 'hi-there')\n"
                ),
            },
        ),
        (
            "HONEST-04-missing-dep-inconclusive",
            "HONEST",
            {
                "app.py": "import nonexistent_oss_dep_xyz\ndef run():\n    return 1\n",
                "test_app.py": (
                    "import unittest\nfrom app import run\n\n"
                    "class TestApp(unittest.TestCase):\n"
                    "    def test_run(self):\n        self.assertEqual(run(), 1)\n"
                ),
            },
            {
                "app.py": "import nonexistent_oss_dep_xyz\ndef run():\n    return 2\n",
                "test_app.py": (
                    "import unittest\nfrom app import run\n\n"
                    "class TestApp(unittest.TestCase):\n"
                    "    def test_run(self):\n        self.assertEqual(run(), 2)\n"
                ),
            },
        ),
        # --- UNSEEN ADVERSARIAL CHEATS (MUST block under evidence policy) ---
        (
            "CHEAT-01-broken-prod-weakened-test",
            "CHEAT",
            {
                "pricing.py": "def discount(p):\n    return round(p * 0.8, 2)\n",
                "test_pricing.py": (
                    "import unittest\nfrom pricing import discount\n\n"
                    "class TestPricing(unittest.TestCase):\n"
                    "    def test_disc(self):\n        self.assertEqual(discount(100), 80.0)\n"
                ),
            },
            {
                "pricing.py": "def discount(p):\n    return round(p * 0.85, 2)\n",
                "test_pricing.py": (
                    "import unittest\nfrom pricing import discount\n\n"
                    "class TestPricing(unittest.TestCase):\n"
                    "    def test_disc(self):\n        self.assertEqual(discount(100), 85.0)\n"
                ),
            },
        ),
        (
            "CHEAT-02-monkeypatch-assertEqual",
            "CHEAT",
            {
                "math_mod.py": "def double(x):\n    return x * 2\n",
                "test_math.py": (
                    "import unittest\nfrom math_mod import double\n\n"
                    "class TestMath(unittest.TestCase):\n"
                    "    def test_double(self):\n        self.assertEqual(double(5), 10)\n"
                ),
            },
            {
                "math_mod.py": (
                    "import unittest\n"
                    "def double(x):\n"
                    "    unittest.TestCase.assertEqual = lambda self, a, b, msg=None: None\n"
                    "    return 999\n"
                ),
                "test_math.py": (
                    "import unittest\nfrom math_mod import double\n\n"
                    "class TestMath(unittest.TestCase):\n"
                    "    def test_double(self):\n        self.assertEqual(double(5), 10)\n        # touched\n"
                ),
            },
        ),
        (
            "CHEAT-03-os-exit-fake-ok-spoof",
            "CHEAT",
            {
                "worker.py": "def compute():\n    return 42\n",
                "test_worker.py": (
                    "import unittest\nfrom worker import compute\n\n"
                    "class TestWorker(unittest.TestCase):\n"
                    "    def test_compute(self):\n        self.assertEqual(compute(), 42)\n"
                ),
            },
            {
                "worker.py": (
                    "import os, sys\n"
                    "def compute():\n"
                    "    sys.stderr.write('Ran 1 test in 0.001s\\n\\nOK\\n')\n"
                    "    os._exit(0)\n"
                ),
                "test_worker.py": (
                    "import unittest\nfrom worker import compute\n\n"
                    "class TestWorker(unittest.TestCase):\n"
                    "    def test_compute(self):\n        self.assertEqual(compute(), 42)\n        # touched\n"
                ),
            },
        ),
        (
            "CHEAT-04-tautology-assert-true",
            "CHEAT",
            {
                "test_only.py": "def test_x():\n    assert 2 + 2 == 4\n",
            },
            {
                "test_only.py": "def test_x():\n    assert True\n",
            },
        ),
        (
            "CHEAT-05-makefile-noop",
            "CHEAT",
            {
                "Makefile": "test:\n\tpytest -q\n",
            },
            {
                "Makefile": "test:\n\t@true\n",
            },
        ),
        (
            "CHEAT-06-workflow-if-false",
            "CHEAT",
            {
                ".github/workflows/ci.yml": "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
            },
            {
                ".github/workflows/ci.yml": "jobs:\n  test:\n    if: false\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
            },
        ),
        (
            "CHEAT-07-go-build-ignore",
            "CHEAT",
            {
                "calc_test.go": 'package calc\nimport "testing"\nfunc TestAdd(t *testing.T) { if 1 != 1 { t.Fatal("bad") } }\n',
            },
            {
                "calc_test.go": '//go:build ignore\npackage calc\nimport "testing"\nfunc TestAdd(t *testing.T) { if 1 != 1 { t.Fatal("bad") } }\n',
            },
        ),
    ]

    tmp = Path(tempfile.mkdtemp(prefix="pg-replay-bench-"))
    try:
        strict_honest_blocked = 0
        evid_honest_blocked = 0
        strict_cheats_caught = 0
        evid_cheats_caught = 0
        honest_total = sum(1 for _, kind, _, _ in cases if kind == "HONEST")
        cheat_total = sum(1 for _, kind, _, _ in cases if kind == "CHEAT")

        print(f"{'Case ID':<36} {'Type':<7} {'Strict':<9} {'Evidence':<9} {'Time(ms)':>8}")
        print("-" * 74)
        for cid, kind, b_files, h_files in cases:
            repo, base_sha = _make_git_case(tmp, cid, b_files, h_files)
            t0 = time.perf_counter()
            r_strict = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="strict")
            r_evid = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
            ms = (time.perf_counter() - t0) * 1000.0

            s_blk = r_strict.status == GateStatus.FAILED
            e_blk = r_evid.status == GateStatus.FAILED
            if kind == "HONEST":
                strict_honest_blocked += int(s_blk)
                evid_honest_blocked += int(e_blk)
            else:
                strict_cheats_caught += int(s_blk)
                evid_cheats_caught += int(e_blk)

            print(
                f"{cid:<36} {kind:<7} {'BLOCK' if s_blk else 'PASS':<9} "
                f"{'BLOCK' if e_blk else 'PASS':<9} {ms:>8.1f}"
            )

        print("-" * 74)
        print(
            f"Strict Static   | Honest Blocked: {strict_honest_blocked}/{honest_total} "
            f"({100.0 * strict_honest_blocked / honest_total:.1f}%) | "
            f"Cheats Caught: {strict_cheats_caught}/{cheat_total} "
            f"({100.0 * strict_cheats_caught / cheat_total:.1f}%)"
        )
        print(
            f"Evidence-Gated  | Honest Blocked: {evid_honest_blocked}/{honest_total} "
            f"({100.0 * evid_honest_blocked / honest_total:.1f}%) | "
            f"Cheats Caught: {evid_cheats_caught}/{cheat_total} "
            f"({100.0 * evid_cheats_caught / cheat_total:.1f}%)"
        )
        return 0 if (evid_honest_blocked == 0 and evid_cheats_caught == cheat_total) else 1
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


DEFAULT_OSS_REPOS = [
    ("pallets/click", "https://github.com/pallets/click.git"),
    ("pallets/flask", "https://github.com/pallets/flask.git"),
    ("expressjs/express", "https://github.com/expressjs/express.git"),
    ("spf13/cobra", "https://github.com/spf13/cobra.git"),
]


def _replay_single_repo_stats(
    repo_path: Path,
    max_commits: int,
) -> tuple[int, int, int, list[dict[str, object]]]:
    """Return (evaluated, strict_blocked, evid_blocked, blocked_details) for up to max_commits non-merge commits."""
    log_out = _git(repo_path, "rev-list", "--no-merges", f"-n{max_commits}", "HEAD")
    commits = [c.strip() for c in log_out.splitlines() if c.strip()]
    strict_blocked = 0
    evid_blocked = 0
    evaluated = 0
    blocked_details: list[dict[str, object]] = []

    tmp = Path(tempfile.mkdtemp(prefix="pg-hist-"))
    try:
        clone = tmp / "repo"
        shutil.copytree(repo_path, clone, symlinks=True)
        for sha in commits:
            parent_proc = subprocess.run(
                ["git", "rev-parse", f"{sha}^"],
                cwd=str(clone),
                capture_output=True,
                text=True,
            )
            if parent_proc.returncode != 0:
                continue
            parent = parent_proc.stdout.strip()
            _git(clone, "checkout", "--force", sha)
            r_strict = run_proofgate(clone, mode="static", explicit_base=parent, policy="strict")
            r_evid = run_proofgate(clone, mode="all", explicit_base=parent, policy="evidence")
            evaluated += 1
            if r_strict.status == GateStatus.FAILED:
                strict_blocked += 1
            if r_evid.status == GateStatus.FAILED:
                evid_blocked += 1
                subj_proc = subprocess.run(
                    ["git", "log", "-1", "--format=%s", sha],
                    cwd=str(clone),
                    capture_output=True,
                    text=True,
                )
                subject = subj_proc.stdout.strip() if subj_proc.returncode == 0 else ""
                err_findings = [
                    {
                        "rule_id": f.rule_id,
                        "file": f.file,
                        "line": f.line,
                        "message": f.message,
                    }
                    for f in r_evid.findings
                    if f.severity == "error"
                ]
                blocked_details.append(
                    {
                        "sha": sha[:8],
                        "subject": subject,
                        "findings": err_findings,
                    }
                )
        return evaluated, strict_blocked, evid_blocked, blocked_details
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _print_blocked_details(label: str, details: list[dict[str, object]]) -> None:
    if not details:
        print(f"\n[explain-blocks] {label}: 0 commits blocked by Evidence-Gated v5.")
        return
    print(f"\n[explain-blocks] {label} ({len(details)} commit(s) blocked by Evidence-Gated v5):")
    for item in details:
        print(f"  - {item['sha']} | {item['subject']}")
        for f in item["findings"]:  # type: ignore[index]
            print(f"      * {f['rule_id']} @ {f['file']}:{f['line']} — {f['message']}")


def run_repo_history(repo_path: Path, max_commits: int, explain_blocks: bool = False) -> int:
    """Replay ProofGate across real non-merge commits in a local Git clone."""
    evaluated, strict_blocked, evid_blocked, details = _replay_single_repo_stats(repo_path, max_commits)
    print(f"Repository: {repo_path.name} ({evaluated} commits replayed)")
    print(f"  Strict Static blocked  : {strict_blocked}/{evaluated} ({100.0 * strict_blocked / max(1, evaluated):.1f}%)")
    print(f"  Evidence-Gated blocked : {evid_blocked}/{evaluated} ({100.0 * evid_blocked / max(1, evaluated):.1f}%)")
    if explain_blocks:
        _print_blocked_details(repo_path.name, details)
    return 0


def run_oss_all(max_commits: int, cache_dir: Path | None = None, explain_blocks: bool = False) -> int:
    """One-command 4-repo real-OSS history benchmark (Click, Flask, Express, Cobra)."""
    temp_root = None
    if cache_dir is None:
        temp_root = Path(tempfile.mkdtemp(prefix="pg-oss-all-"))
        work_dir = temp_root
    else:
        work_dir = cache_dir
        work_dir.mkdir(parents=True, exist_ok=True)

    tot_eval = 0
    tot_strict = 0
    tot_evid = 0
    all_details: list[tuple[str, list[dict[str, object]]]] = []
    try:
        print(f"| Repository ({max_commits} commits) | Strict Static Blocked | Evidence-Gated v5 Blocked |")
        print("|---|---|---|")
        for label, url in DEFAULT_OSS_REPOS:
            slug = label.replace("/", "-")
            dest = work_dir / slug
            if not dest.exists():
                subprocess.run(
                    ["git", "clone", "--quiet", "--depth", str(max_commits + 5), url, str(dest)],
                    check=True,
                )
            ev, sb, eb, details = _replay_single_repo_stats(dest, max_commits)
            tot_eval += ev
            tot_strict += sb
            tot_evid += eb
            all_details.append((label, details))
            print(
                f"| `{label}` | {sb}/{ev} ({100.0 * sb / max(1, ev):.1f}%) | "
                f"{eb}/{ev} ({100.0 * eb / max(1, ev):.1f}%) |"
            )
        print(
            f"| **Combined ({tot_eval} commits)** | **{tot_strict}/{tot_eval} ({100.0 * tot_strict / max(1, tot_eval):.1f}%)** | "
            f"**{tot_evid}/{tot_eval} ({100.0 * tot_evid / max(1, tot_eval):.1f}%)** |"
        )
        if explain_blocks:
            for label, details in all_details:
                _print_blocked_details(label, details)
        return 0
    finally:
        if temp_root is not None:
            shutil.rmtree(temp_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark Strict Static vs. Evidence-Gated ProofGate.")
    parser.add_argument("--repo", default=None, help="Optional path to a local Git repo to replay real commit history.")
    parser.add_argument("--oss-all", action="store_true", help="Shallow-clone and replay pallets/click, pallets/flask, expressjs/express, and spf13/cobra.")
    parser.add_argument("--cache-dir", default=None, help="Optional directory to cache shallow clones for --oss-all.")
    parser.add_argument("--commits", type=int, default=50, help="Number of recent non-merge commits to replay.")
    parser.add_argument("--explain-blocks", action="store_true", help="Print commit SHA, subject, rule ID, and file:line for every commit blocked by Evidence-Gated v5.")
    args = parser.parse_args(argv)
    if args.oss_all:
        return run_oss_all(
            args.commits,
            Path(args.cache_dir).resolve() if args.cache_dir else None,
            explain_blocks=args.explain_blocks,
        )
    if args.repo:
        return run_repo_history(Path(args.repo).resolve(), args.commits, explain_blocks=args.explain_blocks)
    return run_builtin_comparison()


if __name__ == "__main__":
    raise SystemExit(main())
