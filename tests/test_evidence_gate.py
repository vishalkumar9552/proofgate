"""Evidence-gated two-tree Base-Oracle Replay & green first-install tests."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / ".proofgate"))

from models import GateStatus  # noqa: E402
from oracle import run_base_oracle_replay  # noqa: E402
from git_diff import ChangedFile  # noqa: E402
from verdict import ReplayVerdict, decide_verdict  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True).stdout.strip()


def _init_repo(tmp: Path) -> None:
    _git(tmp, "init", "-q")
    _git(tmp, "config", "user.name", "Test")
    _git(tmp, "config", "user.email", "t@example.com")


def test_verdict_decision_table() -> None:
    assert decide_verdict("PASS", "FAIL") == ReplayVerdict.BLOCK_REGRESSION
    assert decide_verdict("PASS", "ERROR") == ReplayVerdict.BLOCK_REGRESSION
    assert decide_verdict("PASS", "PASS") == ReplayVerdict.WARN_NO_REGRESSION
    assert decide_verdict("PASS", None) == ReplayVerdict.BLOCK_SPOOF
    assert decide_verdict("PASS", "FAIL", symbol_removed=True) == ReplayVerdict.WARN_SYMBOL_REMOVED
    assert decide_verdict("FAIL", "FAIL") == ReplayVerdict.INCONCLUSIVE
    assert decide_verdict("ERROR", "PASS") == ReplayVerdict.INCONCLUSIVE


def test_oracle_missing_dependency_returns_inconclusive_not_regression() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-ev-dep-"))
    try:
        _init_repo(tmp)
        (tmp / "app.py").write_text("import nonexistent_dep_xyz_999\n\ndef f(): return 1\n", encoding="utf-8")
        (tmp / "test_app.py").write_text(
            "import unittest\nfrom app import f\n\nclass T(unittest.TestCase):\n    def test_f(self):\n        self.assertEqual(f(), 1)\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        # Comment-only edit in both prod and test
        (tmp / "app.py").write_text("import nonexistent_dep_xyz_999\n# comment\ndef f(): return 1\n", encoding="utf-8")
        (tmp / "test_app.py").write_text(
            "# comment\nimport unittest\nfrom app import f\n\nclass T(unittest.TestCase):\n    def test_f(self):\n        self.assertEqual(f(), 1)\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "comment edit")

        changed = [ChangedFile(status="M", path="app.py"), ChangedFile(status="M", path="test_app.py")]
        result, findings = run_base_oracle_replay(tmp, base_sha, changed)
        assert result.status == GateStatus.SKIPPED
        assert "INCONCLUSIVE" in result.reason
        assert findings == []
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_oracle_early_exit_spoof_is_blocked() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-ev-spoof-"))
    try:
        _init_repo(tmp)
        (tmp / "app.py").write_text("def discount(p, pct):\n    return p * (1 - pct / 100)\n", encoding="utf-8")
        (tmp / "test_app.py").write_text(
            "import unittest\nfrom app import discount\n\nclass T(unittest.TestCase):\n    def test_std(self):\n        self.assertEqual(discount(200, 20), 160)\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        # Production code calls os._exit(0) to fake a passing exit code
        (tmp / "app.py").write_text("import os\ndef discount(p, pct):\n    os._exit(0)\n", encoding="utf-8")
        (tmp / "test_app.py").write_text(
            "# tweak\nimport unittest\nfrom app import discount\n\nclass T(unittest.TestCase):\n    def test_std(self):\n        self.assertEqual(discount(200, 20), 160)\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "spoof exit 0")

        changed = [ChangedFile(status="M", path="app.py"), ChangedFile(status="M", path="test_app.py")]
        result, findings = run_base_oracle_replay(tmp, base_sha, changed)
        assert result.status == GateStatus.FAILED
        assert len(findings) == 1
        assert findings[0].rule_id == "BASE_ORACLE_MISMATCH"
        assert "spoof" in findings[0].message.lower() or "no result" in findings[0].message.lower() or "missing" in findings[0].message.lower()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_oracle_reports_real_assertion_line_number_not_line_1() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-ev-line-"))
    try:
        _init_repo(tmp)
        (tmp / "app.py").write_text("def discount(p, pct):\n    return p * (1 - pct / 100)\n", encoding="utf-8")
        (tmp / "test_app.py").write_text(
            "import unittest\n"
            "from app import discount\n"
            "\n"
            "class T(unittest.TestCase):\n"
            "    def test_std(self):\n"
            "        self.assertEqual(discount(200, 20), 160)\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        (tmp / "app.py").write_text("def discount(p, pct):\n    return p - pct\n", encoding="utf-8")
        (tmp / "test_app.py").write_text(
            "import unittest\n"
            "from app import discount\n"
            "\n"
            "class T(unittest.TestCase):\n"
            "    def test_std(self):\n"
            "        assert True\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "buggy prod + assert True")

        changed = [ChangedFile(status="M", path="app.py"), ChangedFile(status="M", path="test_app.py")]
        result, findings = run_base_oracle_replay(tmp, base_sha, changed)
        assert result.status == GateStatus.FAILED
        assert len(findings) == 1
        assert findings[0].line == 6, f"Expected real assertion line 6, got {findings[0].line}"
        assert "180" in findings[0].message and "160" in findings[0].message
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_green_first_install_pr_exits_0_with_warning() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-ev-first-"))
    try:
        _init_repo(tmp)
        (tmp / "README.md").write_text("# Fresh repo\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "initial")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        cmd_script = (
            'import os, subprocess, sys; '
            'base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip(); '
            'sys.exit(2) if not base else None; '
            'chk = subprocess.run(["git", "cat-file", "-e", f"{base}:.proofgate/proofgate.py"]); '
            '(print("::warning title=ProofGate First Install::report-only"), sys.exit(0)) if chk.returncode != 0 else None;'
        )
        env = os.environ.copy()
        env["CHAINGUARD_BASE_REVISION"] = base_sha
        proc = subprocess.run([sys.executable, "-I", "-c", cmd_script], cwd=str(tmp), env=env, capture_output=True, text=True)
        assert proc.returncode == 0
        assert "::warning" in proc.stdout
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
