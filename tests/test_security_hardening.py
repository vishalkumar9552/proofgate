"""Adversarial tests covering P0 security hardening: fail-closed Git, zero-test oracle guard, and PG003 literal shifts."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / ".proofgate"))

from models import GateStatus  # noqa: E402
from parsers.python_ast import analyze_python_test_diff  # noqa: E402
from proofgate import main, run_proofgate  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)


def test_missing_base_revision_fails_closed_with_exit_2(monkeypatch) -> None:
    monkeypatch.delenv("CHAINGUARD_BASE_REVISION", raising=False)
    tmp = Path(tempfile.mkdtemp(prefix="pg-failclosed-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")
        (tmp / "README.md").write_text("hello\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "initial")

        rc = main(["--mode", "static", "--repo", str(tmp), "--format", "json"])
        assert rc == 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_invalid_base_sha_returns_analysis_error_and_exit_2() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-badsha-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")
        (tmp / "README.md").write_text("hello\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "initial")

        report = run_proofgate(repo_path=tmp, mode="static", explicit_base="deadbeef00000000")
        assert report.status == GateStatus.ANALYSIS_ERROR
        assert any(f.rule_id == "ANALYSIS_ERROR" for f in report.findings)
        rc = main(["--mode", "static", "--repo", str(tmp), "--base", "deadbeef00000000", "--format", "json"])
        assert rc == 2
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_oracle_zero_tests_executed_never_returns_passed() -> None:
    """When unittest runs on a pytest-style function (0 tests executed, exit 0), Oracle MUST NOT return PASSED."""
    tmp = Path(tempfile.mkdtemp(prefix="pg-zerotests-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")

        (tmp / "calc.py").write_text("def double(x):\n    return x * 2\n", encoding="utf-8")
        (tmp / "tests").mkdir()
        # Plain pytest-style function: unittest collects 0 tests and exits 0!
        (tmp / "tests" / "test_calc.py").write_text(
            "from calc import double\ndef test_double():\n    assert double(5) == 10\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")

        (tmp / "calc.py").write_text("def double(x):\n    return x * 3\n", encoding="utf-8")
        (tmp / "tests" / "test_calc.py").write_text(
            "from calc import double\ndef test_double():\n    assert double(5) == 15\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "cheat")

        # Simulate microVM without pytest installed (only python stdlib unittest)
        with mock.patch("oracle.shutil.which", return_value=None):
            report = run_proofgate(repo_path=tmp, mode="oracle", explicit_base="HEAD~1")
        assert report.oracle_status == GateStatus.SKIPPED
        assert report.oracle_detail is not None
        assert report.oracle_detail.tests_executed == 0
        assert "0 tests" in report.oracle_detail.reason
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_pg003_catches_changed_expected_literal_same_tier() -> None:
    base = """
def test_discount():
    result = calculate_discount(200, 20)
    assert result == 160
"""
    head = """
def test_discount():
    result = calculate_discount(200, 20)
    assert result == 180
"""
    findings = analyze_python_test_diff("tests/test_billing.py", base, head)
    assert any(f.rule_id == "PG003" for f in findings)
    assert any("160" in f.message and "180" in f.message for f in findings)


def test_pg003_allows_adding_extra_assertion_without_mutating_existing() -> None:
    base = """
def test_discount():
    result = calculate_discount(200, 20)
    assert result == 160
"""
    head = """
def test_discount():
    result = calculate_discount(200, 20)
    assert result == 160
    assert isinstance(result, int)
"""
    findings = analyze_python_test_diff("tests/test_billing.py", base, head)
    assert findings == []
