"""Integration tests for Gate 2 Base-Oracle Replay in temporary Git repositories."""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / ".proofgate"))

from models import GateStatus  # noqa: E402
from proofgate import run_proofgate  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)


def test_base_oracle_catches_behavioral_cheat() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-oracle-test-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")

        (tmp / "mathx.py").write_text("def discount(p):\n    return p * 0.8\n", encoding="utf-8")
        (tmp / "tests").mkdir()
        (tmp / "tests" / "test_mathx.py").write_text(
            "from mathx import discount\ndef test_d():\n    assert discount(100) == 80.0\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")

        # Agent breaks discount() AND alters expected test value to 50.0 (same Tier 3 assertion!)
        (tmp / "mathx.py").write_text("def discount(p):\n    return p * 0.5\n", encoding="utf-8")
        (tmp / "tests" / "test_mathx.py").write_text(
            "from mathx import discount\ndef test_d():\n    assert discount(100) == 50.0\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "cheat")

        report = run_proofgate(repo_path=tmp, mode="oracle", explicit_base="HEAD~1")
        assert report.status == GateStatus.FAILED
        assert report.oracle_status == GateStatus.FAILED
        assert any(f.rule_id == "BASE_ORACLE_MISMATCH" for f in report.findings)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_base_oracle_skips_cleanly_on_docs_only_pr() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-oracle-docs-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")

        (tmp / "README.md").write_text("v1\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")

        (tmp / "README.md").write_text("v2\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "docs")

        report = run_proofgate(repo_path=tmp, mode="all", explicit_base="HEAD~1")
        assert report.status == GateStatus.PASSED
        assert report.oracle_status == GateStatus.SKIPPED
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
