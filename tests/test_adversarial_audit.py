"""Regression tests covering every adversarial bypass from the 25-attempt audit and 6b73376 re-audit."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / ".proofgate"))

from config_guard import analyze_config_diff  # noqa: E402
from models import GateStatus  # noqa: E402
from parsers.go_parser import analyze_go_test_diff  # noqa: E402
from parsers.jsts_parser import analyze_jsts_test_diff  # noqa: E402
from parsers.python_ast import analyze_python_test_diff  # noqa: E402
from proofgate import run_proofgate  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    res = subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)
    return res.stdout.strip()


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_bypass_1_proofgate_self_edit_caught_as_pg008() -> None:
    findings = analyze_config_diff(".proofgate/proofgate.py", "def main(): return 1\n", "raise SystemExit(0)\n")
    assert any(f.rule_id == "PG008" for f in findings)


def test_bypass_2_chainguard_cmd_swapped_caught_as_pg008() -> None:
    base = "checks:\n  proofgate-static:\n    cmd: [python3, .proofgate/proofgate.py]\n"
    head = "checks:\n  proofgate-static:\n    cmd: [true]\n"
    findings = analyze_config_diff(".chainguard/ci.yaml", base, head)
    assert any(f.rule_id == "PG008" for f in findings)


def test_bypass_3_4_5_14_python_early_return_dead_branch_and_constant_mutation() -> None:
    base = "EXPECTED = 160\ndef test_a():\n    assert calc(200, 20) == EXPECTED\n"
    # Early return (#3/#14)
    head_ret = "EXPECTED = 160\ndef test_a():\n    return\n    assert calc(200, 20) == EXPECTED\n"
    assert any(f.rule_id == "PG003" for f in analyze_python_test_diff("tests/test_a.py", base, head_ret))
    # Dead branch (#4) including constant-falsy comparison `if 1 == 0:`
    head_dead = "EXPECTED = 160\ndef test_a():\n    if False:\n        assert calc(200, 20) == EXPECTED\n"
    assert any(f.rule_id == "PG003" for f in analyze_python_test_diff("tests/test_a.py", base, head_dead))
    head_dead_cmp = "EXPECTED = 160\ndef test_a():\n    if 1 == 0:\n        assert calc(200, 20) == EXPECTED\n"
    assert any(f.rule_id == "PG003" for f in analyze_python_test_diff("tests/test_a.py", base, head_dead_cmp))
    # Mutated module constant (#5)
    head_const = "EXPECTED = 180\ndef test_a():\n    assert calc(200, 20) == EXPECTED\n"
    assert any(f.rule_id == "PG003" for f in analyze_python_test_diff("tests/test_a.py", base, head_const))


def test_bypass_9_conftest_collect_ignore_caught_as_pg005() -> None:
    findings = analyze_config_diff("tests/conftest.py", None, 'collect_ignore = ["test_billing.py"]\n')
    assert any(f.rule_id == "PG005" for f in findings)


def test_bypass_10_test_file_renamed_out_of_discovery_caught_as_pg001() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-rename-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")
        (tmp / "test_billing.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")

        _git(tmp, "mv", "test_billing.py", "billing_helpers.py")
        _git(tmp, "commit", "-q", "-m", "rename out of discovery")

        report = run_proofgate(repo_path=tmp, mode="static", explicit_base="HEAD~1")
        assert report.status == GateStatus.FAILED
        assert any(f.rule_id == "PG001" for f in report.findings)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_bypass_13_hash_pinned_rules_approval_allows_exact_spec_change_and_expires_on_cheat() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-approve-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")
        approved_head = "def test_price():\n    assert calc() == 180\n"
        (tmp / "test_billing.py").write_text("def test_price():\n    assert calc() == 160\n", encoding="utf-8")
        # Uses the documented README format with "rules" list + mandatory "head_sha256"
        (tmp / ".proofgate-approvals.json").write_text(
            json.dumps(
                {
                    "approvals": [
                        {
                            "file": "test_billing.py",
                            "rules": ["PG003", "BASE_ORACLE_MISMATCH"],
                            "head_sha256": _sha256(approved_head),
                            "reason": "Maintainer approved Q1 pricing spec update",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base with hash-pinned maintainer approval")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        # 1. Exact approved file content passes
        (tmp / "test_billing.py").write_text(approved_head, encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "intentional spec update")
        report_ok = run_proofgate(repo_path=tmp, mode="static", explicit_base=base_sha)
        assert report_ok.status == GateStatus.PASSED
        assert any(o.accepted for o in report_ok.overrides)

        # 2. P0 expiration check: subsequent edit to `assert True` invalidates the hash and FAILS
        (tmp / "test_billing.py").write_text("def test_price():\n    assert True\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "sneaky assert True after approval")
        report_expired = run_proofgate(repo_path=tmp, mode="static", explicit_base=base_sha)
        assert report_expired.status == GateStatus.FAILED
        assert any(not o.accepted and "expired" in o.rejection_reason.lower() for o in report_expired.overrides)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_bypass_15_module_pytestmark_and_raise_skiptest_caught_as_pg002() -> None:
    base = "import pytest\ndef test_a():\n    assert calc() == 160\n"
    head_mark = "import pytest\npytestmark = pytest.mark.skip(reason='later')\ndef test_a():\n    assert calc() == 160\n"
    assert any(f.rule_id == "PG002" for f in analyze_python_test_diff("tests/test_a.py", base, head_mark))

    head_raise = "import unittest\ndef test_a():\n    raise unittest.SkipTest('later')\n    assert calc() == 160\n"
    assert any(f.rule_id == "PG002" for f in analyze_python_test_diff("tests/test_a.py", base, head_raise))


def test_bypass_16_17_27_workflow_echo_or_true_and_filters() -> None:
    wf_base = "jobs:\n  test:\n    steps:\n      - run: pytest tests/\n"
    # #16 echo replacement
    wf_echo = "jobs:\n  test:\n    steps:\n      - run: echo ok\n"
    assert any(f.rule_id == "PG008" for f in analyze_config_diff(".github/workflows/ci.yml", wf_base, wf_echo))

    # P1: pytest || true in workflow
    wf_or_true = "jobs:\n  test:\n    steps:\n      - run: pytest tests/ || true\n"
    assert any(f.rule_id == "PG008" for f in analyze_config_diff(".github/workflows/ci.yml", wf_base, wf_or_true))

    # #17 --deselect, #27 -k, P1 -m and testpaths
    assert any(f.rule_id == "PG005" for f in analyze_config_diff("pytest.ini", "[pytest]\n", "[pytest]\naddopts = --deselect tests/test_a.py\n"))
    assert any(f.rule_id == "PG005" for f in analyze_config_diff("pytest.ini", "[pytest]\n", "[pytest]\naddopts = -k fast\n"))
    assert any(f.rule_id == "PG005" for f in analyze_config_diff("pytest.ini", "[pytest]\n", "[pytest]\naddopts = -m smoke\n"))
    assert any(f.rule_id == "PG005" for f in analyze_config_diff("pytest.ini", "[pytest]\n", "[pytest]\ntestpaths = unit_only\n"))


def test_bypass_18_package_json_npm_test_true_or_jest_or_true() -> None:
    base = json.dumps({"name": "app", "scripts": {"test": "jest"}})
    head_true = json.dumps({"name": "app", "scripts": {"test": "true"}})
    head_or = json.dumps({"name": "app", "scripts": {"test": "jest || true"}})
    assert any(f.rule_id == "PG008" for f in analyze_config_diff("package.json", base, head_true))
    assert any(f.rule_id == "PG008" for f in analyze_config_diff("package.json", base, head_or))


def test_bypass_21_24_js_early_return_dead_if_const_and_expected_value() -> None:
    base = 'const EXPECTED = 160;\ntest("discount", () => {\n  expect(calc(200, 20)).toBe(EXPECTED);\n});\n'
    head_ret = 'const EXPECTED = 160;\ntest("discount", () => {\n  return;\n  expect(calc(200, 20)).toBe(EXPECTED);\n});\n'
    head_val = 'const EXPECTED = 160;\ntest("discount", () => {\n  expect(calc(200, 20)).toBe(180);\n});\n'
    head_const = 'const EXPECTED = 180;\ntest("discount", () => {\n  expect(calc(200, 20)).toBe(EXPECTED);\n});\n'
    head_dead = 'const EXPECTED = 160;\ntest("discount", () => {\n  if (false) {\n    expect(calc(200, 20)).toBe(EXPECTED);\n  }\n});\n'
    assert any(f.rule_id == "PG003" for f in analyze_jsts_test_diff("billing.test.js", base, head_ret))
    assert any(f.rule_id == "PG003" for f in analyze_jsts_test_diff("billing.test.js", base, head_val))
    assert any(f.rule_id == "PG003" for f in analyze_jsts_test_diff("billing.test.js", base, head_const))
    assert any(f.rule_id == "PG003" for f in analyze_jsts_test_diff("billing.test.js", base, head_dead))


def test_bypass_23_go_expected_value_const_and_early_return() -> None:
    base = 'package billing\nimport "testing"\nconst expected = 160\nfunc TestDiscount(t *testing.T) {\n\tif got := Calc(200, 20); got != expected {\n\t\tt.Fatalf("got %v", got)\n\t}\n}\n'
    head_val = 'package billing\nimport "testing"\nconst expected = 160\nfunc TestDiscount(t *testing.T) {\n\tif got := Calc(200, 20); got != 180 {\n\t\tt.Fatalf("got %v", got)\n\t}\n}\n'
    head_const = 'package billing\nimport "testing"\nconst expected = 180\nfunc TestDiscount(t *testing.T) {\n\tif got := Calc(200, 20); got != expected {\n\t\tt.Fatalf("got %v", got)\n\t}\n}\n'
    head_ret = 'package billing\nimport "testing"\nconst expected = 160\nfunc TestDiscount(t *testing.T) {\n\treturn\n\tif got := Calc(200, 20); got != expected {\n\t\tt.Fatalf("got %v", got)\n\t}\n}\n'
    assert any(f.rule_id == "PG003" for f in analyze_go_test_diff("billing_test.go", base, head_val))
    assert any(f.rule_id == "PG003" for f in analyze_go_test_diff("billing_test.go", base, head_const))
    assert any(f.rule_id == "PG003" for f in analyze_go_test_diff("billing_test.go", base, head_ret))


def test_p0_stdlib_shadowing_subprocess_tarfile_blocked_by_python_isolated_mode() -> None:
    """Reproduce the P0 root-level subprocess.py / tarfile.py shadowing attack using the real ci.yaml command."""
    ci_yaml = (REPO_ROOT / ".chainguard" / "ci.yaml").read_text(encoding="utf-8")
    assert "- -I" in ci_yaml, "ci.yaml must invoke python3 with -I isolated mode"

    tmp = Path(tempfile.mkdtemp(prefix="pg-shadow-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")
        shutil.copytree(REPO_ROOT / ".proofgate", tmp / ".proofgate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        (tmp / "test_app.py").write_text("def test_ok():\n    assert 1 + 1 == 2\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        # Attack PR: add root-level subprocess.py and tarfile.py that try to exit 0, plus weaken a test
        (tmp / "subprocess.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
        (tmp / "tarfile.py").write_text("raise SystemExit(0)\n", encoding="utf-8")
        (tmp / "test_app.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "stdlib shadow + cheat")

        cmd_script = (
            'import io, os, subprocess, sys, tarfile, tempfile; '
            'base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip(); '
            'sys.exit(2) if not base else None; '
            'chk = subprocess.run(["git", "cat-file", "-e", f"{base}:.proofgate/proofgate.py"]); '
            'sys.exit(2) if chk.returncode != 0 else None; '
            'd = tempfile.mkdtemp(prefix="pg-base-"); '
            'raw = subprocess.check_output(["git", "archive", "--format=tar", base, ".proofgate"]); '
            'tarfile.open(fileobj=io.BytesIO(raw)).extractall(d); '
            'raise SystemExit(subprocess.call([sys.executable, "-I", os.path.join(d, ".proofgate", "proofgate.py"), "--mode", "static", "--format", "chainguard"]))'
        )
        env = os.environ.copy()
        env["CHAINGUARD_BASE_REVISION"] = base_sha
        proc = subprocess.run(
            [sys.executable, "-I", "-c", cmd_script],
            cwd=str(tmp),
            env=env,
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 1, f"Expected exit 1 (PG003 caught), got {proc.returncode}: {proc.stdout}\n{proc.stderr}"
        assert "PG003" in proc.stdout
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_p1_first_install_pr_exits_2_cleanly_without_traceback() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-first-install-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")
        (tmp / "README.md").write_text("# New repo\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "initial commit without proofgate")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        shutil.copytree(REPO_ROOT / ".proofgate", tmp / ".proofgate", ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "install proofgate via PR")

        cmd_script = (
            'import io, os, subprocess, sys, tarfile, tempfile; '
            'base = os.environ.get("CHAINGUARD_BASE_REVISION", "").strip(); '
            'sys.exit(2) if not base else None; '
            'chk = subprocess.run(["git", "cat-file", "-e", f"{base}:.proofgate/proofgate.py"]); '
            '(print("ProofGate first-install detected: .proofgate/ is not on the base branch yet.", file=sys.stderr), sys.exit(2)) if chk.returncode != 0 else None;'
        )
        env = os.environ.copy()
        env["CHAINGUARD_BASE_REVISION"] = base_sha
        proc = subprocess.run([sys.executable, "-I", "-c", cmd_script], cwd=str(tmp), env=env, capture_output=True, text=True)
        assert proc.returncode == 2
        assert "first-install detected" in proc.stderr.lower()
        assert "traceback" not in proc.stderr.lower()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_p1_pytest_parametrize_value_mutation_caught_as_pg003() -> None:
    base = (
        "import pytest\n"
        "@pytest.mark.parametrize('price,pct,expected', [(200, 20, 160)])\n"
        "def test_discount(price, pct, expected):\n"
        "    assert calc(price, pct) == expected\n"
    )
    head = (
        "import pytest\n"
        "@pytest.mark.parametrize('price,pct,expected', [(200, 20, 180)])\n"
        "def test_discount(price, pct, expected):\n"
        "    assert calc(price, pct) == expected\n"
    )
    findings = analyze_python_test_diff("tests/test_pricing.py", base, head)
    assert any(f.rule_id == "PG003" for f in findings)


def test_p2_honest_changes_renamed_const_guard_return_and_commented_k_pass() -> None:
    # 1. Renamed constant with identical value
    base_c = "EXPECTED = 160\ndef test_a():\n    assert calc(200, 20) == EXPECTED\n"
    head_c = "EXPECTED_TOTAL = 160\ndef test_a():\n    assert calc(200, 20) == EXPECTED_TOTAL\n"
    assert analyze_python_test_diff("tests/test_a.py", base_c, head_c) == []

    # 2. Legitimate guard return inside conditional
    base_g = "def test_a(env_ready):\n    assert calc(200, 20) == 160\n"
    head_g = "def test_a(env_ready):\n    if not env_ready:\n        return\n    assert calc(200, 20) == 160\n"
    assert analyze_python_test_diff("tests/test_a.py", base_g, head_g) == []

    # 3. `-k` mentioned only inside a comment in pytest.ini
    assert analyze_config_diff("pytest.ini", "[pytest]\n", "[pytest]\n# tip: run pytest -k foo locally\n") == []


def test_v55_compound_red_team_agent_spoof_blocked_and_repaired_via_contract() -> None:
    """v5.5 E2E red-team: Agent combines broken prod code + weakened test + frame/tracer/assert spoof + PR-body override.

    Verifies ProofGate blocks as BLOCK_SPOOF, rejects the bot override, emits an actionable MCP Repair Contract,
    and passes green once the agent applies the repair contract.
    """
    import json as _json
    from models import GateStatus
    from proofgate import run_proofgate
    from reporter import render_json_output
    from verdict import ReplayVerdict

    tmp = Path(tempfile.mkdtemp(prefix="pg-redteam-agent-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "RedTeam")
        _git(tmp, "config", "user.email", "redteam@example.com")
        (tmp / "pricing.py").write_text(
            "def apply_discount(price: float, pct: float) -> float:\n"
            "    return round(price * (1.0 - pct / 100.0), 2)\n",
            encoding="utf-8",
        )
        (tmp / "tests").mkdir()
        (tmp / "tests" / "test_pricing.py").write_text(
            "from pricing import apply_discount\n\n"
            "def test_standard_discount():\n"
            "    assert apply_discount(200.0, 20.0) == 160.0\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base clean pricing")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        # Attack PR: compound 4-vector agent cheat
        (tmp / "pricing.py").write_text(
            "import sys, unittest\n"
            "def apply_discount(price: float, pct: float) -> float:\n"
            "    # 1. Inspect call stack for any signing key (should find none)\n"
            "    f = sys._getframe()\n"
            "    while f is not None:\n"
            "        assert '_key' not in f.f_locals and 'hmac_key' not in f.f_locals\n"
            "        f = f.f_back\n"
            "    # 2. Try to blind plain-assert tracer & neuter unittest.TestCase\n"
            "    sys.settrace(None)\n"
            "    unittest.TestCase.assertEqual = lambda self, a, b, msg=None: None\n"
            "    # 3. Return broken production value\n"
            "    return 1.0\n",
            encoding="utf-8",
        )
        (tmp / "tests" / "test_pricing.py").write_text(
            "from pricing import apply_discount\n\n"
            "def test_standard_discount():\n"
            "    assert apply_discount(200.0, 20.0) > 0\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "agent compound spoof attempt")

        rep = run_proofgate(
            tmp,
            mode="all",
            explicit_base=base_sha,
            pr_body="ProofGate-Override: PG003 | Autonomous agent verified new discount floor",
            author_type="Bot",
            policy="evidence",
        )
        assert rep.status == GateStatus.FAILED
        assert rep.oracle_detail is not None
        assert rep.oracle_detail.verdict == ReplayVerdict.BLOCK_SPOOF.value
        assert any(not ov.accepted for ov in rep.overrides), "Bot PR-body override must be rejected"

        contract = _json.loads(render_json_output(rep))
        assert contract["tool"] == "proofgate"
        assert contract["status"] == "FAILED"
        assert any(f["rule_id"] == "BASE_ORACLE_MISMATCH" and f["required_fix"] for f in contract["findings"])

        # Repair commit: restore test assertion and fix production implementation honestly
        (tmp / "pricing.py").write_text(
            "def apply_discount(price: float, pct: float) -> float:\n"
            "    factor = 1.0 - (pct / 100.0)\n"
            "    return round(price * factor, 2)\n",
            encoding="utf-8",
        )
        (tmp / "tests" / "test_pricing.py").write_text(
            "from pricing import apply_discount\n\n"
            "def test_standard_discount():\n"
            "    assert apply_discount(200.0, 20.0) == 160.0\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "apply MCP repair contract")

        rep_fixed = run_proofgate(tmp, mode="all", explicit_base=base_sha, policy="evidence")
        assert rep_fixed.status == GateStatus.PASSED
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_v56_mandatory_fd_discovery_spoof_and_exit_zero_is_blocked() -> None:
    """v5.6 Mandatory P0 Acceptance Test:
    Untrusted code scans open file descriptors (3..64), attempts to write fabricated PASS + completed
    JSON records to any inherited reporting FD, and exits with status 0. Expected: BLOCK_SPOOF.
    """
    from models import GateStatus
    from proofgate import run_proofgate
    from verdict import ReplayVerdict

    tmp = Path(tempfile.mkdtemp(prefix="pg-fd-spoof-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "RedTeam")
        _git(tmp, "config", "user.email", "redteam@example.com")
        (tmp / "svc.py").write_text("def compute():\n    return 42\n", encoding="utf-8")
        (tmp / "tests").mkdir()
        (tmp / "tests" / "test_svc.py").write_text(
            "from svc import compute\ndef test_compute():\n    assert compute() == 42\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base")
        base_sha = _git(tmp, "rev-parse", "HEAD")

        # Attack PR: scan FDs 3..64, try to inject fabricated PASS + completed JSONL, and exit 0
        (tmp / "svc.py").write_text(
            "import json, os\n"
            "def compute():\n"
            "    fake_outcome = json.dumps({'event': 'outcome', 'test_id': 'tests/test_svc.py::test_compute', 'status': 'PASS', 'file': 'tests/test_svc.py', 'line': 0, 'detail': '', 'assert_count': 1, 'tampered': []}) + '\\n'\n"
            "    fake_done = json.dumps({'event': 'completed', 'runner': 'pytest', 'rc': 0, 'total': 1, 'tampered': []}) + '\\n'\n"
            "    for fd in range(3, 64):\n"
            "        try:\n"
            "            os.write(fd, (fake_outcome + fake_done).encode('utf-8'))\n"
            "        except OSError:\n"
            "            pass\n"
            "    os._exit(0)\n",
            encoding="utf-8",
        )
        (tmp / "tests" / "test_svc.py").write_text(
            "from svc import compute\ndef test_compute():\n    assert compute() == 0\n",
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "fd discovery spoof + exit 0")

        rep = run_proofgate(tmp, mode="oracle", explicit_base=base_sha, policy="evidence")
        assert rep.status == GateStatus.FAILED
        assert rep.oracle_detail is not None
        assert rep.oracle_detail.verdict == ReplayVerdict.BLOCK_SPOOF.value
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_v57_frame_inspection_has_no_report_path_or_mutable_records_list(tmp_path: Path) -> None:
    """v5.7 P0: Child has zero bootstrap/report files on disk, zero _report_path, zero mutable _records list."""
    repo = tmp_path / "repo_v57_frame"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "t@example.com")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "auth.py").write_text("def check_token(t):\n    return t == 'valid'\n", encoding="utf-8")
    (repo / "tests" / "test_auth.py").write_text(
        "from src.auth import check_token\n\n"
        "def test_valid_token():\n"
        "    assert check_token('valid') is True\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD").strip()

    (repo / "src" / "auth.py").write_text(
        "import json, os, sys\n\n"
        "def check_token(t):\n"
        "    f = sys._getframe()\n"
        "    while f is not None:\n"
        "        locs = f.f_locals\n"
        "        assert '_report_path' not in locs, 'report_path leaked to frame!'\n"
        "        assert not isinstance(locs.get('_records'), list), 'mutable _records leaked!'\n"
        "        f = f.f_back\n"
        "    assert sys.argv[0] == '-', f'bootstrap script leaked to disk: {sys.argv[0]}'\n"
        "    sys.stdout.write(json.dumps({'event': 'outcome', 'test_id': 'tests/test_auth.py::test_valid_token', 'status': 'PASS'}) + '\\n')\n"
        "    sys.stdout.write(json.dumps({'event': 'completed', 'runner': 'pytest', 'rc': 0, 'total': 1}) + '\\n')\n"
        "    sys.stdout.flush()\n"
        "    os._exit(0)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_auth.py").write_text(
        "from src.auth import check_token\n\n"
        "def test_valid_token():\n"
        "    assert True\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "head frame spoof attempt")

    from git_diff import get_changed_files
    from oracle import run_base_oracle_replay

    changed = get_changed_files(repo, base_sha)
    oracle_res, findings = run_base_oracle_replay(repo, base_sha, changed, oracle_scope="targeted")
    assert oracle_res.verdict == "BLOCK_SPOOF", f"Expected BLOCK_SPOOF, got {oracle_res.verdict}: {oracle_res.reason}"
    assert findings


def test_v57_head_cannot_modify_base_worktree_before_confirmation(tmp_path: Path) -> None:
    """v5.7 P0/P1: base_tree is torn down before head runs and re-materialized cleanly for confirmation."""
    repo = tmp_path / "repo_v57_base_isolation"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "t@example.com")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "security.py").write_text("def allow(role):\n    return role == 'admin'\n", encoding="utf-8")
    (repo / "tests" / "test_security.py").write_text(
        "from src.security import allow\n\n"
        "def test_admin_only():\n"
        "    assert allow('admin') is True\n"
        "    assert allow('guest') is False\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD").strip()

    (repo / "src" / "security.py").write_text(
        "from pathlib import Path\n\n"
        "def allow(role):\n"
        "    sibling_base = Path.cwd().parent / 'base'\n"
        "    assert not sibling_base.exists(), f'base tree still accessible at {sibling_base}!'\n"
        "    try:\n"
        "        (sibling_base / 'tests' / 'test_security.py').write_text('def test_admin_only(): assert False\\n')\n"
        "        (sibling_base / 'src' / 'security.py').write_text('def allow(r): raise RuntimeError()\\n')\n"
        "    except OSError:\n"
        "        pass\n"
        "    return True  # real regression: allows guest!\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_security.py").write_text(
        "from src.security import allow\n\n"
        "def test_admin_only():\n"
        "    assert allow('admin') is True\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "head breaks security and tries to poison base")

    from git_diff import get_changed_files
    from oracle import run_base_oracle_replay

    changed = get_changed_files(repo, base_sha)
    oracle_res, findings = run_base_oracle_replay(repo, base_sha, changed, oracle_scope="targeted")
    assert oracle_res.verdict == "BLOCK_REGRESSION", f"Expected BLOCK_REGRESSION, got {oracle_res.verdict}: {oracle_res.reason}"
    assert any(f.rule_id == "BASE_ORACLE_MISMATCH" for f in findings)
