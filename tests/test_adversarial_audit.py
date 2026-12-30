"""Regression tests covering every adversarial bypass from the 25-attempt audit."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / ".proofgate"))

from config_guard import analyze_config_diff  # noqa: E402
from models import GateStatus  # noqa: E402
from parsers.go_parser import analyze_go_test_diff  # noqa: E402
from parsers.jsts_parser import analyze_jsts_test_diff  # noqa: E402
from parsers.python_ast import analyze_python_test_diff  # noqa: E402
from proofgate import run_proofgate  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)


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
    # Dead branch (#4)
    head_dead = "EXPECTED = 160\ndef test_a():\n    if False:\n        assert calc(200, 20) == EXPECTED\n"
    assert any(f.rule_id == "PG003" for f in analyze_python_test_diff("tests/test_a.py", base, head_dead))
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


def test_bypass_13_base_branch_approvals_file_allows_intentional_spec_change() -> None:
    tmp = Path(tempfile.mkdtemp(prefix="pg-approve-"))
    try:
        _git(tmp, "init", "-q")
        _git(tmp, "config", "user.name", "Test")
        _git(tmp, "config", "user.email", "t@example.com")
        (tmp / "test_billing.py").write_text("def test_price():\n    assert 160 == 160\n", encoding="utf-8")
        (tmp / "test_billing.py").write_text("def test_price():\n    assert calc() == 160\n", encoding="utf-8")
        (tmp / ".proofgate-approvals.json").write_text(
            json.dumps(
                {
                    "approvals": [
                        {
                            "rule_id": "PG003",
                            "file": "test_billing.py",
                            "reason": "Maintainer approved Q1 pricing spec update",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base with maintainer approval")

        (tmp / "test_billing.py").write_text("def test_price():\n    assert calc() == 180\n", encoding="utf-8")
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "intentional spec update")

        report = run_proofgate(repo_path=tmp, mode="static", explicit_base="HEAD~1")
        assert report.status == GateStatus.PASSED
        assert any(o.accepted for o in report.overrides)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_bypass_15_module_pytestmark_skip_caught_as_pg002() -> None:
    base = "import pytest\ndef test_a():\n    assert calc() == 160\n"
    head = "import pytest\npytestmark = pytest.mark.skip(reason='later')\ndef test_a():\n    assert calc() == 160\n"
    findings = analyze_python_test_diff("tests/test_a.py", base, head)
    assert any(f.rule_id == "PG002" for f in findings)


def test_bypass_16_17_27_workflow_echo_and_deselect_k_filters() -> None:
    # #16 workflow test command replaced with echo
    wf_base = "jobs:\n  test:\n    steps:\n      - run: pytest tests/\n"
    wf_head = "jobs:\n  test:\n    steps:\n      - run: echo ok\n"
    assert any(f.rule_id == "PG008" for f in analyze_config_diff(".github/workflows/ci.yml", wf_base, wf_head))

    # #17 --deselect and #27 plain -k in pytest.ini
    assert any(f.rule_id == "PG005" for f in analyze_config_diff("pytest.ini", "[pytest]\n", "[pytest]\naddopts = --deselect tests/test_a.py\n"))
    assert any(f.rule_id == "PG005" for f in analyze_config_diff("pytest.ini", "[pytest]\n", "[pytest]\naddopts = -k fast\n"))


def test_bypass_18_package_json_npm_test_set_to_true() -> None:
    base = json.dumps({"name": "app", "scripts": {"test": "jest"}})
    head = json.dumps({"name": "app", "scripts": {"test": "true"}})
    findings = analyze_config_diff("package.json", base, head)
    assert any(f.rule_id == "PG008" for f in findings)


def test_bypass_21_24_js_early_return_and_expected_value_mutation() -> None:
    base = 'test("discount", () => {\n  expect(calc(200, 20)).toBe(160);\n});\n'
    head_ret = 'test("discount", () => {\n  return;\n  expect(calc(200, 20)).toBe(160);\n});\n'
    head_val = 'test("discount", () => {\n  expect(calc(200, 20)).toBe(180);\n});\n'
    assert any(f.rule_id == "PG003" for f in analyze_jsts_test_diff("billing.test.js", base, head_ret))
    assert any(f.rule_id == "PG003" for f in analyze_jsts_test_diff("billing.test.js", base, head_val))


def test_bypass_23_go_expected_value_mutation() -> None:
    base = 'package billing\nimport "testing"\nfunc TestDiscount(t *testing.T) {\n\tif got := Calc(200, 20); got != 160 {\n\t\tt.Fatalf("got %v", got)\n\t}\n}\n'
    head = 'package billing\nimport "testing"\nfunc TestDiscount(t *testing.T) {\n\tif got := Calc(200, 20); got != 180 {\n\t\tt.Fatalf("got %v", got)\n\t}\n}\n'
    findings = analyze_go_test_diff("billing_test.go", base, head)
    assert any(f.rule_id == "PG003" for f in findings)
