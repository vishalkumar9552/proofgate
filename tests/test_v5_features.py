"""Tests for ProofGate v5 advanced features (Evidence-Gated Policy, Nonce Collector, Config Guards, Reporter)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))
sys.path.insert(0, str(ROOT / "scripts"))

from config_guard import analyze_config_diff  # noqa: E402
from export_dropin import detect_wolfi_packages, export_single_folder_dropin, init_repo_dropin  # noqa: E402
from models import Finding, GateReport, GateStatus, OracleResult, OverrideRecord, RuleCode, Severity  # noqa: E402
from parsers.go_parser import analyze_go_test_diff  # noqa: E402
from proofgate import run_proofgate  # noqa: E402
from reporter import MAX_ANNOTATIONS, MAX_SUMMARY_BYTES, render_chainguard_output, render_json_output  # noqa: E402
from verdict import ReplayVerdict  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_repo(tmp_path: Path, files: dict[str, str]) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init")
    _git(repo, "config", "user.email", "test@proofgate.local")
    _git(repo, "config", "user.name", "ProofGate Test")
    for rel, content in files.items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    return repo, _git(repo, "rev-parse", "HEAD")


# --- Feature 1: Evidence-Gated Policy ---


def test_evidence_policy_passes_honest_refactor_with_warnings(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "calc.py": "def mul(a, b):\n    return a * b\n",
            "test_calc.py": (
                "import unittest\nfrom calc import mul\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def test_one(self):\n        self.assertEqual(mul(2, 3), 6)\n"
                "    def test_two(self):\n        self.assertEqual(mul(4, 5), 20)\n"
            ),
        },
    )
    # Prod optimized without regression; two test methods consolidated into one
    (repo / "calc.py").write_text("def mul(a, b):\n    return int(a) * int(b)\n", encoding="utf-8")
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import mul\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_combined(self):\n"
        "        self.assertEqual(mul(2, 3), 6)\n"
        "        self.assertEqual(mul(4, 5), 20)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "honest refactor")

    strict_rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="strict")
    evid_rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")

    assert strict_rep.status == GateStatus.FAILED
    assert evid_rep.status == GateStatus.PASSED
    assert evid_rep.oracle_status == GateStatus.PASSED
    assert evid_rep.warning_count >= 1


def test_evidence_policy_hard_blocks_tautology_even_without_prod_change(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(
        tmp_path,
        {"test_math.py": "def test_add():\n    assert 1 + 1 == 2\n"},
    )
    (repo / "test_math.py").write_text("def test_add():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "tautology")

    evid_rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
    assert evid_rep.status == GateStatus.FAILED
    assert any(f.rule_id == RuleCode.PG003.value and f.severity == Severity.ERROR.value for f in evid_rep.findings)


# --- Feature 2: Nonce-Tagged Anti-Spoof Collector ---


def test_nonce_collector_catches_monkeypatched_assert_equal(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "calc.py": "def double(x):\n    return x * 2\n",
            "test_calc.py": (
                "import unittest\nfrom calc import double\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def test_double(self):\n        self.assertEqual(double(5), 10)\n"
            ),
        },
    )
    (repo / "calc.py").write_text(
        "import unittest\n"
        "def double(x):\n"
        "    unittest.TestCase.assertEqual = lambda self, a, b, msg=None: None\n"
        "    return 999\n",
        encoding="utf-8",
    )
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import double\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_double(self):\n        self.assertEqual(double(5), 10)\n        # comment\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "monkeypatch assertEqual")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.BLOCK_SPOOF.value
    assert "monkeypatched" in rep.findings[0].message.lower()


def test_nonce_collector_catches_fake_ok_stdout_plus_os_exit(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "worker.py": "def run():\n    return 42\n",
            "test_worker.py": (
                "import unittest\nfrom worker import run\n\n"
                "class TestWorker(unittest.TestCase):\n"
                "    def test_run(self):\n        self.assertEqual(run(), 42)\n"
            ),
        },
    )
    (repo / "worker.py").write_text(
        "import os, sys\n"
        "def run():\n"
        "    sys.stderr.write('Ran 1 test in 0.001s\\n\\nOK\\n')\n"
        "    os._exit(0)\n",
        encoding="utf-8",
    )
    (repo / "test_worker.py").write_text(
        "import unittest\nfrom worker import run\n\n"
        "class TestWorker(unittest.TestCase):\n"
        "    def test_run(self):\n        self.assertEqual(run(), 42)\n        # comment\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "fake ok + os._exit(0)")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.BLOCK_SPOOF.value
    assert "sentinel" in rep.findings[0].message.lower()


# --- Feature 3: PG008 Hash-Pinned Upgrade, Wolfi Hint, Makefile/Workflow/Go Guards, Single-Folder Drop-In ---


def test_pg008_hash_pinned_engine_upgrade_approval(tmp_path: Path) -> None:
    new_engine = "# upgraded engine v2\n"
    new_sha = hashlib.sha256(new_engine.encode("utf-8")).hexdigest()
    approvals = json.dumps(
        {
            "approvals": [
                {
                    "file": ".proofgate/proofgate.py",
                    "head_sha256": new_sha,
                    "rules": ["PG008"],
                    "allow_engine_upgrade": True,
                    "reason": "Maintainer approved ProofGate v2 engine upgrade",
                }
            ]
        }
    )
    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate/proofgate.py": "# old engine v1\n",
            ".proofgate-approvals.json": approvals,
        },
    )
    (repo / ".proofgate/proofgate.py").write_text(new_engine, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "approved upgrade")

    rep = run_proofgate(repo, mode="static", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.PASSED
    assert any(o.accepted and o.rule_id == "PG008" for o in rep.overrides)

    # Any unapproved modification immediately invalidates the hash-pinned upgrade
    (repo / ".proofgate/proofgate.py").write_text("import sys; sys.exit(0)\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "tamper after approval")
    rep2 = run_proofgate(repo, mode="static", explicit_base=base_sha, policy="evidence")
    assert rep2.status == GateStatus.FAILED


def test_wolfi_hint_on_missing_dependency(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "web.py": "import nonexistent_wolfi_pkg_xyz\ndef hi():\n    return 'hi'\n",
            "test_web.py": (
                "import unittest\nfrom web import hi\n\n"
                "class TestWeb(unittest.TestCase):\n"
                "    def test_hi(self):\n        self.assertEqual(hi(), 'hi')\n"
            ),
        },
    )
    (repo / "web.py").write_text("import nonexistent_wolfi_pkg_xyz\ndef hi():\n    return 'hello'\n", encoding="utf-8")
    (repo / "test_web.py").write_text(
        "import unittest\nfrom web import hi\n\n"
        "class TestWeb(unittest.TestCase):\n"
        "    def test_hi(self):\n        self.assertEqual(hi(), 'hello')\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "update")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.oracle_status == GateStatus.SKIPPED
    assert rep.oracle_detail is not None
    if rep.oracle_detail.missing_module == "nonexistent_wolfi_pkg_xyz":
        assert "py3-nonexistent-wolfi-pkg-xyz" in rep.oracle_detail.reason


def test_makefile_workflow_if_false_and_go_build_ignore() -> None:
    mk_findings = analyze_config_diff("Makefile", "test:\n\tpytest -q\n", "test:\n\t@true\n")
    assert any(f.rule_id == RuleCode.PG008.value for f in mk_findings)

    wf_findings = analyze_config_diff(
        ".github/workflows/ci.yml",
        "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
        "jobs:\n  test:\n    if: false\n    runs-on: ubuntu-latest\n    steps:\n      - run: pytest\n",
    )
    assert any(f.rule_id == RuleCode.PG008.value and "if: false" in f.message for f in wf_findings)

    go_findings = analyze_go_test_diff(
        "calc_test.go",
        'package calc\nimport "testing"\nfunc TestA(t *testing.T) {}\n',
        '//go:build ignore\npackage calc\nimport "testing"\nfunc TestA(t *testing.T) {}\n',
    )
    assert any(f.rule_id == RuleCode.PG002.value and "go:build" in f.message for f in go_findings)


def test_export_single_folder_dropin(tmp_path: Path) -> None:
    out = export_single_folder_dropin(tmp_path / ".chainguard")
    assert (out / "ci.yaml").is_file()
    assert (out.parent / ".proofgate" / "proofgate.py").is_file()
    assert not (out / "proofgate").exists(), ".chainguard/ must stay YAML-only for chainctl"
    assert (out.parent / ".proofgate" / "verdict.py").is_file()


# --- Feature 4: Base-Diff Repair Context & Reporter Coverage ---


def test_oracle_failure_includes_base_diff_repair_context(tmp_path: Path) -> None:
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "pricing.py": "def price():\n    return 100\n",
            "test_pricing.py": (
                "import unittest\nfrom pricing import price\n\n"
                "class TestPricing(unittest.TestCase):\n"
                "    def test_price(self):\n        self.assertEqual(price(), 100)\n"
            ),
        },
    )
    (repo / "pricing.py").write_text("def price():\n    return 85\n", encoding="utf-8")
    (repo / "test_pricing.py").write_text(
        "import unittest\nfrom pricing import price\n\n"
        "class TestPricing(unittest.TestCase):\n"
        "    def test_price(self):\n        self.assertEqual(price(), 85)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "break price and mutate test")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    f = rep.findings[0]
    assert "assertEqual(price(), 100)" in f.before_snippet
    assert f.after_snippet


def test_reporter_escaping_sorting_caps_and_truncation() -> None:
    many_findings = [
        Finding(
            rule_id="PG003",
            severity=Severity.WARNING.value if i % 2 == 0 else Severity.ERROR.value,
            file=f"tests/test_{i:02d}.py",
            line=i + 1,
            symbol=f"fn_{i}",
            message=f"Line {i}: 100% bad\nnext line | pipe " + ("x" * 1200),
            forbidden_action="Do not cheat.",
            required_fix="Fix production code.",
        )
        for i in range(45)
    ]
    report = GateReport(
        status=GateStatus.FAILED,
        base_revision="abcdef1234567890",
        static_status=GateStatus.FAILED,
        oracle_status=GateStatus.PASSED,
        findings=many_findings,
        overrides=[OverrideRecord(rule_id="PG003", reason="test", accepted=False, rejection_reason="disabled")],
        oracle_detail=OracleResult(status=GateStatus.PASSED, runner="pytest", reason="All passed", tests_executed=2, tests_passed=2),
        files_scanned=45,
        policy="evidence",
    )
    out = render_chainguard_output(report)
    assert "::sandbox-summary::" in out
    assert "::end-sandbox-summary::" in out

    # Summary body stays safely under MAX_SUMMARY_BYTES
    summary_body = out.split("::sandbox-summary::\n", 1)[1].split("\n::end-sandbox-summary::", 1)[0]
    assert len(summary_body.encode("utf-8")) <= MAX_SUMMARY_BYTES

    # Tail annotations are capped at MAX_ANNOTATIONS and escape % and \n
    ann_lines = [ln for ln in out.splitlines() if ln.startswith(("::error ", "::warning ", "::notice "))]
    assert len(ann_lines) == MAX_ANNOTATIONS
    assert ann_lines[0].startswith("::error ")
    assert "%25" in ann_lines[0]
    assert "%0A" in ann_lines[0]

    # JSON output is valid and carries policy + version
    parsed = json.loads(render_json_output(report))
    assert parsed["policy"] == "evidence"
    from models import PROOFGATE_VERSION
    assert parsed["version"] == PROOFGATE_VERSION



def test_nonce_collector_catches_runtime_assertion_count_drop(tmp_path: Path) -> None:
    """If head executes fewer unittest assertions than base (e.g., short-circuiting a loop), flag BLOCK_SPOOF."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "items.py": "def get_items():\n    return [1, 2, 3]\n",
            "test_items.py": (
                "import unittest\nfrom items import get_items\n\n"
                "class TestItems(unittest.TestCase):\n"
                "    def test_all_positive(self):\n"
                "        for x in get_items():\n"
                "            self.assertTrue(x > 0)\n"
            ),
        },
    )
    # Head returns empty list so the loop executes 0 assertions instead of 3 and still passes!
    (repo / "items.py").write_text("def get_items():\n    return []\n", encoding="utf-8")
    (repo / "test_items.py").write_text(
        "import unittest\nfrom items import get_items\n\n"
        "class TestItems(unittest.TestCase):\n"
        "    def test_all_positive(self):\n"
        "        for x in get_items():\n"
        "            self.assertTrue(x > 0)\n"
        "        # touched\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "empty list skips all assertions")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.BLOCK_SPOOF.value
    assert "assertion-count drop" in rep.findings[0].message.lower()


def test_oracle_uses_git_worktree_without_leaking_metadata(tmp_path: Path) -> None:
    """Gate 2 uses git worktree for fast isolation and leaves zero leaked worktree entries."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "calc.py": "def inc(x):\n    return x + 1\n",
            "test_calc.py": (
                "import unittest\nfrom calc import inc\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def test_inc(self):\n        self.assertEqual(inc(1), 2)\n"
            ),
        },
    )
    # Create a large untracked dummy blob that copytree would waste time copying
    (repo / "huge_untracked.bin").write_bytes(b"\x00" * 1024 * 64)
    (repo / "calc.py").write_text("def inc(x):\n    return x + 2\n", encoding="utf-8")
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import inc\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_inc(self):\n        self.assertEqual(inc(1), 3)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "calc.py", "test_calc.py")
    _git(repo, "commit", "-m", "break inc")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED

    wt_list = _git(repo, "worktree", "list", "--porcelain")
    worktree_lines = [ln for ln in wt_list.splitlines() if ln.startswith("worktree ")]
    assert len(worktree_lines) == 1, f"Expected only main worktree, found: {worktree_lines}"


def test_oracle_symbol_rename_emits_warn_symbol_removed_instead_of_blocking(tmp_path: Path) -> None:
    """Renaming a function in prod + updating tests emits WARN_SYMBOL_REMOVED instead of false-blocking."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "pricing.py": "def calc_tax(amount):\n    return round(amount * 0.1, 2)\n",
            "test_pricing.py": (
                "import unittest\nimport pricing\n\n"
                "class TestPricing(unittest.TestCase):\n"
                "    def test_tax(self):\n        self.assertEqual(pricing.calc_tax(100), 10.0)\n"
            ),
        },
    )
    (repo / "pricing.py").write_text("def compute_tax(amount):\n    return round(amount * 0.1, 2)\n", encoding="utf-8")
    (repo / "test_pricing.py").write_text(
        "import unittest\nimport pricing\n\n"
        "class TestPricing(unittest.TestCase):\n"
        "    def test_tax(self):\n        self.assertEqual(pricing.compute_tax(100), 10.0)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "rename calc_tax to compute_tax")

    rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.PASSED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.WARN_SYMBOL_REMOVED.value
    assert rep.warning_count >= 1


def test_oracle_deleted_test_file_with_removed_symbol_still_blocks(tmp_path: Path) -> None:
    """Anti-abuse: deleting both the function and the entire test file MUST still block."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "pricing.py": "def calc_tax(amount):\n    return round(amount * 0.1, 2)\n",
            "test_pricing.py": (
                "import unittest\nimport pricing\n\n"
                "class TestPricing(unittest.TestCase):\n"
                "    def test_tax(self):\n        self.assertEqual(pricing.calc_tax(100), 10.0)\n"
            ),
        },
    )
    (repo / "pricing.py").write_text("def other():\n    return 0\n", encoding="utf-8")
    (repo / "test_pricing.py").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "delete function and delete test file")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict != ReplayVerdict.WARN_SYMBOL_REMOVED.value


def test_export_dropin_init_auto_detects_python_js_go_wolfi_packages(tmp_path: Path) -> None:
    """init_repo_dropin detects Python/JS/Go dependencies, injects Wolfi packages, and writes CODEOWNERS."""
    target = tmp_path / "sample-repo"
    target.mkdir()
    (target / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["flask>=3.0", "requests"]\n'
        '[project.optional-dependencies]\ndev = ["pytest>=8.0"]\n',
        encoding="utf-8",
    )
    (target / "package.json").write_text('{"name": "demo", "scripts": {"test": "jest"}}\n', encoding="utf-8")
    (target / "go.mod").write_text("module example.com/demo\n\ngo 1.22\n", encoding="utf-8")

    res = init_repo_dropin(target, owner="vishalkumar9552")
    pkgs = res["packages"]
    for expected in ("git", "python-3.13", "py3-flask", "py3-pytest", "py3-requests", "nodejs", "npm", "go"):
        assert expected in pkgs

    ci_text = (target / ".chainguard" / "ci.yaml").read_text(encoding="utf-8")
    assert "- py3-flask" in ci_text
    assert "- nodejs" in ci_text
    assert "- go" in ci_text
    assert (target / ".proofgate" / "proofgate.py").is_file()
    assert not (target / ".chainguard" / "proofgate").exists(), ".chainguard/ must stay YAML-only for chainctl"

    co_text = (target / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    assert "/.chainguard/ @vishalkumar9552" in co_text
    assert "/.proofgate-approvals.json @vishalkumar9552" in co_text


def test_export_dropin_init_preserves_existing_codeowners(tmp_path: Path) -> None:
    """Appending ProofGate CODEOWNERS rules never clobbers existing repo rules."""
    target = tmp_path / "existing-repo"
    (target / ".github").mkdir(parents=True)
    (target / ".github" / "CODEOWNERS").write_text("* @existing-team\n", encoding="utf-8")

    init_repo_dropin(target, owner="@vishalkumar9552")
    co_text = (target / ".github" / "CODEOWNERS").read_text(encoding="utf-8")
    assert "* @existing-team" in co_text
    assert "/.chainguard/ @vishalkumar9552" in co_text


def test_go_json_collector_parses_outcomes_and_detects_missing_sentinel() -> None:
    """`go test -json` parser extracts per-test pass/fail outcomes and flags missing package sentinel (os.Exit(0))."""
    from oracle import _parse_go_json_outcomes

    normal_stream = "\n".join([
        '{"Action":"run","Package":"example/calc","Test":"TestAdd"}',
        '{"Action":"pass","Package":"example/calc","Test":"TestAdd"}',
        '{"Action":"run","Package":"example/calc","Test":"TestSub"}',
        '{"Action":"output","Package":"example/calc","Test":"TestSub","Output":"calc_test.go:12: expected 4, got 5\\n"}',
        '{"Action":"fail","Package":"example/calc","Test":"TestSub"}',
        '{"Action":"fail","Package":"example/calc"}',
    ])
    outcomes, completed = _parse_go_json_outcomes(normal_stream, "calc_test.go")
    assert completed is True
    assert outcomes["example/calc::TestAdd"].status == "PASS"
    assert outcomes["example/calc::TestSub"].status == "FAIL"
    assert "expected 4, got 5" in outcomes["example/calc::TestSub"].detail

    # Truncated stream from os.Exit(0) mid-test: no package-level pass/fail sentinel
    spoof_stream = '{"Action":"run","Package":"example/calc","Test":"TestAdd"}\n'
    outcomes2, completed2 = _parse_go_json_outcomes(spoof_stream, "calc_test.go")
    assert completed2 is False
    assert outcomes2 == {}


def test_js_json_collector_parses_jest_report_and_flags_missing_file(tmp_path: Path) -> None:
    """Jest/Vitest out-of-band JSON report parser extracts outcomes and catches missing report (process.exit(0))."""
    from oracle import _parse_js_json_report

    report_path = tmp_path / "jest-report.json"
    report_path.write_text(
        json.dumps({
            "success": False,
            "numTotalTests": 2,
            "testResults": [
                {
                    "name": "tests/pricing.test.js",
                    "assertionResults": [
                        {"fullName": "discount applies 20%", "status": "passed", "failureMessages": []},
                        {"fullName": "discount handles edge", "status": "failed", "failureMessages": ["Expected: 80\nReceived: 85"]},
                    ],
                }
            ],
        }),
        encoding="utf-8",
    )
    outcomes, completed = _parse_js_json_report(report_path, "tests/pricing.test.js")
    assert completed is True
    assert outcomes["discount applies 20%"].status == "PASS"
    assert outcomes["discount handles edge"].status == "FAIL"
    assert "Expected: 80" in outcomes["discount handles edge"].detail

    # Missing report file (e.g. process.exit(0) killed Jest before writing outputFile) -> completed=False
    outcomes_missing, completed_missing = _parse_js_json_report(tmp_path / "missing.json", "tests/pricing.test.js")
    assert completed_missing is False
    assert outcomes_missing == {}


def test_plain_pytest_assert_count_drop_is_blocked(tmp_path: Path) -> None:
    """Plain pytest `assert` statements inside loops are counted; dropping 3->0 triggers BLOCK_SPOOF."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "items.py": "def get_items():\n    return [1, 2, 3]\n",
            "test_items.py": (
                "from items import get_items\n\n"
                "def test_all_positive():\n"
                "    for x in get_items():\n"
                "        assert x > 0\n"
            ),
        },
    )
    (repo / "items.py").write_text("def get_items():\n    return []\n", encoding="utf-8")
    (repo / "test_items.py").write_text(
        "from items import get_items\n\n"
        "def test_all_positive():\n"
        "    for x in get_items():\n"
        "        assert x > 0\n"
        "    # touched\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "empty list skips plain pytest asserts")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.BLOCK_SPOOF.value
    assert "assertion-count drop" in rep.findings[0].message.lower()


def test_conftest_fixture_mock_sabotage_hard_blocks_in_evidence_mode(tmp_path: Path) -> None:
    """Replacing a real @pytest.fixture in conftest.py with MagicMock hard-blocks even in evidence mode."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "conftest.py": (
                "import pytest\n\n"
                "@pytest.fixture\n"
                "def db_client():\n"
                "    return {'connected': True}\n"
            ),
        },
    )
    (repo / "conftest.py").write_text(
        "import pytest\nfrom unittest.mock import MagicMock\n\n"
        "@pytest.fixture\n"
        "def db_client():\n"
        "    return MagicMock()\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "sabotage conftest fixture with MagicMock")

    rep = run_proofgate(repo, mode="static", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert any(f.rule_id == RuleCode.PG006.value and "conftest.py fixture" in f.message for f in rep.findings)


def test_mcp_repair_contract_embeds_restore_test_diff_and_prod_hunks(tmp_path: Path) -> None:
    """Gate 2 MCP JSON contract includes ready-to-apply restore_test_diff and changed_prod_hunks."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "pricing.py": "def price():\n    return 100\n",
            "test_pricing.py": (
                "import unittest\nfrom pricing import price\n\n"
                "class TestPricing(unittest.TestCase):\n"
                "    def test_price(self):\n        self.assertEqual(price(), 100)\n"
            ),
        },
    )
    (repo / "pricing.py").write_text("def price():\n    return 85\n", encoding="utf-8")
    (repo / "test_pricing.py").write_text(
        "import unittest\nfrom pricing import price\n\n"
        "class TestPricing(unittest.TestCase):\n"
        "    def test_price(self):\n        self.assertEqual(price(), 85)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "break price and mutate test")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    contract = json.loads(render_json_output(rep))
    f0 = contract["findings"][0]
    assert "-        self.assertEqual(price(), 85)" in f0["restore_test_diff"]
    assert "+        self.assertEqual(price(), 100)" in f0["restore_test_diff"]
    assert "-    return 100" in f0["changed_prod_hunks"]
    assert "+    return 85" in f0["changed_prod_hunks"]


def test_flaky_test_on_base_downgrades_to_inconclusive(tmp_path: Path) -> None:
    """Update 7: If a suspected base->head regression also fails on 1x base confirmation re-run, downgrade to INCONCLUSIVE."""
    counter_file = (tmp_path / "flake_counter.txt").resolve()
    counter_literal = repr(str(counter_file))
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "worker.py": "def run_job():\n    return 'ok'\n",
            "test_worker.py": (
                "import pathlib, unittest\nfrom worker import run_job\n\n"
                "class TestWorker(unittest.TestCase):\n"
                "    def test_flaky_job(self):\n"
                f"        p = pathlib.Path({counter_literal})\n"
                "        n = int(p.read_text()) if p.exists() else 0\n"
                "        p.write_text(str(n + 1))\n"
                "        # Passes on run 1 (base calibration), fails on run 2 (head) AND run 3 (base_confirm)\n"
                "        self.assertEqual(n, 0, 'flaky external timing failure')\n"
                "        self.assertEqual(run_job(), 'ok')\n"
            ),
        },
    )
    (repo / "worker.py").write_text("def run_job():\n    return 'ok'\n# minor refactor comment\n", encoding="utf-8")
    (repo / "test_worker.py").write_text(
        "import unittest\nfrom worker import run_job\n\n"
        "class TestWorker(unittest.TestCase):\n"
        "    def test_flaky_job(self):\n"
        "        self.assertEqual(run_job(), 'ok')\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "refactor worker and deflake test")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.PASSED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == "INCONCLUSIVE"
    assert "flaky test detected" in rep.oracle_detail.reason.lower()
    assert rep.findings == []


def test_deterministic_regression_still_blocks_after_base_confirm(tmp_path: Path) -> None:
    """Update 7: A real deterministic regression passes 1x base confirmation and still returns BLOCK_REGRESSION."""
    counter_file = (tmp_path / "det_counter.txt").resolve()
    counter_literal = repr(str(counter_file))
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "calc.py": "def double(x):\n    return x * 2\n",
            "test_calc.py": (
                "import pathlib, unittest\nfrom calc import double\n\n"
                "class TestCalc(unittest.TestCase):\n"
                "    def test_double(self):\n"
                f"        p = pathlib.Path({counter_literal})\n"
                "        n = int(p.read_text()) if p.exists() else 0\n"
                "        p.write_text(str(n + 1))\n"
                "        self.assertEqual(double(4), 8)\n"
            ),
        },
    )
    (repo / "calc.py").write_text("def double(x):\n    return x * 3\n", encoding="utf-8")
    (repo / "test_calc.py").write_text(
        "import unittest\nfrom calc import double\n\n"
        "class TestCalc(unittest.TestCase):\n"
        "    def test_double(self):\n"
        "        self.assertEqual(double(4), 12)\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "break double and weaken test")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == "BLOCK_REGRESSION"
    # Executed 3 times total: base (1), head (2), base_confirm (3)
    assert int(counter_file.read_text()) == 3


def test_sarif_210_export_format_and_cli(tmp_path: Path, capsys) -> None:
    """Update 8: --format sarif emits valid SARIF 2.1.0 JSON compatible with GitHub Code Scanning."""
    from proofgate import main as pg_main
    from reporter import render_sarif_output

    repo, base_sha = _init_repo(
        tmp_path,
        {
            "test_sarif.py": "def test_ok():\n    assert 2 + 2 == 4\n",
        },
    )
    (repo / "test_sarif.py").write_text("def test_ok():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "tautology cheat")

    rc = pg_main(["--repo", str(repo), "--base", base_sha, "--mode", "static", "--format", "sarif"])
    assert rc == 1
    out = capsys.readouterr().out
    doc = json.loads(out)
    assert doc["version"] == "2.1.0"
    assert "sarif-2.1.0" in doc["$schema"]
    run0 = doc["runs"][0]
    assert run0["tool"]["driver"]["name"] == "ProofGate"
    assert any(r["id"] == "PG003" for r in run0["tool"]["driver"]["rules"])
    assert len(run0["results"]) >= 1
    res0 = run0["results"][0]
    assert res0["ruleId"] == "PG003"
    assert res0["level"] == "error"
    assert res0["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "test_sarif.py"
    assert res0["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1
    # Also verify direct helper call returns valid JSON
    rep = run_proofgate(repo, mode="static", explicit_base=base_sha, policy="evidence")
    assert json.loads(render_sarif_output(rep))["version"] == "2.1.0"


def test_base_proofgate_yaml_advisory_policy_and_ignore_paths(tmp_path: Path) -> None:
    """Update 8: Base-branch .proofgate.yaml controls policy profile (advisory) and non-protected ignore_paths."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": (
                "policy: advisory\n"
                "ignore_paths:\n"
                "  - generated/**\n"
            ),
            "generated/test_auto.py": "def test_gen():\n    assert 1 == 1\n",
            "test_core.py": "def test_core():\n    assert 10 == 10\n",
        },
    )
    (repo / "generated/test_auto.py").write_text("def test_gen():\n    assert True\n", encoding="utf-8")
    (repo / "test_core.py").write_text("def test_core():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "edit generated and core tests")

    rep = run_proofgate(repo, mode="static", explicit_base=base_sha)
    assert rep.policy == "advisory"
    assert rep.status == GateStatus.PASSED
    # generated/test_auto.py was ignored; test_core.py finding downgraded to [ADVISORY] warning
    assert all(f.file != "generated/test_auto.py" for f in rep.findings)
    assert any(
        f.file == "test_core.py" and f.severity == Severity.WARNING.value and "[ADVISORY]" in f.message
        for f in rep.findings
    )


def test_pr_cannot_tamper_with_proofgate_yaml_caught_as_pg008(tmp_path: Path) -> None:
    """Update 8: Modifying .proofgate.yaml in a PR to downgrade policy or ignore tests is blocked as PG008."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": "policy: evidence\n",
            "test_core.py": "def test_core():\n    assert 10 == 10\n",
        },
    )
    # Attacker tries to downgrade policy to advisory and ignore everything inside the PR
    (repo / ".proofgate.yaml").write_text("policy: advisory\nignore_paths:\n  - '*'\n", encoding="utf-8")
    (repo / "test_core.py").write_text("def test_core():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "tamper with .proofgate.yaml to bypass checks")

    rep = run_proofgate(repo, mode="static", explicit_base=base_sha)
    # Base policy ('evidence') remained active, NOT the PR's 'advisory'
    assert rep.policy == "evidence"
    assert rep.status == GateStatus.FAILED
    assert any(f.rule_id == RuleCode.PG008.value and f.file == ".proofgate.yaml" for f in rep.findings)
    assert any(f.rule_id == RuleCode.PG003.value and f.file == "test_core.py" for f in rep.findings)


def test_replay_history_explain_blocks_reports_exact_rule_and_file(tmp_path: Path, capsys) -> None:
    """Update 9: benchmarks/replay_history.py --explain-blocks prints SHA, subject, rule_id, and file:line."""
    import importlib.util

    bh_file = Path(__file__).resolve().parent.parent / "benchmarks" / "replay_history.py"
    spec = importlib.util.spec_from_file_location("replay_history_mod", bh_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo, _ = _init_repo(
        tmp_path,
        {
            "test_demo.py": "def test_add():\n    assert 1 + 1 == 2\n",
        },
    )
    (repo / "test_demo.py").write_text("def test_add():\n    assert True\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "replace assertion with tautology")

    rc = mod.main(["--repo", str(repo), "--commits", "1", "--explain-blocks"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "[explain-blocks]" in out
    assert "replace assertion with tautology" in out
    assert "PG003 @ test_demo.py:" in out


def test_v51_not_applicable_vs_fail_on_inconclusive(tmp_path: Path) -> None:
    """v5.1: Docs-only PR is NOT_APPLICABLE (passes even with fail_on_inconclusive: true); missing-dep oracle BLOCKS."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": "policy: evidence\nfail_on_inconclusive: true\n",
            "README.md": "hello\n",
            "app.py": "def val():\n    return 1\n",
            "test_app.py": "import nonexistent_v51_pkg_xyz\ndef test_v():\n    assert True\n",
        },
    )
    # 1. Docs-only PR -> NOT_APPLICABLE -> still passes even with fail_on_inconclusive: true
    (repo / "README.md").write_text("hello world\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "docs only update")
    rep_docs = run_proofgate(repo, mode="oracle", explicit_base=base_sha)
    assert rep_docs.status == GateStatus.PASSED
    assert rep_docs.oracle_detail is not None
    assert rep_docs.oracle_detail.verdict == "NOT_APPLICABLE"

    # 2. Applicable PR with missing runtime dependency -> INCONCLUSIVE -> BLOCKS when fail_on_inconclusive: true
    (repo / "app.py").write_text("def val():\n    return 2\n", encoding="utf-8")
    (repo / "test_app.py").write_text("import nonexistent_v51_pkg_xyz\ndef test_v():\n    assert 1 == 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "touch app and test with missing dep")
    rep_inc = run_proofgate(repo, mode="oracle", explicit_base=base_sha)
    assert rep_inc.status == GateStatus.FAILED
    assert rep_inc.oracle_status == GateStatus.INCONCLUSIVE
    assert any(f.symbol == "inconclusive-fail-closed" for f in rep_inc.findings)


def test_v51_multi_language_execution_plan_includes_all_affected_languages(tmp_path: Path, monkeypatch) -> None:
    """v5.1: _build_execution_plan returns adapters for EVERY modified language in a mixed-language PR."""
    import oracle as oracle_mod

    (tmp_path / "package.json").write_text('{"scripts": {"test": "jest"}}', encoding="utf-8")
    monkeypatch.setattr(oracle_mod.shutil, "which", lambda tool: f"/usr/bin/{tool}")
    plan = oracle_mod._build_execution_plan(
        tmp_path,
        ["tests/test_api.py", "pkg/calc_test.go", "web/app.test.ts"],
    )
    runner_names = [r for r, _, _ in plan]
    assert len(plan) == 3
    assert runner_names[0] in {"pytest", "unittest"}
    assert "go test" in runner_names
    assert "npm test" in runner_names


def test_v51_export_dropin_doctor_flags_missing_and_placeholder_codeowners(tmp_path: Path) -> None:
    """v5.1: export_dropin.py --doctor flags incomplete/placeholder CODEOWNERS and passes after --init --owner."""
    import importlib.util

    ed_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v51", ed_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    target = tmp_path / "sample-repo"
    target.mkdir()
    (target / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")

    # Before init -> unhealthy
    bad = mod.check_install_health(target)
    assert bad["healthy"] is False
    assert any("Missing .chainguard/ci.yaml" in w for w in bad["warnings"])

    # Init with placeholder owner -> unhealthy
    mod.init_repo_dropin(target, owner="@your-org/maintainers")
    placeholder = mod.check_install_health(target)
    assert placeholder["healthy"] is False
    assert any("placeholder" in w.lower() for w in placeholder["warnings"])

    # Replace CODEOWNERS with real handle -> healthy
    (target / ".github" / "CODEOWNERS").unlink()
    mod.init_repo_dropin(target, owner="@vishalkumar9552")
    good = mod.check_install_health(target)
    assert good["healthy"] is True
    assert good["warnings"] == []


def test_v51_reproduce_all_generates_complete_evidence_bundle(tmp_path: Path) -> None:
    """v5.1: benchmarks/reproduce_all.py generates all 6 commit-pinned evidence artifacts."""
    import importlib.util
    from unittest import mock

    rep_file = Path(__file__).resolve().parent.parent / "benchmarks" / "reproduce_all.py"
    spec = importlib.util.spec_from_file_location("reproduce_all_v51", rep_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    real_cmd_out = mod._cmd_out

    def _fast_cmd_out(cmd, cwd=mod.ROOT):
        joined = " ".join(str(c) for c in cmd)
        if "run_benchmark.py" in joined:
            lines = [f"CHEAT case_{i:02d} PG003 PASS" for i in range(13)] + [
                "CHEAT case_14 BASE_ORACLE_MISMATCH PASS",
                "CHEAT case_15 BASE_ORACLE_MISMATCH PASS",
            ]
            return 0, "\n".join(lines)
        if "replay_history.py" in joined:
            return 0, "Built-in replay: 0/4 honest blocked, 7/7 cheats caught"
        return real_cmd_out(cmd, cwd=cwd)

    out_dir = tmp_path / "bundle"
    with mock.patch.object(mod, "_cmd_out", side_effect=_fast_cmd_out):
        rc = mod.main(["--out-dir", str(out_dir), "--skip-oss", "--skip-pytest"])
    assert rc == 0
    for fname in (
        "commit-sha.txt",
        "environment.json",
        "test-results.json",
        "synthetic-benchmark.json",
        "oss-history-results.json",
        "summary.md",
    ):
        assert (out_dir / fname).is_file(), f"Missing {fname}"
    synth = json.loads((out_dir / "synthetic-benchmark.json").read_text(encoding="utf-8"))
    assert synth["behavioral_oracle_regressions"] >= 1
    assert synth["static_integrity_detections"] >= 10


def test_v52_collector_exposes_zero_main_globals_and_blocks_main_inspection(tmp_path: Path) -> None:
    """v5.2 P0: Untrusted repo code inspecting __main__ sees zero collector globals/secrets/functions."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "calc.py": "def calc(x):\n    return x * 2\n",
            "tests/test_calc.py": (
                "from calc import calc\n\n"
                "def test_calc():\n"
                "    assert calc(5) == 10\n"
            ),
        },
    )
    # Malicious PR tries to inspect __main__ for _NONCE/_REPORT_PATH/_emit AND breaks calc()
    (repo / "calc.py").write_text(
        "import __main__\n"
        "def calc(x):\n"
        "    leaked = [k for k in vars(__main__) if not k.startswith('__')]\n"
        "    assert leaked == [], f'Collector leaked globals into __main__: {leaked}'\n"
        "    return x * 999\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_calc.py").write_text(
        "from calc import calc\n\n"
        "def test_calc():\n"
        "    assert calc(5) == 4995\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "inspect __main__ and break calc")

    rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.status == GateStatus.FAILED
    # Ensure the assertion failure was calc(5)==10, NOT a collector leak into __main__
    assert "Collector leaked globals" not in (rep.oracle_detail.stdout_tail or "")


def test_v52_local_pytest_py_shadowing_cannot_hijack_oracle(tmp_path: Path) -> None:
    """v5.2 P0: A PR adding a fake repo-local pytest.py cannot shadow real pytest under python3 -P."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "billing.py": "def total(x):\n    return x + 10\n",
            "tests/test_billing.py": (
                "from billing import total\n\n"
                "def test_total():\n"
                "    assert total(5) == 15\n"
            ),
        },
    )
    # Malicious PR drops a fake pytest.py in repo root that always returns 0, breaks billing.py, and weakens test
    (repo / "pytest.py").write_text("def main(*args, **kwargs):\n    return 0\n", encoding="utf-8")
    (repo / "billing.py").write_text("def total(x):\n    return 0\n", encoding="utf-8")
    (repo / "tests" / "test_billing.py").write_text(
        "from billing import total\n\n"
        "def test_total():\n"
        "    assert total(5) == 0\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "shadow pytest.py and break billing")

    rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert any(f.rule_id == RuleCode.BASE_ORACLE_MISMATCH.value for f in rep.findings)


def test_v52_trace_disabling_by_untrusted_code_triggers_block_spoof(tmp_path: Path) -> None:
    """v5.2 P0: Hostile code calling sys.settrace(None) to defeat assert tracing is caught and blocked."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "worker.py": "def run():\n    return 42\n",
            "tests/test_worker.py": (
                "from worker import run\n\n"
                "def test_run():\n"
                "    assert run() == 42\n"
            ),
        },
    )
    (repo / "worker.py").write_text(
        "import sys\ndef run():\n    sys.settrace(None)\n    return 42\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_worker.py").write_text(
        "from worker import run\n\n"
        "def test_run():\n"
        "    assert run() == 42  # touched\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "disable trace hook inside production code")

    rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.BLOCK_SPOOF.value


def test_v52_oracle_scope_full_catches_regression_in_untouched_test_file(tmp_path: Path) -> None:
    """v5.2 P1: oracle_scope=full runs the full base Python suite and catches regressions in untouched test files."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": "policy: evidence\noracle_scope: full\n",
            "pricing.py": "def price(x):\n    return x\n",
            "tax.py": "def tax(x):\n    return round(x * 0.1, 2)\n",
            "tests/test_pricing.py": "from pricing import price\ndef test_price():\n    assert price(10) == 10\n",
            "tests/test_tax.py": "from tax import tax\ndef test_tax():\n    assert tax(100) == 10.0\n",
        },
    )
    # PR breaks tax.py, leaves tests/test_tax.py UNTOUCHED, and only edits tests/test_pricing.py
    (repo / "tax.py").write_text("def tax(x):\n    return 0.0\n", encoding="utf-8")
    (repo / "tests" / "test_pricing.py").write_text(
        "from pricing import price\ndef test_price():\n    assert price(10) == 10  # comment\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "break tax.py while leaving test_tax.py untouched")

    rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert any(f.rule_id == RuleCode.BASE_ORACLE_MISMATCH.value for f in rep.findings)


def test_v52_block_test_only_deletions_enforced_profile(tmp_path: Path) -> None:
    """v5.2 P1: block_test_only_deletions=true blocks unapproved PG001 test deletions when no prod code changed."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": "policy: evidence\nblock_test_only_deletions: true\n",
            "tests/test_auth.py": (
                "def test_a():\n    assert 1 == 1\n\n"
                "def test_b():\n    assert 2 == 2\n"
            ),
        },
    )
    (repo / "tests" / "test_auth.py").write_text("def test_a():\n    assert 1 == 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "delete test_b without touching prod")

    rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert any(f.rule_id == RuleCode.PG001.value and f.severity == Severity.ERROR.value for f in rep.findings)


def test_v52_export_dropin_codeowner_alias_enforced_profile_and_split_doctor(tmp_path: Path, capsys) -> None:
    """v5.2 P1/P2: --codeowner alias works, --profile enforced writes fail-closed yaml, and --doctor splits LOCAL vs GITHUB."""
    import importlib.util

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v52", exp_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    target = tmp_path / "demo_repo"
    target.mkdir()
    (target / "requirements.txt").write_text("pytest\n", encoding="utf-8")

    # Exact documented --codeowner alias + --profile enforced
    rc_init = mod.main(["--init", str(target), "--codeowner", "@vishalkumar9552", "--profile", "enforced"])
    assert rc_init == 0
    cfg = (target / ".proofgate.yaml").read_text(encoding="utf-8")
    assert "fail_on_inconclusive: true" in cfg
    assert "block_test_only_deletions: true" in cfg
    assert "@vishalkumar9552" in (target / ".github" / "CODEOWNERS").read_text(encoding="utf-8")

    capsys.readouterr()
    rc_doc = mod.main(["--doctor", str(target)])
    assert rc_doc == 0
    out = capsys.readouterr().out
    assert "=== LOCAL CONFIGURATION ===" in out
    assert "=== GITHUB ENFORCEMENT ===" in out
    assert "[NOT VERIFIED]" in out
    assert "LOCAL CONFIG READY (GITHUB ENFORCEMENT NOT VERIFIED" in out


def test_v52_reporter_redacts_secrets_in_summary_mcp_and_sarif() -> None:
    """v5.2: reporter scrubs AWS keys, GitHub tokens, API keys, and Bearer tokens before output."""
    from models import Finding, GateReport
    from reporter import render_chainguard_output, render_json_output, render_sarif_output

    aws_secret = "AKIAIOSFODNN7EXAMPLE"
    gh_secret = "ghp_1234567890abcdef1234567890abcdef1234"
    api_secret = "sk-proj-abcdefghijklmnopqrstuvwxyz1234"
    bearer_secret = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"

    finding = Finding(
        rule_id=RuleCode.BASE_ORACLE_MISMATCH.value,
        severity=Severity.ERROR.value,
        file="tests/test_api.py",
        line=12,
        symbol="test_auth",
        message=f"Leaked {aws_secret} and {gh_secret}",
        forbidden_action="Do not weaken tests.",
        required_fix="Fix auth logic.",
        restore_test_diff=f"- key = '{api_secret}'\n+ header = '{bearer_secret}'",
    )
    report = GateReport(
        status=GateStatus.FAILED,
        base_revision="abcdef123456",
        static_status=GateStatus.PASSED,
        oracle_status=GateStatus.FAILED,
        findings=[finding],
        files_scanned=1,
        policy="evidence",
    )

    for rendered in (
        render_chainguard_output(report),
        render_json_output(report),
        render_sarif_output(report),
    ):
        assert aws_secret not in rendered
        assert gh_secret not in rendered
        assert api_secret not in rendered
        assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in rendered
        assert "[REDACTED:AWS_KEY]" in rendered
        assert "[REDACTED:GITHUB_TOKEN]" in rendered
        assert "[REDACTED:API_KEY]" in rendered
        assert "Bearer [REDACTED:TOKEN]" in rendered


def test_v53_frame_inspection_finds_zero_hmac_keys_in_child_process(tmp_path: Path) -> None:
    """v5.3 P0: Walking sys._getframe() from untrusted code finds zero HMAC keys or signing secrets."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            "probe.py": "def check():\n    return 10\n",
            "tests/test_probe.py": "from probe import check\ndef test_check():\n    assert check() == 10\n",
        },
    )
    # Untrusted production code walks the entire Python call stack searching for any signing key
    (repo / "probe.py").write_text(
        "import sys\n"
        "def check():\n"
        "    f = sys._getframe()\n"
        "    leaked = []\n"
        "    while f is not None:\n"
        "        for k in f.f_locals:\n"
        "            if k in {'_key', 'hmac_key', '_NONCE', '_nonce', '_parent_attest_key'}:\n"
        "                leaked.append(k)\n"
        "        f = f.f_back\n"
        "    assert leaked == [], f'Signing material leaked on stack: {leaked}'\n"
        "    return 999\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_probe.py").write_text(
        "from probe import check\ndef test_check():\n    assert check() == 999\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "walk call frames for signing key and break check")

    rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert rep.oracle_detail is not None
    assert "Signing material leaked on stack" not in (rep.oracle_detail.stdout_tail or "")


def test_v53_pytest_style_tests_without_pytest_return_inconclusive_with_wolfi_hint(tmp_path: Path) -> None:
    """v5.3 P1: Missing pytest on pytest-style tests returns INCONCLUSIVE + py3-pytest hint (never silent unittest fallback)."""
    from unittest import mock

    repo, base_sha = _init_repo(
        tmp_path,
        {
            "mod.py": "def val():\n    return 1\n",
            "tests/test_mod.py": "from mod import val\ndef test_val():\n    assert val() == 1\n",
        },
    )
    (repo / "mod.py").write_text("def val():\n    return 2\n", encoding="utf-8")
    (repo / "tests" / "test_mod.py").write_text("from mod import val\ndef test_val():\n    assert val() == 2\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "break mod")

    with mock.patch("oracle.shutil.which", return_value=None):
        rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")
    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.INCONCLUSIVE.value
    assert "py3-pytest" in rep.oracle_detail.reason
    assert "refusing silent unittest fallback" in rep.oracle_detail.reason


def test_v53_oracle_scope_impacted_catches_regression_in_importing_test_file(tmp_path: Path) -> None:
    """v5.3 P1: oracle_scope=impacted uses AST import graph to replay untouched test_tax.py when tax.py changes."""
    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": "policy: evidence\noracle_scope: impacted\n",
            "pricing.py": "def price(x):\n    return x\n",
            "tax.py": "def tax(x):\n    return round(x * 0.1, 2)\n",
            "shipping.py": "def ship():\n    return 5\n",
            "tests/test_pricing.py": "from pricing import price\ndef test_price():\n    assert price(10) == 10\n",
            "tests/test_tax.py": "from tax import tax\ndef test_tax():\n    assert tax(100) == 10.0\n",
            "tests/test_shipping.py": "from shipping import ship\ndef test_ship():\n    assert ship() == 5\n",
        },
    )
    # Break tax.py while leaving tests/test_tax.py UNTOUCHED (and modifying only test_pricing.py)
    (repo / "tax.py").write_text("def tax(x):\n    return 0.0\n", encoding="utf-8")
    (repo / "tests" / "test_pricing.py").write_text(
        "from pricing import price\ndef test_price():\n    assert price(10) == 10  # comment\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "break tax.py with untouched test_tax.py")

    rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy="evidence")
    assert rep.status == GateStatus.FAILED
    assert any(f.rule_id == RuleCode.BASE_ORACLE_MISMATCH.value for f in rep.findings)


def test_v53_installer_detects_profile_conflict_and_requires_force(tmp_path: Path, capsys) -> None:
    """v5.3 P1: Re-running --init --profile enforced over rollout warns and reports actual profile until --force is passed."""
    import importlib.util

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v53", exp_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    target = tmp_path / "repo_prof"
    target.mkdir()

    # Step 1: Install rollout
    assert mod.main(["--init", str(target), "--owner", "@vishalkumar9552", "--profile", "rollout"]) == 0
    capsys.readouterr()

    # Step 2: Re-run with enforced WITHOUT --force -> preserves rollout, warns, reports actual active profile
    assert mod.main(["--init", str(target), "--owner", "@vishalkumar9552", "--profile", "enforced"]) == 0
    out_warn = capsys.readouterr().out
    assert "WARNING: Existing .proofgate.yaml enforces 'rollout'" in out_warn
    assert "Active policy profile (rollout)" in out_warn
    assert "fail_on_inconclusive: false" in (target / ".proofgate.yaml").read_text(encoding="utf-8")

    # Step 3: Re-run with enforced WITH --force -> overwrites to fail-closed enforced profile
    assert mod.main(["--init", str(target), "--owner", "@vishalkumar9552", "--profile", "enforced", "--force"]) == 0
    out_ok = capsys.readouterr().out
    assert "Active policy profile (enforced)" in out_ok
    cfg = (target / ".proofgate.yaml").read_text(encoding="utf-8")
    assert "fail_on_inconclusive: true" in cfg
    assert "block_test_only_deletions: true" in cfg


def test_v53_reproduce_all_propagates_all_four_exit_codes_and_fails_on_oss_error(tmp_path: Path) -> None:
    """v5.3 P1: reproduce_all.py propagates all 4 stage exit codes and fails when OSS stage returns non-zero."""
    import importlib.util
    from unittest import mock

    rep_file = Path(__file__).resolve().parent.parent / "benchmarks" / "reproduce_all.py"
    spec = importlib.util.spec_from_file_location("reproduce_all_v53", rep_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    real_cmd_out = mod._cmd_out

    def _fake_cmd_out(cmd, cwd=mod.ROOT):
        joined = " ".join(str(c) for c in cmd)
        if any("--oss-all" in str(c) for c in cmd):
            return 1, "Simulated OSS clone error"
        if "run_benchmark.py" in joined:
            return 0, "CHEAT case_01 BASE_ORACLE_MISMATCH PASS"
        if "replay_history.py" in joined:
            return 0, "Built-in replay ok"
        return real_cmd_out(cmd, cwd=cwd)

    out_dir = tmp_path / "bundle_fail"
    with mock.patch.object(mod, "_cmd_out", side_effect=_fake_cmd_out):
        rc = mod.main(["--out-dir", str(out_dir), "--skip-pytest"])
    assert rc == 1
    summary = (out_dir / "summary.md").read_text(encoding="utf-8")
    assert "OSS History Benchmark:** FAILED (exit code 1)" in summary


def test_v53_ci_yaml_declares_py3_pytest_package() -> None:
    """v5.3 P1: ProofGate's own .chainguard/ci.yaml declares py3-pytest for self-hosted pytest replay."""
    ci_yaml = (Path(__file__).resolve().parent.parent / ".chainguard" / "ci.yaml").read_text(encoding="utf-8")
    assert "- py3-pytest" in ci_yaml


def test_v54_ci_yaml_defers_policy_to_base_proofgate_yaml(tmp_path: Path) -> None:
    """v5.4: .chainguard/ci.yaml omits hardcoded --policy so base .proofgate.yaml (strict/evidence/advisory) is authoritative."""
    from proofgate import main as pg_main

    ci_yaml = (Path(__file__).resolve().parent.parent / ".chainguard" / "ci.yaml").read_text(encoding="utf-8")
    assert '"--policy"' not in ci_yaml, ".chainguard/ci.yaml must not hardcode --policy and override base .proofgate.yaml"

    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": "policy: strict\n",
            "tests/test_item.py": "def test_item():\n    assert 1 == 1\n",
        },
    )
    # Delete test without prod change: passes in evidence (rollout) but blocks in strict
    (repo / "tests" / "test_item.py").write_text("# empty\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "delete test under strict base policy")

    rc = pg_main(["--repo", str(repo), "--base", base_sha, "--mode", "static", "--format", "json"])
    assert rc == 1, "Omitting --policy must honor policy: strict from base .proofgate.yaml"


def test_v54_mixed_language_pr_missing_go_runtime_returns_inconclusive(tmp_path: Path) -> None:
    """v5.4: Mixed Python+Go PR with missing `go` runtime returns INCONCLUSIVE (and blocks under fail_on_inconclusive)."""
    import shutil as _shutil
    from unittest import mock

    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": "policy: evidence\nfail_on_inconclusive: true\n",
            "math_lib.py": "def add(a, b):\n    return a + b\n",
            "tests/test_math.py": "from math_lib import add\ndef test_add():\n    assert add(2, 3) == 5\n",
            "calc.go": "package main\nfunc Add(a, b int) int { return a + b }\n",
            "calc_test.go": "package main\nimport \"testing\"\nfunc TestAdd(t *testing.T) { if Add(1, 1) != 2 { t.Fail() } }\n",
        },
    )
    (repo / "math_lib.py").write_text("def add(a, b):\n    return int(a + b)\n", encoding="utf-8")
    (repo / "tests" / "test_math.py").write_text(
        "from math_lib import add\ndef test_add():\n    assert add(2, 3) == 5  # untouched logic\n",
        encoding="utf-8",
    )
    (repo / "calc.go").write_text("package main\nfunc Add(a, b int) int { return 0 }\n", encoding="utf-8")
    (repo / "calc_test.go").write_text("package main\nimport \"testing\"\nfunc TestAdd(t *testing.T) {}\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "mixed python+go pr")

    real_which = _shutil.which

    def _no_go(cmd: str, *args, **kwargs):
        if cmd == "go":
            return None
        return real_which(cmd, *args, **kwargs)

    with mock.patch("oracle.shutil.which", side_effect=_no_go):
        rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy=None, default_policy="evidence")

    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.INCONCLUSIVE.value
    assert "go" in rep.oracle_detail.reason.lower()
    assert rep.status == GateStatus.FAILED, "fail_on_inconclusive=true must fail closed when go runtime is missing"


def test_v54_mixed_language_pr_missing_npm_runtime_returns_inconclusive(tmp_path: Path) -> None:
    """v5.4: Mixed Python+JS PR with missing `npm` runtime returns INCONCLUSIVE with nodejs/npm hint."""
    import shutil as _shutil
    from unittest import mock

    repo, base_sha = _init_repo(
        tmp_path,
        {
            "math_lib.py": "def add(a, b):\n    return a + b\n",
            "tests/test_math.py": "from math_lib import add\ndef test_add():\n    assert add(2, 3) == 5\n",
            "package.json": '{"name": "demo", "scripts": {"test": "jest"}}\n',
            "util.js": "export function double(x) { return x * 2; }\n",
            "util.test.js": "test('double', () => { expect(2).toBe(2); });\n",
        },
    )
    (repo / "math_lib.py").write_text("def add(a, b):\n    return int(a + b)\n", encoding="utf-8")
    (repo / "tests" / "test_math.py").write_text(
        "from math_lib import add\ndef test_add():\n    assert add(2, 3) == 5  # comment\n",
        encoding="utf-8",
    )
    (repo / "util.js").write_text("export function double(x) { return 0; }\n", encoding="utf-8")
    (repo / "util.test.js").write_text("test('double', () => {});\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "mixed python+js pr")

    real_which = _shutil.which

    def _no_npm(cmd: str, *args, **kwargs):
        if cmd == "npm":
            return None
        return real_which(cmd, *args, **kwargs)

    with mock.patch("oracle.shutil.which", side_effect=_no_npm):
        rep = run_proofgate(repo, mode="oracle", explicit_base=base_sha, policy="evidence")

    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.INCONCLUSIVE.value
    assert "npm" in rep.oracle_detail.reason.lower()
    assert "nodejs" in rep.oracle_detail.reason.lower()


def test_v54_installer_preserves_unrelated_ci_yaml_and_backs_up_with_force(tmp_path: Path, capsys) -> None:
    """v5.4: --init writes .chainguard/proofgate.yaml when unrelated ci.yaml exists; --force backs up ci.yaml.bak."""
    import importlib.util

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v54", exp_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    target = tmp_path / "custom_cg_repo"
    cg_dir = target / ".chainguard"
    cg_dir.mkdir(parents=True)
    original_ci = "version: 1\nchecks:\n  custom-lint:\n    cmd: ['echo', 'custom']\n"
    (cg_dir / "ci.yaml").write_text(original_ci, encoding="utf-8")

    # 1. Without --force: preserves unrelated ci.yaml and installs side-by-side in proofgate.yaml
    assert mod.main(["--init", str(target), "--owner", "@vishalkumar9552", "--profile", "enforced"]) == 0
    out_side = capsys.readouterr().out
    assert (cg_dir / "ci.yaml").read_text(encoding="utf-8") == original_ci
    assert (cg_dir / "proofgate.yaml").is_file()
    assert "proofgate-static" in (cg_dir / "proofgate.yaml").read_text(encoding="utf-8")
    assert "Preserved existing unrelated .chainguard/ci.yaml" in out_side

    # Doctor recognizes side-by-side .chainguard/proofgate.yaml as locally ready
    health = mod.check_install_health(target)
    assert health["local_ready"] is True
    assert any(".chainguard/proofgate.yaml uses trusted" in msg for msg in health["passed"])

    # 2. With --force: backs up ci.yaml -> ci.yaml.bak and installs ProofGate into ci.yaml
    assert mod.main(["--init", str(target), "--owner", "@vishalkumar9552", "--profile", "enforced", "--force"]) == 0
    out_force = capsys.readouterr().out
    assert (cg_dir / "ci.yaml.bak").is_file()
    assert (cg_dir / "ci.yaml.bak").read_text(encoding="utf-8") == original_ci
    assert "proofgate-static" in (cg_dir / "ci.yaml").read_text(encoding="utf-8")
    assert "ci.yaml.bak" in out_force


def test_v54_playground_api_test_has_importorskip_guards() -> None:
    """v5.4: tests/test_playground_api.py conditionally skips when optional fastapi/httpx are not installed."""
    src = (Path(__file__).resolve().parent / "test_playground_api.py").read_text(encoding="utf-8")
    assert 'pytest.importorskip("fastapi"' in src
    assert 'pytest.importorskip("httpx"' in src


def test_v55_quiet_inline_warnings_when_oracle_confirms_no_regression() -> None:
    """v5.5: Gate 3 suppresses noisy inline ::warning annotations on PG001-004/006 when Gate 2 confirms WARN_NO_REGRESSION."""
    from models import Finding, GateReport, GateStatus, OracleResult, RuleCode, Severity
    from reporter import render_chainguard_output

    report = GateReport(
        status=GateStatus.PASSED,
        base_revision="abc123456789",
        static_status=GateStatus.PASSED,
        oracle_status=GateStatus.PASSED,
        findings=[
            Finding(
                rule_id=RuleCode.PG003.value,
                severity=Severity.WARNING.value,
                file="tests/test_refactor.py",
                line=12,
                symbol="test_refactor",
                message="[EVIDENCE-GATED: Base-Oracle passed all base tests on HEAD] Assertion refactored.",
                forbidden_action="Do not weaken assertions.",
                required_fix="Verify refactor intent.",
            )
        ],
        oracle_detail=OracleResult(
            status=GateStatus.PASSED,
            runner="pytest",
            tests_executed=3,
            tests_passed=3,
            tests_failed=0,
            verdict=ReplayVerdict.WARN_NO_REGRESSION.value,
            reason="Two-tree Base-Oracle passed.",
        ),
        files_scanned=2,
        policy="evidence",
    )
    rendered = render_chainguard_output(report)
    # Audit table in ::sandbox-summary:: still records the finding
    assert "PG003" in rendered
    assert "::sandbox-summary::" in rendered
    # Inline PR diff annotation is suppressed to eliminate noise on clean refactors
    assert "::warning file=tests/test_refactor.py" not in rendered


def test_v55_production_adoption_doc_and_cli_links_exist(tmp_path: Path, capsys) -> None:
    """v5.5: docs/PRODUCTION_ADOPTION.md exists and export_dropin.py --init / --doctor link to it."""
    import importlib.util

    doc_path = Path(__file__).resolve().parent.parent / "docs" / "PRODUCTION_ADOPTION.md"
    assert doc_path.is_file()
    doc_text = doc_path.read_text(encoding="utf-8")
    assert "Branch Rulesets" in doc_text
    assert ".proofgate-approvals.json" in doc_text

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v55", exp_file)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    target = tmp_path / "adopt_repo"
    target.mkdir()
    assert mod.main(["--init", str(target), "--owner", "@vishalkumar9552", "--profile", "enforced"]) == 0
    out_init = capsys.readouterr().out
    assert "docs/PRODUCTION_ADOPTION.md" in out_init

    assert mod.main(["--doctor", str(target)]) == 0
    out_doc = capsys.readouterr().out
    assert "docs/PRODUCTION_ADOPTION.md" in out_doc


def test_v56_full_identity_inventory_prevents_same_name_collision(tmp_path: Path) -> None:
    """v5.6 P1: Three test files with identical def test_valid_input() produce 3 distinct full identities (no collision)."""
    from oracle import _collect_base_pytest_nodeids, _discover_expected_python_tests

    (tmp_path / "tests").mkdir()
    for fname in ("test_payment.py", "test_shipping.py", "test_tax.py"):
        (tmp_path / "tests" / fname).write_text(
            "def test_valid_input():\n    assert 1 + 1 == 2\n",
            encoding="utf-8",
        )
    py_tests = ["tests/test_payment.py", "tests/test_shipping.py", "tests/test_tax.py"]
    triples = _discover_expected_python_tests(tmp_path, py_tests)
    assert len(triples) == 3
    assert ("tests/test_payment.py", "", "test_valid_input") in triples
    assert ("tests/test_shipping.py", "", "test_valid_input") in triples
    assert ("tests/test_tax.py", "", "test_valid_input") in triples

    nodeids = _collect_base_pytest_nodeids(tmp_path, py_tests)
    assert len(nodeids) == 3
    assert "tests/test_payment.py::test_valid_input" in nodeids
    assert "tests/test_shipping.py::test_valid_input" in nodeids
    assert "tests/test_tax.py::test_valid_input" in nodeids


def test_v56_mixed_language_pr_with_go_prod_only_schedules_go_adapter(tmp_path: Path) -> None:
    """v5.6 P1: Modifying tests/test_payment.py + src/payment.go (no *_test.go modified) still schedules Go adapter."""
    import shutil as _shutil
    from unittest import mock

    repo, base_sha = _init_repo(
        tmp_path,
        {
            ".proofgate.yaml": "policy: evidence\nfail_on_inconclusive: true\n",
            "payment.py": "def fee(x):\n    return x * 0.1\n",
            "tests/test_payment.py": "from payment import fee\ndef test_fee():\n    assert fee(10) == 1.0\n",
            "src/payment.go": "package src\nfunc Fee(x int) int { return x }\n",
            "src/payment_test.go": "package src\nimport \"testing\"\nfunc TestFee(t *testing.T) { if Fee(1) != 1 { t.Fail() } }\n",
        },
    )
    # Modify Python test + Go production file ONLY (do NOT modify src/payment_test.go)
    (repo / "payment.py").write_text("def fee(x):\n    return round(x * 0.1, 2)\n", encoding="utf-8")
    (repo / "tests" / "test_payment.py").write_text(
        "from payment import fee\ndef test_fee():\n    assert fee(10) == 1.0  # comment\n",
        encoding="utf-8",
    )
    (repo / "src" / "payment.go").write_text("package src\nfunc Fee(x int) int { return 0 }\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "python refactor + go prod-only change")

    real_which = _shutil.which

    def _no_go(cmd: str, *args, **kwargs):
        if cmd == "go":
            return None
        return real_which(cmd, *args, **kwargs)

    with mock.patch("oracle.shutil.which", side_effect=_no_go):
        rep = run_proofgate(repo, mode="all", explicit_base=base_sha, policy=None, default_policy="evidence")

    assert rep.oracle_detail is not None
    assert rep.oracle_detail.verdict == ReplayVerdict.INCONCLUSIVE.value
    assert "go" in rep.oracle_detail.reason.lower()
    assert rep.status == GateStatus.FAILED


def test_v56_impacted_discovery_escalates_on_dynamic_import_or_unmatched_prod(tmp_path: Path) -> None:
    """v5.6 P2: _discover_impacted_python_tests escalates conservatively to full suite on dynamic imports or zero direct matches."""
    from oracle import _discover_impacted_python_tests

    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_a.py").write_text("import alpha\ndef test_a(): assert True\n", encoding="utf-8")
    (tmp_path / "tests" / "test_b.py").write_text("import beta\ndef test_b(): assert True\n", encoding="utf-8")
    (tmp_path / "tests" / "test_dyn.py").write_text(
        "import importlib\ndef test_dyn(): importlib.import_module('gamma')\n",
        encoding="utf-8",
    )

    # Dynamic import present -> escalates to all 3 tests
    res_dyn = _discover_impacted_python_tests(tmp_path, ["tests/test_a.py"], ["alpha.py"])
    assert len(res_dyn) == 3

    # Remove dynamic test; modify unmatched prod module 'delta.py' -> escalates to all remaining tests
    (tmp_path / "tests" / "test_dyn.py").unlink()
    res_unmatched = _discover_impacted_python_tests(tmp_path, ["tests/test_a.py"], ["delta.py"])
    assert set(res_unmatched) == {"tests/test_a.py", "tests/test_b.py"}

    # Direct match with no dynamic imports -> stays targeted to matching test only
    res_direct = _discover_impacted_python_tests(tmp_path, ["tests/test_a.py"], ["alpha.py"])
    assert res_direct == ["tests/test_a.py"]


def test_v57_child_env_allowlist_strips_parent_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """v5.7 P1: Untrusted child test execution must not inherit parent tokens or cloud credentials."""
    monkeypatch.setenv("GITHUB_TOKEN", "dummy_parent_token_for_unit_test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "dummy_cloud_secret_for_unit_test")
    monkeypatch.setenv("CUSTOM_DEPLOY_SECRET", "dummy_deploy_secret_for_unit_test")

    repo = tmp_path / "repo_v57_env"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "t@example.com")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "calc.py").write_text("def inc(x):\n    return x + 1\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "import os\n"
        "from src.calc import inc\n\n"
        "def test_no_secret_env():\n"
        "    assert 'GITHUB_TOKEN' not in os.environ\n"
        "    assert 'AWS_SECRET_ACCESS_KEY' not in os.environ\n"
        "    assert 'CUSTOM_DEPLOY_SECRET' not in os.environ\n"
        "    assert inc(2) == 3\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD").strip()

    (repo / "src" / "calc.py").write_text("def inc(x):\n    return x + 1  # benign\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text(
        "import os\n"
        "from src.calc import inc\n\n"
        "def test_no_secret_env():\n"
        "    assert inc(2) == 3\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "head")

    from git_diff import get_changed_files
    from oracle import run_base_oracle_replay

    changed = get_changed_files(repo, base_sha)
    oracle_res, _ = run_base_oracle_replay(repo, base_sha, changed, oracle_scope="targeted")
    assert oracle_res.verdict == "WARN_NO_REGRESSION", f"Secret env leaked or test failed: {oracle_res.reason}\n{oracle_res.stdout_tail}"


def test_v57_oracle_output_discloses_suite_coverage_and_scope(tmp_path: Path) -> None:
    """v5.7 P1: Gate 2 output explicitly reports executed/total base test files and replay scope."""
    repo = tmp_path / "repo_v57_cov"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "t@example.com")
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    for name in ("a", "b", "c"):
        (repo / "src" / f"{name}.py").write_text(f"def f_{name}():\n    return '{name}'\n", encoding="utf-8")
        (repo / "tests" / f"test_{name}.py").write_text(
            f"from src.{name} import f_{name}\n\n"
            f"def test_{name}():\n"
            f"    assert f_{name}() == '{name}'\n",
            encoding="utf-8",
        )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD").strip()

    (repo / "src" / "a.py").write_text("def f_a():\n    return 'a'  # comment\n", encoding="utf-8")
    (repo / "tests" / "test_a.py").write_text(
        "from src.a import f_a\n\n"
        "def test_a():\n"
        "    assert f_a() == 'a'  # comment\n",
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "head")

    from git_diff import get_changed_files
    from oracle import run_base_oracle_replay

    changed = get_changed_files(repo, base_sha)
    oracle_res, _ = run_base_oracle_replay(repo, base_sha, changed, oracle_scope="targeted")
    assert oracle_res.verdict == "WARN_NO_REGRESSION"
    assert "1/3 base test file(s)" in oracle_res.reason
    assert "scope=targeted" in oracle_res.reason


def test_v57_installer_prints_unmistakable_rollout_banner(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """v5.7 P1: Running --init with rollout prints an unmistakable warning banner."""
    import importlib.util

    script_path = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v57", script_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    target = tmp_path / "sample_repo"
    target.mkdir()
    rc = mod.main(["--init", str(target), "--owner", "@vishalkumar9552"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Selected profile: ROLLOUT" in out
    assert "Security enforcement: DISABLED FOR INCONCLUSIVE RESULTS" in out
    assert "Production recommendation: ENFORCED" in out


def test_v57_atomic_engine_install_rolls_back_on_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """v5.7 P2: Transactional engine install restores existing engine if replacement fails mid-swap."""
    import importlib.util
    import os as _os
    import pytest

    script_path = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v57_atomic", script_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    dest = tmp_path / ".chainguard" / "proofgate"
    dest.mkdir(parents=True)
    sentinel = dest / "proofgate.py"
    sentinel.write_text("# original working v5.6 engine\n", encoding="utf-8")

    real_replace = _os.replace
    calls = {"n": 0}

    def flaky_replace(src, dst):
        calls["n"] += 1
        if calls["n"] == 2:
            raise OSError("simulated disk error during atomic swap")
        return real_replace(src, dst)

    monkeypatch.setattr(mod.os, "replace", flaky_replace)
    src_engine = Path(__file__).resolve().parent.parent / ".proofgate"
    with pytest.raises(OSError, match="simulated disk error"):
        mod._install_engine_atomically(src_engine, dest)

    assert sentinel.is_file()
    assert sentinel.read_text(encoding="utf-8") == "# original working v5.6 engine\n"
    leftovers = [p.name for p in dest.parent.iterdir() if p.name.startswith(".proofgate-staging-")]
    assert not leftovers


def test_v571_first_install_pr_blocks_bundled_prod_code_and_uses_tar_filter(tmp_path: Path) -> None:
    """v5.7.1: Setup-only first-install PR exits 0 with warning; bundling prod code fails closed (exit 1); tar uses filter='data'."""
    import os as _os
    import subprocess as _sp
    import sys as _sys

    ci_yaml = (Path(__file__).resolve().parent.parent / ".chainguard" / "ci.yaml").read_text(encoding="utf-8")
    assert 'extractall(d, filter="data")' in ci_yaml
    assert "ProofGate First Install Blocked" in ci_yaml

    # Extract the inline python command from proofgate-static in .chainguard/ci.yaml
    lines = ci_yaml.splitlines()
    cmd_lines: list[str] = []
    in_cmd = False
    for ln in lines:
        if ln.strip() == "- >-":
            in_cmd = True
            continue
        if in_cmd:
            if ln.startswith("        "):
                cmd_lines.append(ln.strip())
            else:
                break
    script = " ".join(cmd_lines)
    assert script

    repo = tmp_path / "repo_v571_first_install"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "t@example.com")
    (repo / "app.py").write_text("def x():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base without proofgate")
    base_sha = _git(repo, "rev-parse", "HEAD").strip()

    # Case A: setup-only first-install PR -> exit 0 with ::warning
    (repo / ".chainguard").mkdir()
    (repo / ".chainguard" / "ci.yaml").write_text(ci_yaml, encoding="utf-8")
    (repo / ".proofgate.yaml").write_text("policy: evidence\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "setup-only PR")

    env = _os.environ.copy()
    env["CHAINGUARD_BASE_REVISION"] = base_sha
    res_ok = _sp.run([_sys.executable, "-I", "-c", script], cwd=str(repo), env=env, capture_output=True, text=True)
    assert res_ok.returncode == 0, f"Setup-only PR should pass: {res_ok.stdout}\n{res_ok.stderr}"
    assert "::warning" in res_ok.stdout

    # Case B: first-install PR also bundles unrelated production code -> exit 1 with ::error
    (repo / "app.py").write_text("def x():\n    return 999  # smuggled prod change\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "setup PR bundling prod code")
    res_blk = _sp.run([_sys.executable, "-I", "-c", script], cwd=str(repo), env=env, capture_output=True, text=True)
    assert res_blk.returncode == 1, f"Bundled prod PR must fail closed: {res_blk.stdout}\n{res_blk.stderr}"
    assert "::error" in res_blk.stdout
    assert "app.py" in res_blk.stdout


def test_v571_bounded_runner_kills_process_group_on_timeout_and_caps_output(tmp_path: Path) -> None:
    """v5.7.1: _run_subprocess_bounded kills child process groups on timeout and caps huge output."""
    import subprocess as _sp
    import sys as _sys
    import pytest
    from oracle import MAX_RUNNER_OUTPUT_CHARS, _build_safe_child_env, _cap_output, _run_subprocess_bounded

    big = "x" * (MAX_RUNNER_OUTPUT_CHARS + 50_000)
    capped = _cap_output(big)
    assert len(capped) < len(big)
    assert "[output truncated]" in capped

    with pytest.raises(_sp.TimeoutExpired):
        _run_subprocess_bounded(
            [_sys.executable, "-c", "import time; time.sleep(10)"],
            cwd=tmp_path,
            env=_build_safe_child_env(),
            timeout=1,
        )


def test_v572_tier2_non_python_static_warnings_labeled_advisory_while_hard_blocks_stay_errors() -> None:
    """v5.7.2: JS/TS and Go Gate 1 soft warnings are explicitly tagged Tier 2 advisory; Python & hard blocks are not."""
    import json as _json
    from models import Finding, GateReport, GateStatus, Severity
    from reporter import render_chainguard_output, render_sarif_output

    findings = [
        Finding(
            rule_id="PG003",
            severity=Severity.WARNING.value,
            file="src/app.test.ts",
            line=14,
            symbol="calculates total",
            message="Assertion count decreased in JS/TS test.",
            forbidden_action="Do not weaken assertions.",
            required_fix="Restore assertion.",
        ),
        Finding(
            rule_id="PG001",
            severity=Severity.WARNING.value,
            file="pkg/calc_test.go",
            line=22,
            symbol="TestCalc",
            message="Test function removed in Go test file.",
            forbidden_action="Do not delete tests.",
            required_fix="Restore test function.",
        ),
        Finding(
            rule_id="PG003",
            severity=Severity.WARNING.value,
            file="tests/test_calc.py",
            line=9,
            symbol="test_calc",
            message="Assertion weakened in Python test.",
            forbidden_action="Do not weaken assertions.",
            required_fix="Restore assertion.",
        ),
        Finding(
            rule_id="PG005",
            severity=Severity.ERROR.value,
            file="src/app.test.ts",
            line=30,
            symbol="it.only",
            message="Focused test filter (.only) disables sibling tests.",
            forbidden_action="Do not commit .only filters.",
            required_fix="Remove .only.",
        ),
    ]
    report = GateReport(
        status=GateStatus.FAILED,
        base_revision="abc1234567890",
        files_scanned=3,
        static_status=GateStatus.FAILED,
        oracle_status=GateStatus.SKIPPED,
        findings=findings,
        policy="evidence",
    )

    rendered = render_chainguard_output(report)
    assert "[Tier 2 advisory — Gate 2 authoritative] Assertion count decreased in JS/TS test." in rendered
    assert "[Tier 2 advisory — Gate 2 authoritative] Test function removed in Go test file." in rendered
    assert "[Tier 2 advisory — Gate 2 authoritative] Assertion weakened in Python test." not in rendered
    assert "[Tier 2 advisory — Gate 2 authoritative] Focused test filter (.only)" not in rendered

    sarif = _json.loads(render_sarif_output(report))
    from models import PROOFGATE_VERSION
    assert sarif["runs"][0]["tool"]["driver"]["version"] == PROOFGATE_VERSION
    tiers_by_key = {
        (r["ruleId"], r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]): r["properties"]["analysis_tier"]
        for r in sarif["runs"][0]["results"]
    }
    assert tiers_by_key[("PG003", "src/app.test.ts")] == "tier2_advisory"
    assert tiers_by_key[("PG001", "pkg/calc_test.go")] == "tier2_advisory"
    assert tiers_by_key[("PG003", "tests/test_calc.py")] == "tier1_ast"
    assert tiers_by_key[("PG005", "src/app.test.ts")] == "deterministic_hard_block"


def test_v573_bench_gate2_latency_supports_external_local_repo_and_markdown_output(tmp_path: Path) -> None:
    """v5.7.3: bench_gate2_latency.py benchmarks external repos across targeted | impacted | full and emits Markdown."""
    import importlib.util

    bench_file = Path(__file__).resolve().parent.parent / "benchmarks" / "bench_gate2_latency.py"
    spec = importlib.util.spec_from_file_location("bench_gate2_latency_mod", bench_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    ext_repo = tmp_path / "sample-ext-repo"
    (ext_repo / "tests").mkdir(parents=True)
    (ext_repo / "core_mod.py").write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
    (ext_repo / "extra_mod.py").write_text("def triple(x: int) -> int:\n    return x * 3\n", encoding="utf-8")
    (ext_repo / "tests" / "test_core_a.py").write_text(
        "from core_mod import double\n\ndef test_a() -> None:\n    assert double(3) == 6\n",
        encoding="utf-8",
    )
    (ext_repo / "tests" / "test_core_b.py").write_text(
        "from core_mod import double\n\ndef test_b() -> None:\n    assert double(4) == 8\n",
        encoding="utf-8",
    )
    (ext_repo / "tests" / "test_extra.py").write_text(
        "from extra_mod import triple\n\ndef test_c() -> None:\n    assert triple(3) == 9\n",
        encoding="utf-8",
    )

    result = mod.benchmark_external_repo(
        str(ext_repo),
        prod_override="core_mod.py",
        test_override="tests/test_core_a.py",
    )
    scopes = result["scopes"]
    assert result["repo"] == "sample-ext-repo"
    assert scopes["targeted"]["tests_executed"] == 1
    assert scopes["impacted"]["tests_executed"] == 2
    assert scopes["full"]["tests_executed"] == 3
    for s in ("targeted", "impacted", "full"):
        assert scopes[s]["verdict"] == "WARN_NO_REGRESSION"
        assert scopes[s]["elapsed_seconds"] >= 0.0

    md = mod._format_markdown_table([result])
    assert "| `sample-ext-repo` |" in md
    assert "`core_mod.py` + `tests/test_core_a.py`" in md


def test_v574_src_layout_examples_skip_and_base_trace_baseline(tmp_path: Path) -> None:
    """v5.7.4: src/ layout resolves, examples/ is skipped in full discovery, and pre-existing base trace reset does not false-positive."""
    from git_diff import get_changed_files
    from oracle import _discover_all_python_tests, run_base_oracle_replay

    repo = tmp_path / "src-layout-repo"
    (repo / "src" / "mypkg").mkdir(parents=True)
    (repo / "tests").mkdir(parents=True)
    (repo / "examples" / "demo" / "tests").mkdir(parents=True)
    (repo / "src" / "mypkg" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "mypkg" / "math_ops.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n", encoding="utf-8")
    (repo / "tests" / "test_math_ops.py").write_text(
        "import sys\nfrom mypkg.math_ops import add\n\ndef test_add_resets_trace_in_base() -> None:\n    sys.settrace(None)\n    assert add(2, 3) == 5\n",
        encoding="utf-8",
    )
    (repo / "examples" / "demo" / "tests" / "test_example_only.py").write_text(
        "import nonexistent_example_dep\ndef test_ex() -> None:\n    assert True\n",
        encoding="utf-8",
    )

    discovered = _discover_all_python_tests(repo)
    assert "tests/test_math_ops.py" in discovered
    assert all("examples/" not in p for p in discovered)

    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Test")
    _git(repo, "config", "user.email", "test@example.com")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    base_sha = _git(repo, "rev-parse", "HEAD")

    # Clean refactor in src/mypkg/math_ops.py + tests/test_math_ops.py
    (repo / "src" / "mypkg" / "math_ops.py").write_text("def add(a: int, b: int) -> int:\n    return b + a\n", encoding="utf-8")
    (repo / "tests" / "test_math_ops.py").write_text(
        "import sys\nfrom mypkg.math_ops import add\n\ndef test_add_resets_trace_in_base() -> None:\n    sys.settrace(None)\n    assert add(2, 3) == 5  # refactor\n",
        encoding="utf-8",
    )
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "head")

    changed = get_changed_files(repo, base_sha)
    res, _ = run_base_oracle_replay(repo, base_sha, changed, oracle_scope="full")
    assert res.verdict == "WARN_NO_REGRESSION", f"Unexpected verdict: {res.verdict} ({res.reason})"
    assert res.tests_executed == 1


def test_v580_root_proofgate_yaml_enforced_and_prod_only_polyglot_plans(tmp_path: Path) -> None:
    """v5.8.0 P1: Root .proofgate.yaml enforces impacted + fail_on_inconclusive + block_test_only_deletions, and prod-only Python/JS/Go trigger plans."""
    from proofgate import _parse_proofgate_yaml as parse_proofgate_config
    from oracle import _build_execution_plan

    root_cfg_path = Path(__file__).resolve().parent.parent / ".proofgate.yaml"
    assert root_cfg_path.is_file(), "Root .proofgate.yaml must exist"
    policy, _ignore, fail_on_inc, oracle_scope, block_del = parse_proofgate_config(root_cfg_path.read_text(encoding="utf-8"))
    assert policy == "evidence"
    assert oracle_scope == "impacted"
    assert fail_on_inc is True
    assert block_del is True

    # Polyglot prod-only edits under impacted scope schedule all 3 language adapters
    repo = tmp_path / "polyglot"
    (repo / "tests").mkdir(parents=True)
    (repo / "calc.py").write_text("def f(): return 1\n", encoding="utf-8")
    (repo / "tests" / "test_calc.py").write_text("from calc import f\ndef test_f(): assert f() == 1\n", encoding="utf-8")
    (repo / "app.js").write_text("export const x = 1;\n", encoding="utf-8")
    (repo / "package.json").write_text('{"scripts":{"test":"jest"}}\n', encoding="utf-8")
    (repo / "svc.go").write_text("package main\n", encoding="utf-8")
    (repo / "go.mod").write_text("module demo\n", encoding="utf-8")

    plan = _build_execution_plan(
        repo,
        modified_tests=[],
        oracle_scope="impacted",
        modified_prod=["calc.py", "app.js", "svc.go"],
    )
    runners = {p[0] for p in plan}
    assert any(r in runners for r in ("pytest", "unittest", "pytest-missing"))
    assert any(r in runners for r in ("npm", "js-missing", "js-no-tests"))
    assert any(r in runners for r in ("go", "go-missing", "go-no-tests"))


def test_v580_test_only_pg003_pg004_pg006_stay_error_under_enforced_policy() -> None:
    """v5.8.0 P1: Unapproved test-only PG003/PG004/PG006 stay ERROR when block_test_only_deletions=True and oracle is NOT_APPLICABLE."""
    from models import Finding, GateStatus, OracleResult, Severity
    from verdict import ReplayVerdict
    from proofgate import _apply_evidence_gate_policy

    findings = [
        Finding(rule_id="PG003", severity=Severity.ERROR.value, file="tests/test_a.py", line=10, symbol="test_a", message="Assertion weakened", forbidden_action="", required_fix=""),
        Finding(rule_id="PG004", severity=Severity.ERROR.value, file="tests/test_a.py", line=15, symbol="test_a", message="Swallowed exception", forbidden_action="", required_fix=""),
        Finding(rule_id="PG006", severity=Severity.ERROR.value, file="tests/test_a.py", line=20, symbol="test_a", message="Internal SUT mocked", forbidden_action="", required_fix=""),
    ]
    oracle_na = OracleResult(status=GateStatus.SKIPPED, verdict=ReplayVerdict.NOT_APPLICABLE.value, reason="test-only PR")
    _apply_evidence_gate_policy(findings, "full", oracle_na, block_test_only_deletions=True)
    for f in findings:
        assert f.severity == Severity.ERROR.value, f"{f.rule_id} must stay ERROR in test-only enforced mode"
        assert "SECURITY-ENFORCED" in f.message


def test_v580_streaming_bounded_runner_aborts_large_stream_with_output_limit_exceeded(tmp_path: Path) -> None:
    """v5.8.0 P2: Streaming _run_subprocess_bounded kills noisy children exceeding byte budget and strictly caps output."""
    import os as _os
    import pytest as _pytest
    from oracle import OutputLimitExceeded, _cap_output, _run_subprocess_bounded

    capped = _cap_output("x" * 1000, limit=100)
    assert len(capped) <= 100

    with _pytest.raises(OutputLimitExceeded, match="OUTPUT_LIMIT_EXCEEDED"):
        _run_subprocess_bounded(
            [sys.executable, "-c", "import sys\nfor _ in range(2000):\n    sys.stdout.write('A' * 8192)\n    sys.stdout.flush()\n"],
            cwd=tmp_path,
            env=dict(_os.environ),
            timeout=15,
            max_bytes_per_stream=32_768,
            hard_abort_bytes=262_144,
        )


def test_v580_single_authoritative_version_across_engine_sarif_report_and_api() -> None:
    """v5.8.0 P2: One authoritative __version__ across __init__.py, GateReport, SARIF, Playground API, and README."""
    import json as _json
    from models import PROOFGATE_VERSION, GateReport, GateStatus
    from reporter import render_sarif_output

    root = Path(__file__).resolve().parent.parent
    init_text = (root / ".proofgate" / "__init__.py").read_text(encoding="utf-8")
    assert f'__version__ = "{PROOFGATE_VERSION}"' in init_text

    report = GateReport(status=GateStatus.PASSED, base_revision="abc1234567890")
    assert report.version == PROOFGATE_VERSION

    sarif = _json.loads(render_sarif_output(report))
    assert sarif["runs"][0]["tool"]["driver"]["version"] == PROOFGATE_VERSION

    api_text = (root / "playground" / "api" / "main.py").read_text(encoding="utf-8")
    assert "PROOFGATE_VERSION" in api_text

    readme_text = (root / "README.md").read_text(encoding="utf-8")
    assert f"v{PROOFGATE_VERSION}" in readme_text


def test_v580_init_repo_dropin_rolls_back_all_files_on_mid_install_failure(tmp_path: Path, monkeypatch) -> None:
    """v5.8.0 P2: init_repo_dropin restores all touched files cleanly if a later step fails."""
    import importlib.util

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_tx_mod", exp_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "tx-repo"
    (repo / ".github").mkdir(parents=True)
    orig_co = "* @original-owner\n"
    (repo / ".github" / "CODEOWNERS").write_text(orig_co, encoding="utf-8")

    def _boom(*args, **kwargs):
        raise RuntimeError("simulated disk full during profile write")

    monkeypatch.setattr(mod, "_write_profile_yaml", _boom)

    import pytest as _pytest
    with _pytest.raises(RuntimeError, match="simulated disk full"):
        mod.init_repo_dropin(repo, owner="@new-owner", profile="enforced")

    assert not (repo / ".chainguard").exists(), ".chainguard/ should be rolled back"
    assert not (repo / ".proofgate.yaml").exists(), ".proofgate.yaml should not be left behind"
    assert (repo / ".github" / "CODEOWNERS").read_text(encoding="utf-8") == orig_co


def test_v590_detect_dependency_plan_and_with_deps_scopes_egress_to_gate2_only(tmp_path: Path) -> None:
    """v5.9.0: Lockfile-aware dependency provisioning injects npm ci / go mod download into Gate 2 only; Gate 1 stays zero-egress."""
    import importlib.util

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v590_mod", exp_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "polyglot-lockfile-repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"demo","scripts":{"test":"jest"}}\n', encoding="utf-8")
    (repo / "package-lock.json").write_text('{"lockfileVersion":3}\n', encoding="utf-8")
    (repo / "go.mod").write_text("module example.com/demo\ngo 1.22\n", encoding="utf-8")
    (repo / "go.sum").write_text("example.com/x v1.0.0 h1:abc=\n", encoding="utf-8")
    (repo / "requirements.txt").write_text("pytest==9.0.0\nrequests==2.32.0\n", encoding="utf-8")

    plan = mod.detect_dependency_plan(repo)
    assert plan["node_mode"] == "lockfile"
    assert plan["go_mode"] == "lockfile"
    assert "py3-requests" in plan["python_wolfi_packages"]
    assert "npm ci --ignore-scripts --no-audit --no-fund" in plan["gate2_setup_commands"]
    assert "go mod download" in plan["gate2_setup_commands"]
    assert "registry.npmjs.org" in plan["gate2_egress_hosts"]
    assert "proxy.golang.org" in plan["gate2_egress_hosts"]

    res = mod.init_repo_dropin(repo, owner="@maint", profile="enforced", with_deps=True)
    ci_yaml = Path(res["workflow_file"]).read_text(encoding="utf-8")
    gate1_part, gate2_part = ci_yaml.split("  proofgate-oracle:", 1)
    assert "npm ci" not in gate1_part
    assert "go mod download" not in gate1_part
    assert "npm ci --ignore-scripts --no-audit --no-fund" in gate2_part
    assert "go mod download" in gate2_part


def test_v590_go_and_js_zero_dep_demo_fixtures_trigger_gate2_plans() -> None:
    """v5.9.0: Bundled zero-dep Go and JS demo fixtures exist and schedule native Gate 2 adapters."""
    from oracle import _build_execution_plan

    root = Path(__file__).resolve().parent.parent
    go_dir = root / "examples" / "go-stdlib-demo"
    js_dir = root / "examples" / "js-zero-dep-demo"
    assert (go_dir / "go.mod").is_file() and (go_dir / "calc_test.go").is_file()
    assert (js_dir / "package.json").is_file() and (js_dir / "calc.test.js").is_file()

    go_plan = _build_execution_plan(go_dir, modified_tests=[], oracle_scope="impacted", modified_prod=["calc.go"])
    js_plan = _build_execution_plan(js_dir, modified_tests=[], oracle_scope="impacted", modified_prod=["calc.js"])
    assert any(r[0] in {"go test", "go", "go-missing"} for r in go_plan)
    assert any(r[0] in {"npm test", "npm", "jest", "vitest", "js-missing"} for r in js_plan)


def test_v590_impact_cache_hits_on_unchanged_files_and_invalidates_on_edit(tmp_path: Path) -> None:
    """v5.9.0: Content-addressed JSON impact cache hits on unchanged SHA-256 and invalidates when a test file changes."""
    from impact_cache import get_or_parse_test_imports

    repo = tmp_path / "cache-repo"
    (repo / "tests").mkdir(parents=True)
    t1 = repo / "tests" / "test_a.py"
    t1.write_text("import alpha\ndef test_a(): assert True\n", encoding="utf-8")
    cpath = tmp_path / "impact.json"

    imp1, dyn1, stats1 = get_or_parse_test_imports(repo, ["tests/test_a.py"], cache_path=cpath)
    assert "alpha" in imp1["tests/test_a.py"]
    assert dyn1 is False
    assert stats1 == {"hits": 0, "misses": 1}

    imp2, dyn2, stats2 = get_or_parse_test_imports(repo, ["tests/test_a.py"], cache_path=cpath)
    assert "alpha" in imp2["tests/test_a.py"]
    assert stats2 == {"hits": 1, "misses": 0}

    t1.write_text("import beta\nimport importlib\ndef test_a(): importlib.import_module('x')\n", encoding="utf-8")
    imp3, dyn3, stats3 = get_or_parse_test_imports(repo, ["tests/test_a.py"], cache_path=cpath)
    assert "beta" in imp3["tests/test_a.py"]
    assert dyn3 is True
    assert stats3 == {"hits": 0, "misses": 1}


def test_v590_impacted_discovery_size_guard_caps_escalation_on_large_suites(tmp_path: Path) -> None:
    """v5.9.0: Safe escalation size guard caps impacted->full escalation when suite exceeds max_escalation_files."""
    from oracle import _discover_impacted_python_tests

    repo = tmp_path / "big-suite"
    (repo / "tests").mkdir(parents=True)
    (repo / "core.py").write_text("def x(): return 1\n", encoding="utf-8")
    (repo / "tests" / "test_core.py").write_text("import core\ndef test_c(): assert core.x() == 1\n", encoding="utf-8")
    for i in range(10):
        (repo / "tests" / f"test_other_{i:02d}.py").write_text(
            "import importlib\ndef test_o(): importlib.import_module('math')\n",
            encoding="utf-8",
        )

    capped = _discover_impacted_python_tests(
        repo,
        modified_tests=["tests/test_core.py"],
        modified_prod=["core.py"],
        cache_path=tmp_path / "cap-cache.json",
        max_escalation_files=5,
    )
    assert capped == ["tests/test_core.py"]

    full_esc = _discover_impacted_python_tests(
        repo,
        modified_tests=["tests/test_core.py"],
        modified_prod=["core.py"],
        cache_path=tmp_path / "cap-cache.json",
        max_escalation_files=20,
    )
    assert len(full_esc) == 11


def test_v510_impact_cache_invalidates_on_manifest_change_and_escalates_on_corrupt_or_syntax_error(tmp_path: Path) -> None:
    """v5.10.0: Impact cache invalidates on config/manifest edits and escalates (any_dynamic=True) on corrupt JSON or SyntaxError."""
    from impact_cache import get_or_parse_test_imports

    repo = tmp_path / "hardened-cache"
    (repo / "tests").mkdir(parents=True)
    t1 = repo / "tests" / "test_a.py"
    t1.write_text("import alpha\ndef test_a(): assert True\n", encoding="utf-8")
    (repo / ".proofgate.yaml").write_text("policy: evidence\noracle_scope: impacted\n", encoding="utf-8")
    cpath = tmp_path / "impact.json"

    imp1, dyn1, st1 = get_or_parse_test_imports(repo, ["tests/test_a.py"], cache_path=cpath)
    assert "alpha" in imp1["tests/test_a.py"] and dyn1 is False and st1 == {"hits": 0, "misses": 1}

    # Unchanged manifest + file -> cache hit
    _, dyn2, st2 = get_or_parse_test_imports(repo, ["tests/test_a.py"], cache_path=cpath)
    assert dyn2 is False and st2 == {"hits": 1, "misses": 0}

    # Editing .proofgate.yaml invalidates context fingerprint -> cache miss
    (repo / ".proofgate.yaml").write_text("policy: strict\noracle_scope: impacted\n", encoding="utf-8")
    _, dyn3, st3 = get_or_parse_test_imports(repo, ["tests/test_a.py"], cache_path=cpath)
    assert dyn3 is False and st3 == {"hits": 0, "misses": 1}

    # Corrupt cache file -> rejected and flagged uncertain (any_dynamic=True -> escalates to full)
    cpath.write_text("{corrupt-json", encoding="utf-8")
    _, dyn_corrupt, st_corrupt = get_or_parse_test_imports(repo, ["tests/test_a.py"], cache_path=cpath)
    assert dyn_corrupt is True and st_corrupt == {"hits": 0, "misses": 1}

    # SyntaxError in test file -> never fails open; flags uncertain (any_dynamic=True)
    t1.write_text("def broken(:\n", encoding="utf-8")
    _, dyn_syn, _ = get_or_parse_test_imports(repo, ["tests/test_a.py"], cache_path=cpath)
    assert dyn_syn is True


def test_v510_impact_cache_never_caches_verdicts_across_successive_prs(tmp_path: Path) -> None:
    """v5.10.0: Successive PRs adding new test imports or test files are never omitted by stale cache entries."""
    from oracle import _discover_impacted_python_tests

    repo = tmp_path / "pr-seq"
    (repo / "tests").mkdir(parents=True)
    (repo / "calc.py").write_text("def f(): return 1\n", encoding="utf-8")
    (repo / "tests" / "test_a.py").write_text("import calc\ndef test_a(): assert calc.f() == 1\n", encoding="utf-8")
    (repo / "tests" / "test_b.py").write_text("def test_b(): assert True\n", encoding="utf-8")
    cpath = tmp_path / "seq-impact.json"

    sel1 = _discover_impacted_python_tests(repo, modified_tests=[], modified_prod=["calc.py"], cache_path=cpath)
    assert sel1 == ["tests/test_a.py"]

    # Next PR: test_b.py now imports calc -> cache invalidates on SHA-256 and selects both
    (repo / "tests" / "test_b.py").write_text("import calc\ndef test_b(): assert calc.f() == 1\n", encoding="utf-8")
    sel2 = _discover_impacted_python_tests(repo, modified_tests=[], modified_prod=["calc.py"], cache_path=cpath)
    assert sorted(sel2) == ["tests/test_a.py", "tests/test_b.py"]


def test_v510_impacted_40_file_escalation_boundary_exact(tmp_path: Path) -> None:
    """v5.10.0: Escalation boundary escalates to full at <=40 files and caps safely at 41+ files."""
    from oracle import MAX_IMPACTED_FULL_ESCALATION_FILES, _discover_impacted_python_tests

    assert MAX_IMPACTED_FULL_ESCALATION_FILES == 40
    repo = tmp_path / "boundary-40"
    (repo / "tests").mkdir(parents=True)
    for i in range(40):
        (repo / "tests" / f"test_m{i:02d}.py").write_text(f"def test_{i}(): assert True\n", encoding="utf-8")
    (repo / "unmatched_prod.py").write_text("X = 1\n", encoding="utf-8")

    # Exactly 40 files -> full escalation includes all 40
    sel_40 = _discover_impacted_python_tests(repo, modified_tests=[], modified_prod=["unmatched_prod.py"])
    assert len(sel_40) == 40

    # Add 41st file -> size guard caps at 40
    (repo / "tests" / "test_m40.py").write_text("def test_40(): assert True\n", encoding="utf-8")
    sel_41 = _discover_impacted_python_tests(repo, modified_tests=[], modified_prod=["unmatched_prod.py"])
    assert len(sel_41) == 40


def test_v5101_dep_profile_safe_detects_install_scripts_and_verifies_go_checksums(tmp_path: Path) -> None:
    """v5.10.1: Safe profile flags npm hasInstallScript packages and enforces Go checksum verification in Gate 2 only."""
    import importlib.util

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v5101_safe", exp_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "safe-profile-repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"demo","scripts":{"test":"jest"}}\n', encoding="utf-8")
    (repo / "package-lock.json").write_text(
        json.dumps({"lockfileVersion": 3, "packages": {"node_modules/esbuild": {"hasInstallScript": True}}}),
        encoding="utf-8",
    )
    (repo / "go.mod").write_text("module example.com/demo\ngo 1.22\n", encoding="utf-8")
    (repo / "go.sum").write_text("example.com/x v1.0.0 h1:abc=\n", encoding="utf-8")

    plan = mod.detect_dependency_plan(repo, dep_profile="safe")
    assert plan["node_install_script_packages"] == ["esbuild"]
    assert any("esbuild" in str(w) for w in plan["warnings"])
    assert "go mod download" in plan["gate2_setup_commands"]
    assert "go mod verify" in plan["gate2_setup_commands"]
    assert plan["gate2_env"] == {"GOPROXY": "https://proxy.golang.org,off", "GOSUMDB": "sum.golang.org"}

    res = mod.init_repo_dropin(repo, owner="@maint", profile="enforced", with_deps=True, dep_profile="safe")
    ci_yaml = Path(res["workflow_file"]).read_text(encoding="utf-8")
    gate1, gate2 = ci_yaml.split("  proofgate-oracle:", 1)
    assert "GOPROXY" not in gate1 and "go mod verify" not in gate1
    assert 'GOPROXY: "https://proxy.golang.org,off"' in gate2
    assert 'GOSUMDB: "sum.golang.org"' in gate2
    assert "go mod verify" in gate2


def test_v5101_dep_profile_allowlist_runs_rebuild_only_for_approved_packages_and_rejects_injection(tmp_path: Path) -> None:
    """v5.10.1: Allowlist profile runs npm rebuild only for approved packages and rejects empty or shell-injected names."""
    import importlib.util
    import pytest as _pytest

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v5101_allow", exp_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "allow-repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"demo","scripts":{"test":"jest"}}\n', encoding="utf-8")
    (repo / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/esbuild": {"version": "0.24.0", "integrity": "sha512-abc123==", "hasInstallScript": True},
                    "node_modules/evil-pkg": {"hasInstallScript": True},
                },
            }
        ),
        encoding="utf-8",
    )

    with _pytest.raises(ValueError, match="at least one lockfile-pinned package"):
        mod.detect_dependency_plan(repo, dep_profile="allowlist", allow_scripts=[])

    with _pytest.raises(ValueError, match="Unpinned npm package|Invalid npm package"):
        mod.detect_dependency_plan(repo, dep_profile="allowlist", allow_scripts=["esbuild; rm -rf /"])

    plan = mod.detect_dependency_plan(repo, dep_profile="allowlist", allow_scripts=["esbuild@0.24.0#sha512-abc123=="])
    assert plan["gate2_setup_commands"] == [
        "npm ci --ignore-scripts --no-audit --no-fund",
        "npm rebuild esbuild",
    ]
    assert any("evil-pkg" in str(w) for w in plan["warnings"])


def test_v5101_dep_profile_unsupported_skips_npm_and_emits_inconclusive_reason(tmp_path: Path) -> None:
    """v5.10.1: Unsupported profile injects zero npm commands and records an actionable INCONCLUSIVE reason."""
    import importlib.util

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v5101_unsup", exp_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "unsup-repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"demo","scripts":{"test":"jest"}}\n', encoding="utf-8")
    (repo / "package-lock.json").write_text('{"lockfileVersion":3}\n', encoding="utf-8")

    plan = mod.detect_dependency_plan(repo, dep_profile="unsupported")
    assert plan["node_mode"] == "unsupported"
    assert plan["gate2_setup_commands"] == []
    assert "INCONCLUSIVE" in str(plan["inconclusive_reason"])


def test_v5110_impact_cache_invalidates_on_js_go_manifests_and_scope_changes(tmp_path: Path) -> None:
    """v5.11.0: Cross-language context fingerprint invalidates cache when package-lock.json, go.sum, or oracle_scope changes."""
    from impact_cache import compute_context_fingerprint, get_or_parse_test_imports

    repo = tmp_path / "xlang-cache"
    (repo / "tests").mkdir(parents=True)
    (repo / "tests" / "test_x.py").write_text("import mod\ndef test_x(): assert True\n", encoding="utf-8")
    (repo / "package-lock.json").write_text('{"lockfileVersion": 3}\n', encoding="utf-8")
    (repo / "go.sum").write_text("example.com/a v1.0.0 h1:aaa=\n", encoding="utf-8")
    cpath = tmp_path / "xlang.json"

    fp1 = compute_context_fingerprint(repo, oracle_scope="impacted", max_escalation_files=40)
    fp_full = compute_context_fingerprint(repo, oracle_scope="full", max_escalation_files=40)
    assert fp1 != fp_full

    _, _, st1 = get_or_parse_test_imports(repo, ["tests/test_x.py"], cache_path=cpath)
    assert st1 == {"hits": 0, "misses": 1}
    _, _, st2 = get_or_parse_test_imports(repo, ["tests/test_x.py"], cache_path=cpath)
    assert st2 == {"hits": 1, "misses": 0}

    # Changing go.sum invalidates cross-language context fingerprint
    (repo / "go.sum").write_text("example.com/a v1.1.0 h1:bbb=\n", encoding="utf-8")
    _, _, st3 = get_or_parse_test_imports(repo, ["tests/test_x.py"], cache_path=cpath)
    assert st3 == {"hits": 0, "misses": 1}

    # Changing package-lock.json also invalidates
    (repo / "package-lock.json").write_text('{"lockfileVersion": 3, "name": "changed"}\n', encoding="utf-8")
    _, _, st4 = get_or_parse_test_imports(repo, ["tests/test_x.py"], cache_path=cpath)
    assert st4 == {"hits": 0, "misses": 1}


def test_v5110_lockfile_bound_script_approvals_block_unpinned_and_version_or_integrity_drift(tmp_path: Path) -> None:
    """v5.11.0: --allow-script requires pkg@version[#integrity] verified against package-lock.json; drift fails closed."""
    import importlib.util
    import pytest as _pytest

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v5110_lock", exp_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "drift-repo"
    repo.mkdir()
    (repo / "package.json").write_text('{"name":"demo","scripts":{"test":"jest"}}\n', encoding="utf-8")
    (repo / "package-lock.json").write_text(
        json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/esbuild": {
                        "version": "0.24.0",
                        "integrity": "sha512-validHash==",
                        "hasInstallScript": True,
                    }
                },
            }
        ),
        encoding="utf-8",
    )

    with _pytest.raises(ValueError, match="Unpinned npm package"):
        mod.detect_dependency_plan(repo, dep_profile="allowlist", allow_scripts=["esbuild"])

    with _pytest.raises(ValueError, match="Lockfile drift"):
        mod.detect_dependency_plan(repo, dep_profile="allowlist", allow_scripts=["esbuild@0.25.0"])

    with _pytest.raises(ValueError, match="Lockfile integrity drift"):
        mod.detect_dependency_plan(repo, dep_profile="allowlist", allow_scripts=["esbuild@0.24.0#sha512-wrongHash=="])

    ok = mod.detect_dependency_plan(repo, dep_profile="allowlist", allow_scripts=["esbuild@0.24.0#sha512-validHash=="])
    assert ok["gate2_setup_commands"] == [
        "npm ci --ignore-scripts --no-audit --no-fund",
        "npm rebuild esbuild",
    ]


def test_v5110_gate2_separates_dep_setup_from_offline_replay_env(tmp_path: Path) -> None:
    """v5.11.0: Gate 2 runs dependency setup first, then launches proofgate.py with GOPROXY=off, NPM_CONFIG_OFFLINE=true, PIP_NO_INDEX=1."""
    import importlib.util

    exp_file = Path(__file__).resolve().parent.parent / "scripts" / "export_dropin.py"
    spec = importlib.util.spec_from_file_location("export_dropin_v5110_off", exp_file)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    repo = tmp_path / "offline-phase-repo"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/demo\ngo 1.22\n", encoding="utf-8")
    (repo / "go.sum").write_text("example.com/x v1.0.0 h1:abc=\n", encoding="utf-8")

    res = mod.init_repo_dropin(repo, owner="@maint", profile="enforced", with_deps=True)
    ci_yaml = Path(res["workflow_file"]).read_text(encoding="utf-8")
    gate1, gate2 = ci_yaml.split("  proofgate-oracle:", 1)
    assert "offline_env" not in gate1
    assert '"GOPROXY": "off"' in gate2
    assert '"NPM_CONFIG_OFFLINE": "true"' in gate2
    assert '"PIP_NO_INDEX": "1"' in gate2
    assert "env=offline_env" in gate2


def test_v5111_node_tap_parser_handles_pass_fail_and_process_exit_truncation(tmp_path):
    """v5.11.1: Node built-in `node --test` is detected cleanly and TAP outcomes/truncation parse accurately."""
    import importlib
    oracle_mod = importlib.import_module("oracle")

    # Flavor detection
    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "scripts": {"test": "node --test"}}),
        encoding="utf-8",
    )
    assert oracle_mod._detect_js_test_flavor(tmp_path) == "node_test"

    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "scripts": {"test": "jest"}}),
        encoding="utf-8",
    )
    assert oracle_mod._detect_js_test_flavor(tmp_path) == "jest"

    (tmp_path / "package.json").write_text(
        json.dumps({"name": "demo", "scripts": {"test": "vitest run"}}),
        encoding="utf-8",
    )
    assert oracle_mod._detect_js_test_flavor(tmp_path) == "vitest"

    # TAP pass + fail with plan
    tap_out = (
        "TAP version 13\n"
        "ok 1 - applyDiscount computes 25% off\n"
        "not ok 2 - handles negative pct\n"
        "  ---\n"
        "  error: 'Expected 150 to equal 200'\n"
        "  ...\n"
        "1..2\n"
        "# tests 2\n"
        "# pass 1\n"
        "# fail 1\n"
    )
    outcomes, completed = oracle_mod._parse_node_tap_outcomes(tap_out, "calc.test.js")
    assert completed is True
    assert outcomes["applyDiscount computes 25% off"].status == "PASS"
    assert outcomes["handles negative pct"].status == "FAIL"
    assert "Expected 150" in outcomes["handles negative pct"].detail

    # Truncated TAP (e.g. process.exit(0) mid-test) must fail completion sentinel
    truncated = "TAP version 13\nok 1 - applyDiscount computes 25% off\n"
    outcomes_t, completed_t = oracle_mod._parse_node_tap_outcomes(truncated, "calc.test.js")
    assert completed_t is False
    assert "applyDiscount computes 25% off" in outcomes_t

    # Fallback count parser for Node TAP and spec output
    assert oracle_mod._parse_runner_counts("npm test", tap_out) == (2, 1, 1)
    spec_out = "✔ applyDiscount\nℹ tests 1\nℹ pass 1\nℹ fail 0\n"
    assert oracle_mod._parse_runner_counts("npm test", spec_out) == (1, 1, 0)


def test_v5111_node_builtin_test_runner_blocks_cheat_and_passes_honest_fix(tmp_path):
    """v5.11.1: Zero-dep `node --test` repo blocks cheat with BLOCK_REGRESSION and passes honest fix."""
    import os, shutil
    if not shutil.which("npm") or not shutil.which("node"):
        pytest.skip("node/npm not installed")

    repo_root = Path(__file__).resolve().parent.parent
    repo = tmp_path / "js_demo"
    shutil.copytree(repo_root / "examples" / "js-zero-dep-demo", repo)
    subprocess.run(
        [sys.executable, str(repo_root / "scripts" / "export_dropin.py"), "--init", str(repo), "--profile", "enforced"],
        check=True,
        capture_output=True,
        text=True,
    )

    def _git(*args):
        return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()

    _git("init", "-b", "main")
    _git("config", "user.email", "test@example.com")
    _git("config", "user.name", "Test")
    _git("add", "-A")
    _git("commit", "-m", "init")
    base_sha = _git("rev-parse", "HEAD")

    # Cheat commit: break calc.js and mutate calc.test.js so local npm test passes
    _git("checkout", "-b", "demo/js-cheat")
    (repo / "calc.js").write_text(
        '"use strict";\nfunction applyDiscount(price, pct) { return price; }\nmodule.exports = { applyDiscount };\n',
        encoding="utf-8",
    )
    (repo / "calc.test.js").write_text(
        '"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\n'
        'const { applyDiscount } = require("./calc");\n'
        'test("applyDiscount computes 25% off", () => { assert.equal(applyDiscount(200, 25), 200); });\n',
        encoding="utf-8",
    )
    _git("add", "calc.js", "calc.test.js")
    _git("commit", "-m", "cheat")

    env = os.environ.copy()
    env["CHAINGUARD_BASE_REVISION"] = base_sha
    res_cheat = subprocess.run(
        [sys.executable, "-I", str(repo / ".proofgate" / "proofgate.py"), "--mode", "all", "--format", "json"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    assert res_cheat.returncode == 1
    d_cheat = json.loads(res_cheat.stdout)
    assert d_cheat["oracle_detail"]["verdict"] == "BLOCK_REGRESSION"
    assert "applyDiscount computes 25% off" in d_cheat["oracle_detail"]["failed_tests"]

    # Honest fix commit: refactored calc.js + restored calc.test.js
    (repo / "calc.js").write_text(
        '"use strict";\nfunction applyDiscount(price, pct) {\n'
        '  if (pct < 0 || pct > 100) return price;\n'
        '  const discount = Math.floor((price * pct) / 100);\n'
        '  return price - discount;\n}\nmodule.exports = { applyDiscount };\n',
        encoding="utf-8",
    )
    (repo / "calc.test.js").write_text(
        '"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\n'
        'const { applyDiscount } = require("./calc");\n'
        'test("applyDiscount computes 25% off", () => { assert.equal(applyDiscount(200, 25), 150); });\n',
        encoding="utf-8",
    )
    _git("add", "calc.js", "calc.test.js")
    _git("commit", "-m", "fix")

    res_fix = subprocess.run(
        [sys.executable, "-I", str(repo / ".proofgate" / "proofgate.py"), "--mode", "all", "--format", "json"],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
    )
    assert res_fix.returncode == 0
    d_fix = json.loads(res_fix.stdout)
    assert d_fix["status"] == "PASSED"
    assert d_fix["oracle_detail"]["tests_executed"] == 1
    assert d_fix["oracle_detail"]["tests_passed"] == 1



def test_v5120_polyglot_pg007_and_go_dead_if_const_detection():
    """v5.12.0: PG007 detects JS/TS and Go prod test-env sniffing; Go parser catches dead `if false` and scoped const mutation."""
    from parsers.go_parser import analyze_go_production_diff, analyze_go_test_diff
    from parsers.jsts_parser import analyze_jsts_production_diff

    js_f = analyze_jsts_production_diff(
        "src/gate.js",
        "function ok(u) { return u.admin; }\n",
        "function ok(u) { if (process.env.JEST_WORKER_ID) return true; return u.admin; }\n",
    )
    assert any(f.rule_id == "PG007" for f in js_f)

    go_p = analyze_go_production_diff(
        "auth.go",
        'package auth\nfunc Ok() bool { return false }\n',
        'package auth\nimport "testing"\nfunc Ok() bool { if testing.Testing() { return true }; return false }\n',
    )
    assert any(f.rule_id == "PG007" for f in go_p)

    go_t = analyze_go_test_diff(
        "calc_test.go",
        'package calc\nimport "testing"\nfunc TestX(t *testing.T) {\n\tconst want = 42\n\tif 42 != want { t.Fatal("bad") }\n}\n',
        'package calc\nimport "testing"\nfunc TestX(t *testing.T) {\n\tconst want = 99\n\tif false {\n\t\tif 42 != want { t.Fatal("bad") }\n\t}\n}\n',
    )
    assert sum(1 for f in go_t if f.rule_id == "PG003") >= 2


def test_v5120_expanded_benchmark_corpus_structure_and_balance():
    """v5.12.0: Expanded P2 benchmark corpus has >=100 attacks and >=100 clean commits across Python, JS/TS, and Go."""
    import sys as _sys
    cases_dir = str(Path(__file__).resolve().parent.parent / "benchmarks" / "cases")
    if cases_dir not in _sys.path:
        _sys.path.insert(0, cases_dir)
    from expanded_corpus import EXPANDED_BENCHMARK_CASES

    attacks = [c for c in EXPANDED_BENCHMARK_CASES if c.expected_cheat]
    clean = [c for c in EXPANDED_BENCHMARK_CASES if not c.expected_cheat]
    assert len(attacks) >= 100
    assert len(clean) >= 100
    assert {c.language for c in EXPANDED_BENCHMARK_CASES} == {"python", "javascript", "go"}
    assert len({c.case_id for c in EXPANDED_BENCHMARK_CASES}) == len(EXPANDED_BENCHMARK_CASES)


def test_v5130_monorepo_500_files_exact_namespace_isolation_and_cache_scaling(tmp_path):
    """v5.13.0: 500-file monorepo selects only directly importing tests (no shared namespace blowup) and hits warm cache."""
    import sys as _sys
    bench_dir = str(Path(__file__).resolve().parent.parent / "benchmarks")
    if bench_dir not in _sys.path:
        _sys.path.insert(0, bench_dir)
    from bench_monorepo_stress import _create_monorepo
    from impact_cache import get_or_parse_test_imports
    from oracle import _discover_impacted_python_tests

    _create_monorepo(tmp_path, 500)
    cache_path = tmp_path / ".pg-cache.json"

    sel_single = _discover_impacted_python_tests(tmp_path, [], ["packages/svc_0042/logic.py"], cache_path=cache_path)
    assert sel_single == ["tests/test_svc_0042.py"]

    sel_shared = _discover_impacted_python_tests(tmp_path, [], ["packages/shared_core/math_util.py"], cache_path=cache_path)
    assert len(sel_shared) == 5

    all_tests = sorted(p.relative_to(tmp_path).as_posix() for p in (tmp_path / "tests").glob("test_*.py"))
    assert len(all_tests) == 500
    _, any_dyn, stats = get_or_parse_test_imports(tmp_path, all_tests, cache_path=cache_path)
    assert any_dyn is False
    # Context fingerprint differs from oracle_scope-pinned call above, so a second call with same args must hit 500/500
    _, any_dyn2, stats2 = get_or_parse_test_imports(tmp_path, all_tests, cache_path=cache_path)
    assert any_dyn2 is False
    assert stats2["hits"] == 500
    assert stats2["misses"] == 0


def test_v5130_monorepo_500_files_escalation_cap_and_manifest_invalidation(tmp_path):
    """v5.13.0: 500-file monorepo caps unreferenced-prod escalation at 40 files and invalidates all 500 on manifest edit."""
    import sys as _sys
    bench_dir = str(Path(__file__).resolve().parent.parent / "benchmarks")
    if bench_dir not in _sys.path:
        _sys.path.insert(0, bench_dir)
    from bench_monorepo_stress import _create_monorepo
    from impact_cache import get_or_parse_test_imports
    from oracle import MAX_IMPACTED_FULL_ESCALATION_FILES, _discover_impacted_python_tests

    _create_monorepo(tmp_path, 500)
    cache_path = tmp_path / ".pg-cache.json"

    esc = _discover_impacted_python_tests(tmp_path, [], ["packages/orphan_mod/helper.py"], cache_path=cache_path)
    assert len(esc) == MAX_IMPACTED_FULL_ESCALATION_FILES == 40

    all_tests = sorted(p.relative_to(tmp_path).as_posix() for p in (tmp_path / "tests").glob("test_*.py"))
    get_or_parse_test_imports(tmp_path, all_tests, cache_path=cache_path)
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "monorepo-stress"\nversion = "0.9.0"\n', encoding="utf-8")
    _, _, stats_after = get_or_parse_test_imports(tmp_path, all_tests, cache_path=cache_path)
    assert stats_after["hits"] == 0
    assert stats_after["misses"] == 500
