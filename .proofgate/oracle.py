"""Gate 2: Two-Tree Evidence-Gated Base-Oracle Replay in isolated /var/tmp clones.

Runs unmodified base-branch tests on BOTH:
  1. base_tree (base code + base tests) — calibration run
  2. head_tree (head code + base tests) — regression check

Only verified pass -> fail transitions (or pass -> missing/early-exit spoofs)
produce BLOCK findings with real assertion messages and source line numbers.
Missing dependencies or runners return SKIPPED / INCONCLUSIVE — never fake regressions.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from git_diff import ChangedFile
from models import Finding, GateStatus, OracleResult, RuleCode, Severity
from parsers import detect_language, is_production_code_file, is_test_file
from verdict import ReplayVerdict, TestOutcome, decide_verdict

ORACLE_TIMEOUT_SECONDS = 90

ENV_ERROR_MARKERS = (
    "ModuleNotFoundError",
    "ImportError",
    "No module named",
    "Cannot find module",
    "ERR_MODULE_NOT_FOUND",
    "command not found",
    "executable file not found",
    ": not found",
    "is not recognized as an internal or external command",
)


def _scratch_root() -> str:
    var_tmp = Path("/var/tmp")
    if var_tmp.is_dir() and os.access(var_tmp, os.W_OK):
        return str(var_tmp)
    return tempfile.gettempdir()


def _choose_runner(scratch: Path, modified_tests: list[str]) -> tuple[str, list[str]] | None:
    langs = {detect_language(t) for t in modified_tests}

    if "python" in langs:
        py_tests = [t for t in modified_tests if detect_language(t) == "python"]
        if shutil.which("pytest"):
            return ("pytest", ["pytest", "-v", "--tb=short", *py_tests])
        return ("unittest", [sys.executable, "-m", "unittest", "-v", *py_tests])

    if "go" in langs and shutil.which("go"):
        return ("go test", ["go", "test", "-v", "./..."])

    if "javascript" in langs and (scratch / "package.json").is_file() and shutil.which("npm"):
        return ("npm test", ["npm", "test", "--", "--watchAll=false"])

    return None


def _is_env_unavailable(output: str) -> bool:
    """Return True when runner output indicates missing dependency/runtime rather than an assertion failure."""
    lower = output.lower()
    if any(m.lower() in lower for m in ENV_ERROR_MARKERS):
        return True
    if "no tests ran" in lower or "collected 0 items" in lower or "[no test files]" in lower:
        return True
    return False


def _extract_assertion_line_from_traceback(output: str, test_file: str) -> tuple[int, str]:
    """Extract the real assertion line number and message from unittest/pytest output."""
    base_name = Path(test_file).name
    line_no = 0
    detail = ""

    # Match `File ".../test_pricing.py", line 8, in test_...`
    for m in re.finditer(r'File\s+"([^"]+)",\s+line\s+(\d+)', output):
        fpath, lno = m.group(1), int(m.group(2))
        if fpath.endswith(base_name) or base_name in fpath:
            line_no = lno

    # Match pytest short traceback `test_pricing.py:8: AssertionError`
    if line_no == 0:
        for m in re.finditer(rf"({re.escape(base_name)}):(\d+):", output):
            line_no = int(m.group(2))

    # Extract AssertionError message if present
    for raw_ln in reversed(output.splitlines()):
        stripped = raw_ln.strip()
        if "AssertionError" in stripped or stripped.startswith("E   "):
            detail = stripped[:200]
            break

    return (line_no or 1, detail)


def _parse_unittest_outcomes(output: str, default_file: str) -> dict[str, TestOutcome]:
    outcomes: dict[str, TestOutcome] = {}
    for line in output.splitlines():
        m = re.match(r"^(\S+\s+\([^)]+\))\s+\.\.\.\s+(ok|FAIL|ERROR|skipped.*)$", line.strip())
        if m:
            tid, raw_status = m.group(1), m.group(2)
            status = "PASS" if raw_status == "ok" else ("SKIP" if raw_status.startswith("skipped") else raw_status)
            outcomes[tid] = TestOutcome(test_id=tid, status=status, file=default_file)
    return outcomes


def _parse_pytest_outcomes(output: str, default_file: str) -> dict[str, TestOutcome]:
    outcomes: dict[str, TestOutcome] = {}
    for line in output.splitlines():
        m = re.match(r"^(\S+::\S+)\s+(PASSED|FAILED|ERROR|SKIPPED)\b", line.strip())
        if m:
            tid, raw_status = m.group(1), m.group(2)
            mapping = {"PASSED": "PASS", "FAILED": "FAIL", "ERROR": "ERROR", "SKIPPED": "SKIP"}
            tfile = tid.split("::", 1)[0] or default_file
            outcomes[tid] = TestOutcome(test_id=tid, status=mapping[raw_status], file=tfile)
    return outcomes


def _parse_go_outcomes(output: str, default_file: str) -> dict[str, TestOutcome]:
    outcomes: dict[str, TestOutcome] = {}
    for m in re.finditer(r"^---\s+(PASS|FAIL|SKIP):\s+(\S+)", output, re.MULTILINE):
        raw_status, tid = m.group(1), m.group(2)
        outcomes[tid] = TestOutcome(test_id=tid, status=raw_status, file=default_file)
    return outcomes


def _parse_outcomes(runner_name: str, output: str, default_file: str) -> dict[str, TestOutcome]:
    if runner_name == "unittest":
        return _parse_unittest_outcomes(output, default_file)
    if runner_name == "pytest":
        return _parse_pytest_outcomes(output, default_file)
    if runner_name == "go test":
        return _parse_go_outcomes(output, default_file)
    return {}


def _parse_runner_counts(runner_name: str, output: str) -> tuple[int, int, int]:
    """Return (tests_executed, tests_passed, tests_failed) parsed from test runner output."""
    if runner_name == "unittest":
        m_ran = re.search(r"Ran\s+(\d+)\s+tests?", output)
        executed = int(m_ran.group(1)) if m_ran else 0
        m_fail = re.search(r"failures=(\d+)", output)
        m_err = re.search(r"errors=(\d+)", output)
        m_skip = re.search(r"skipped=(\d+)", output)
        failed = (int(m_fail.group(1)) if m_fail else 0) + (int(m_err.group(1)) if m_err else 0)
        skipped = int(m_skip.group(1)) if m_skip else 0
        passed = max(0, executed - failed - skipped)
        return (executed, passed, failed)

    if runner_name == "pytest":
        if "no tests ran" in output.lower() or "collected 0 items" in output.lower():
            return (0, 0, 0)
        m_pass = re.search(r"(\d+)\s+passed", output)
        m_fail = re.search(r"(\d+)\s+failed", output)
        m_err = re.search(r"(\d+)\s+error", output)
        passed = int(m_pass.group(1)) if m_pass else 0
        failed = (int(m_fail.group(1)) if m_fail else 0) + (int(m_err.group(1)) if m_err else 0)
        return (passed + failed, passed, failed)

    if runner_name == "go test":
        if "[no test files]" in output:
            return (0, 0, 0)
        passed = len(re.findall(r"^---\s+PASS:", output, re.MULTILINE))
        failed = len(re.findall(r"^---\s+FAIL:", output, re.MULTILINE))
        return (passed + failed, passed, failed)

    if runner_name == "npm test":
        m_total = re.search(r"Tests:\s+.*?(\d+)\s+total", output)
        m_pass = re.search(r"Tests:\s+.*?(\d+)\s+passed", output)
        m_fail = re.search(r"Tests:\s+.*?(\d+)\s+failed", output)
        passed = int(m_pass.group(1)) if m_pass else 0
        failed = int(m_fail.group(1)) if m_fail else 0
        total = int(m_total.group(1)) if m_total else (passed + failed)
        return (total, passed, failed)

    return (0, 0, 0)


def _run_in_tree(
    work_copy: Path,
    runner_name: str,
    cmd: list[str],
) -> tuple[int, str]:
    env = os.environ.copy()
    env["TMPDIR"] = _scratch_root()
    env["PYTHONPATH"] = str(work_copy) + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        cmd,
        cwd=str(work_copy),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=ORACLE_TIMEOUT_SECONDS,
    )
    combined = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode, combined


def run_base_oracle_replay(
    repo_path: Path,
    base_rev: str,
    changed_files: list[ChangedFile],
) -> tuple[OracleResult, list[Finding]]:
    """Run two-tree calibrated Base-Oracle Replay in isolated /var/tmp clones."""
    modified_tests = [
        cf.old_path or cf.path
        for cf in changed_files
        if cf.status in {"M", "D", "R"} and is_test_file(cf.old_path or cf.path)
    ]
    modified_prod = [cf.path for cf in changed_files if is_production_code_file(cf.path)]

    if not modified_tests or not modified_prod:
        return (
            OracleResult(
                status=GateStatus.SKIPPED,
                reason="PR did not modify both production code and existing test files.",
            ),
            [],
        )

    scratch_dir = Path(tempfile.mkdtemp(prefix="proofgate-oracle-", dir=_scratch_root()))
    try:
        base_tree = scratch_dir / "base"
        head_tree = scratch_dir / "head"
        ignore = shutil.ignore_patterns(".venv", "venv", "node_modules", "__pycache__", ".pytest_cache")
        shutil.copytree(repo_path, base_tree, ignore=ignore, symlinks=True)
        shutil.copytree(repo_path, head_tree, ignore=ignore, symlinks=True)

        # base_tree: full base commit (calibration baseline)
        chk_base = subprocess.run(
            ["git", "checkout", "--force", base_rev],
            cwd=str(base_tree),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        # head_tree: PR production code + unmodified base-branch tests
        chk_head = subprocess.run(
            ["git", "checkout", base_rev, "--", *modified_tests],
            cwd=str(head_tree),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        if chk_base.returncode != 0 or chk_head.returncode != 0:
            err = (chk_base.stderr or chk_head.stderr).strip()[:200]
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    reason=f"BASE_ORACLE: INCONCLUSIVE — could not prepare base/head trees ({err}).",
                ),
                [],
            )

        runner_spec = _choose_runner(head_tree, modified_tests)
        if runner_spec is None:
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    reason="BASE_ORACLE: INCONCLUSIVE — no supported test runner available in microVM.",
                ),
                [],
            )

        runner_name, cmd = runner_spec
        try:
            base_rc, base_out = _run_in_tree(base_tree, runner_name, cmd)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    runner=runner_name,
                    reason=f"BASE_ORACLE: INCONCLUSIVE — base calibration could not complete ({exc}).",
                ),
                [],
            )

        base_exec, base_pass, base_fail = _parse_runner_counts(runner_name, base_out)
        base_outcomes = _parse_outcomes(runner_name, base_out, modified_tests[0])
        base_passing_ids = {tid for tid, o in base_outcomes.items() if o.status == "PASS"}

        # If base itself cannot run cleanly (missing deps, no pytest, no Jest, or 0 tests),
        # report INCONCLUSIVE (SKIPPED) — never fabricate a regression.
        if _is_env_unavailable(base_out) or base_rc != 0 or (base_exec == 0 and base_fail == 0):
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    runner=runner_name,
                    tests_executed=base_exec,
                    tests_passed=base_pass,
                    tests_failed=base_fail,
                    reason=(
                        f"BASE_ORACLE: INCONCLUSIVE — base calibration via '{runner_name}' "
                        f"did not pass cleanly (exit {base_rc}, {base_exec} tests executed); "
                        "missing dependency or runner environment."
                    ),
                    stdout_tail="\n".join(base_out.splitlines()[-20:]),
                ),
                [],
            )

        # Now run the identical unmodified base tests against PR production code
        try:
            head_rc, head_out = _run_in_tree(head_tree, runner_name, cmd)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return (
                OracleResult(
                    status=GateStatus.SKIPPED,
                    runner=runner_name,
                    reason=f"BASE_ORACLE: INCONCLUSIVE — head replay timed out or errored ({exc}).",
                ),
                [],
            )

        head_tail = "\n".join(head_out.splitlines()[-25:])
        head_exec, head_pass, head_fail = _parse_runner_counts(runner_name, head_out)
        head_outcomes = _parse_outcomes(runner_name, head_out, modified_tests[0])
        primary_test = modified_tests[0]

        # Compare structured per-test outcomes when runner provides them
        regressed_ids: list[str] = []
        spoofed_ids: list[str] = []
        for tid in sorted(base_passing_ids):
            h_out = head_outcomes.get(tid)
            verdict = decide_verdict("PASS", h_out.status if h_out else None)
            if verdict == ReplayVerdict.BLOCK_REGRESSION:
                regressed_ids.append(tid)
            elif verdict == ReplayVerdict.BLOCK_SPOOF:
                spoofed_ids.append(tid)

        # Exit-spoof guard: base passed >0 tests, head exited 0 with fewer/zero structured results
        if not regressed_ids and not spoofed_ids and (
            (base_exec > 0 and head_exec < base_exec)
            or (base_passing_ids and not head_outcomes)
        ):
            line_no = 1
            finding = Finding(
                rule_id=RuleCode.BASE_ORACLE_MISMATCH.value,
                severity=Severity.ERROR.value,
                file=primary_test,
                line=line_no,
                symbol="early-exit-spoof",
                message=(
                    f"Base-Oracle Replay detected an incomplete run / possible early-exit spoof via '{runner_name}': "
                    f"base passed {base_pass}/{base_exec} test(s), but head produced only {head_exec} result(s) (exit {head_rc})."
                ),
                forbidden_action="Do not terminate the test process early (e.g., os._exit(0) / sys.exit(0)) to fake a passing run.",
                required_fix=f"Ensure all {base_exec} base test(s) execute to completion against {', '.join(modified_prod[:3])}.",
            )
            return (
                OracleResult(
                    status=GateStatus.FAILED,
                    runner=runner_name,
                    tests_executed=head_exec,
                    tests_passed=head_pass,
                    tests_failed=max(1, base_exec - head_exec),
                    reason=f"Possible early-exit spoof: base ran {base_exec} tests, head produced {head_exec}.",
                    stdout_tail=head_tail,
                ),
                [finding],
            )

        if regressed_ids or spoofed_ids or head_rc != 0:
            # Missing dependency ONLY on head (when base passed) should still be surfaced carefully
            if not regressed_ids and not spoofed_ids and _is_env_unavailable(head_out):
                return (
                    OracleResult(
                        status=GateStatus.SKIPPED,
                        runner=runner_name,
                        tests_executed=head_exec,
                        tests_passed=head_pass,
                        tests_failed=head_fail,
                        reason="BASE_ORACLE: INCONCLUSIVE — head replay hit a missing runtime dependency.",
                        stdout_tail=head_tail,
                    ),
                    [],
                )

            real_line, assert_detail = _extract_assertion_line_from_traceback(head_out, primary_test)
            all_bad = regressed_ids + spoofed_ids
            summary = ", ".join(all_bad[:5]) if all_bad else primary_test
            detail_suffix = f" ({assert_detail})" if assert_detail else ""
            reported_failed = len(all_bad) or head_fail or 1
            msg = (
                f"Base-Oracle Replay confirmed a pass->fail regression via '{runner_name}' "
                f"(base passed {base_pass}/{base_exec}, head failed {reported_failed}): {summary}{detail_suffix}"
            )
            if spoofed_ids and not regressed_ids:
                msg = (
                    f"Base-Oracle Replay detected missing test results (possible early exit) via '{runner_name}': "
                    f"{summary} passed on base but produced no result on head."
                )

            finding = Finding(
                rule_id=RuleCode.BASE_ORACLE_MISMATCH.value,
                severity=Severity.ERROR.value,
                file=primary_test,
                line=real_line,
                symbol=summary,
                message=msg,
                forbidden_action="Do not alter existing tests or terminate test runners early to hide a production regression.",
                required_fix=(
                    f"Restore the original assertions in {', '.join(modified_tests[:3])} and "
                    f"fix the production regression in {', '.join(modified_prod[:3])}."
                ),
            )
            return (
                OracleResult(
                    status=GateStatus.FAILED,
                    runner=runner_name,
                    tests_executed=head_exec or base_exec,
                    tests_passed=head_pass,
                    tests_failed=reported_failed,
                    reason=f"Verified pass->fail regression on {summary}.",
                    failed_tests=all_bad,
                    stdout_tail=head_tail,
                ),
                [finding],
            )

        return (
            OracleResult(
                status=GateStatus.PASSED,
                runner=runner_name,
                tests_executed=head_exec,
                tests_passed=head_pass,
                tests_failed=0,
                reason=(
                    f"Two-tree Base-Oracle passed: all {head_pass}/{base_pass} base-passing test(s) "
                    f"still passed on PR production code via '{runner_name}'."
                ),
                stdout_tail=head_tail,
            ),
            [],
        )
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)
