#!/usr/bin/env python3
"""One-command reproducible evidence bundle generator for ProofGate.

Writes:
  <out-dir>/commit-sha.txt
  <out-dir>/environment.json
  <out-dir>/test-results.json
  <out-dir>/synthetic-benchmark.json
  <out-dir>/oss-history-results.json
  <out-dir>/summary.md
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _cmd_out(cmd: list[str], cwd: Path = ROOT) -> tuple[int, str]:
    try:
        proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=False)
        return proc.returncode, (proc.stdout + proc.stderr).strip()
    except OSError as exc:
        return 127, str(exc)


def _load_module(name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(name, file_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def generate_evidence_bundle(
    out_dir: Path,
    oss_commits: int = 50,
    skip_oss: bool = False,
    skip_pytest: bool = False,
    cache_dir: Path | None = None,
) -> dict[str, object]:
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. commit-sha.txt
    rc_sha, sha = _cmd_out(["git", "rev-parse", "HEAD"])
    _, dirty = _cmd_out(["git", "status", "--porcelain"])
    commit_sha = sha if rc_sha == 0 else "non-git-snapshot"
    (out_dir / "commit-sha.txt").write_text(
        f"{commit_sha}\ndirty={bool(dirty)}\n", encoding="utf-8"
    )

    # 2. environment.json
    _, pytest_ver = _cmd_out([sys.executable, "-m", "pytest", "--version"])
    _, chainctl_ver = _cmd_out(["chainctl", "version"])
    env_info = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "commit_sha": commit_sha,
        "dirty_worktree": bool(dirty),
        "os": platform.platform(),
        "python_version": platform.python_version(),
        "pytest_version": pytest_ver.splitlines()[0] if pytest_ver else "unknown",
        "chainctl_version": chainctl_ver.splitlines()[0] if chainctl_ver else "not_installed",
    }
    (out_dir / "environment.json").write_text(json.dumps(env_info, indent=2) + "\n", encoding="utf-8")

    # 3. test-results.json
    if skip_pytest:
        test_res = {"skipped": True, "exit_code": 0, "summary_line": "skipped by --skip-pytest", "duration_sec": 0.0}
    else:
        t0 = time.perf_counter()
        rc_t, out_t = _cmd_out([sys.executable, "-m", "pytest", "tests/", "-q"])
        dur_t = round(time.perf_counter() - t0, 2)
        summary_line = next((ln for ln in reversed(out_t.splitlines()) if "passed" in ln or "failed" in ln), out_t[-200:])
        test_res = {
            "skipped": False,
            "commit_sha": commit_sha,
            "exit_code": rc_t,
            "summary_line": summary_line,
            "duration_sec": dur_t,
        }
    (out_dir / "test-results.json").write_text(json.dumps(test_res, indent=2) + "\n", encoding="utf-8")

    # 4. synthetic-benchmark.json (separating static integrity vs behavioral oracle)
    t0 = time.perf_counter()
    rc_b, out_b = _cmd_out([sys.executable, str(ROOT / "benchmarks" / "run_benchmark.py")])
    dur_b = round(time.perf_counter() - t0, 2)
    static_blocks = 0
    oracle_blocks = 0
    for ln in out_b.splitlines():
        if "CHEAT" in ln and "PASS" in ln:
            if "BASE_ORACLE_MISMATCH" in ln:
                oracle_blocks += 1
            else:
                static_blocks += 1
    synth_res = {
        "commit_sha": commit_sha,
        "exit_code": rc_b,
        "duration_sec": dur_b,
        "behavioral_oracle_regressions": oracle_blocks,
        "static_integrity_detections": static_blocks,
        "raw_output": out_b,
    }
    (out_dir / "synthetic-benchmark.json").write_text(json.dumps(synth_res, indent=2) + "\n", encoding="utf-8")

    # 5. oss-history-results.json
    t0 = time.perf_counter()
    rc_r, out_r = _cmd_out([sys.executable, str(ROOT / "benchmarks" / "replay_history.py")])
    oss_data: dict[str, object] = {
        "commit_sha": commit_sha,
        "builtin_strict_vs_evidence_exit_code": rc_r,
        "builtin_output": out_r,
        "oss_all_skipped": skip_oss,
        "oss_commits_per_repo": oss_commits,
    }
    rc_oss = 0
    if not skip_oss:
        cmd_oss = [
            sys.executable,
            str(ROOT / "benchmarks" / "replay_history.py"),
            "--oss-all",
            "--commits",
            str(oss_commits),
            "--explain-blocks",
        ]
        if cache_dir:
            cmd_oss.extend(["--cache-dir", str(cache_dir)])
        rc_oss, out_oss = _cmd_out(cmd_oss)
        oss_data["oss_all_exit_code"] = rc_oss
        oss_data["oss_all_output"] = out_oss
    oss_data["duration_sec"] = round(time.perf_counter() - t0, 2)
    (out_dir / "oss-history-results.json").write_text(json.dumps(oss_data, indent=2) + "\n", encoding="utf-8")

    # 6. summary.md — report explicit PASSED / FAILED / SKIPPED status for every stage
    def _stage_status(rc: int, skipped: bool = False) -> str:
        if skipped:
            return "SKIPPED"
        return "PASSED" if rc == 0 else f"FAILED (exit code {rc})"

    summary_md = (
        f"# ProofGate Reproducible Evidence Bundle\n\n"
        f"- **Commit SHA:** `{commit_sha}` (dirty={bool(dirty)})\n"
        f"- **Environment:** {env_info['os']} | Python {env_info['python_version']}\n"
        f"- **Test Suite:** {_stage_status(int(test_res['exit_code']), bool(test_res['skipped']))} — `{test_res['summary_line']}`\n"
        f"- **Synthetic Benchmark:** {_stage_status(rc_b)} ({oracle_blocks} behavioral oracle regressions, {static_blocks} static integrity detections)\n"
        f"- **Built-In Strict vs. Evidence Replay:** {_stage_status(rc_r)}\n"
        f"- **OSS History Benchmark:** {_stage_status(rc_oss, skip_oss)}{'' if skip_oss else f' ({oss_commits} commits/repo)'}\n"
    )
    (out_dir / "summary.md").write_text(summary_md, encoding="utf-8")
    all_ok = (
        int(test_res["exit_code"]) == 0
        and rc_b == 0
        and rc_r == 0
        and (skip_oss or rc_oss == 0)
    )
    return {
        "out_dir": str(out_dir),
        "commit_sha": commit_sha,
        "test_suite_exit": int(test_res["exit_code"]),
        "synthetic_benchmark_exit": rc_b,
        "builtin_replay_exit": rc_r,
        "oss_history_exit": 0 if skip_oss else rc_oss,
        "test_exit_code": int(test_res["exit_code"]),
        "synth_exit_code": rc_b,
        "all_passed": all_ok,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate a reproducible ProofGate benchmark & test evidence bundle.")
    parser.add_argument("--out-dir", default="artifacts/evidence-bundle", help="Output directory for evidence artifacts.")
    parser.add_argument("--oss-commits", type=int, default=50, help="Commits per OSS repo for --oss-all.")
    parser.add_argument("--cache-dir", default=None, help="Optional cache directory for OSS repo clones.")
    parser.add_argument("--skip-oss", action="store_true", help="Skip cloning external OSS repos (run local suites only).")
    parser.add_argument("--skip-pytest", action="store_true", help="Skip invoking pytest subprocess (useful when called inside pytest).")
    args = parser.parse_args(argv)
    res = generate_evidence_bundle(
        out_dir=Path(args.out_dir).resolve(),
        oss_commits=args.oss_commits,
        skip_oss=args.skip_oss,
        skip_pytest=args.skip_pytest,
        cache_dir=Path(args.cache_dir).resolve() if args.cache_dir else None,
    )
    print(f"Evidence bundle written to: {res['out_dir']} (commit {res['commit_sha']})")
    return 0 if res["all_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
