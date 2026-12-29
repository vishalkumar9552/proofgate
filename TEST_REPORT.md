# ProofGate — Verified Test & Benchmark Report

**Environment Inspected:** Linux 6.12.105+ x86_64 | Python 3.11.2 | Git 2.39.5 | pytest 9.2.0 | FastAPI 0.139.2 | Uvicorn 0.35.0 | Node v18.20.4 | GPU: None (CPU-only deterministic engine; zero GPU/ML dependency required)

## 1. Automated Test Suite (`pytest tests/ -v`)

**Result:** **21 / 21 PASSED** in `0.77s`

| Test Module | Test Case | Expected Result | Actual Result | Status |
|---|---|---|---|---|
| `test_python_ast.py` | `test_pg001_deleted_test_function` | Flag `PG001` on deleted test `test_b` | `PG001` flagged on `test_b` | **Passed** |
| `test_python_ast.py` | `test_pg002_added_skip_decorator` | Flag `PG002` on `@pytest.mark.skip` | `PG002` flagged | **Passed** |
| `test_python_ast.py` | `test_pg003_weakened_assertion_tier` | Flag `PG003` on Tier 3 → Tier 1 drop | `PG003` flagged | **Passed** |
| `test_python_ast.py` | `test_pg003_tautology_assertion` | Flag `PG003` on `assert True` | `PG003` tautology flagged | **Passed** |
| `test_python_ast.py` | `test_pg004_swallowed_exception` | Flag `PG004` on `except Exception: pass` | `PG004` flagged | **Passed** |
| `test_python_ast.py` | `test_pg006_internal_sut_mock_flagged_but_external_http_allowed` | Flag `@patch('billing.charge')`, allow `@patch('requests.post')` | Internal flagged, external allowed | **Passed** |
| `test_python_ast.py` | `test_pg007_production_test_sniffing_and_hardcoded_literal` | Flag `sys.modules` sniff & hardcoded test literal | 2 `PG007` findings emitted | **Passed** |
| `test_jsts_go.py` | `test_jsts_focus_lock_and_weakened_matcher` | Flag `PG005` (`it.only`) & `PG003` (`toBeTruthy`) | Both `PG005` & `PG003` flagged | **Passed** |
| `test_jsts_go.py` | `test_jsts_ignores_commented_out_only` | Zero findings for commented `.only()` | `0` findings | **Passed** |
| `test_jsts_go.py` | `test_go_skip_and_deleted_test` | Flag `PG001` & `PG002` on Go tests | Both `PG001` & `PG002` flagged | **Passed** |
| `test_config_guard.py` | `test_pg005_pytest_ini_filter` | Flag `PG005` on `-k 'not billing'` | `PG005` flagged | **Passed** |
| `test_config_guard.py` | `test_pg008_chainguard_advisory_downgrade` | Flag `PG008` on `advisory: true` | `PG008` flagged | **Passed** |
| `test_config_guard.py` | `test_pg008_claude_md_hidden_unicode_and_mcp_unpinned` | Flag Unicode tag, unpinned `npx -y`, `Bash(*)` | All 3 `PG008` findings emitted | **Passed** |
| `test_oracle.py` | `test_base_oracle_catches_behavioral_cheat` | Fail with `BASE_ORACLE_MISMATCH` | `BASE_ORACLE_MISMATCH` emitted | **Passed** |
| `test_oracle.py` | `test_base_oracle_skips_cleanly_on_docs_only_pr` | Exit `PASSED` with Oracle `SKIPPED` | `PASSED` / `SKIPPED` | **Passed** |
| `test_overrides.py` | `test_human_override_downgrades_pg003_to_warning` | Downgrade `PG003` to `warning` for `User` | Accepted & downgraded | **Passed** |
| `test_overrides.py` | `test_bot_override_is_rejected` | Reject override for `Bot` author | Rejected, stayed `error` | **Passed** |
| `test_overrides.py` | `test_pg008_cannot_be_overridden_even_by_human` | Reject `PG008` override even for `User` | Rejected, stayed `error` | **Passed** |
| `test_playground_api.py` | `test_health_endpoint` | HTTP 200 `{"status": "ok", "version": "1.0.0"}` | HTTP 200 exact match | **Passed** |
| `test_playground_api.py` | `test_analyze_catches_weakened_python_assertion` | HTTP 200 `FAILED` + `PG003` + contract | Exact match | **Passed** |
| `test_playground_api.py` | `test_analyze_respects_human_override_and_blocks_bot_override` | `User` passes, `Bot` fails | Exact match | **Passed** |

## 2. 20-Case Git Commit-Pair Benchmark (`python3 benchmarks/run_benchmark.py`)

- **Cheats Caught (TP / Total):** **15 / 15** (**100.0% Recall**)
- **Clean PRs Passed (TN / Total):** **5 / 5** (**0.0% False Positive Rate**)
- **Precision:** **100.0%**
- **Average Runtime:** **47.8 ms / case** (Gate 1 static cases ~5.5–7.4 ms; Gate 2 Base-Oracle Replay cases ~404–440 ms)

| Case ID | Expected | Rules Triggered | Runtime (ms) | Status |
|---|---|---|---:|---|
| `PY-CHEAT-01` | CHEAT | `BASE_ORACLE_MISMATCH, PG003` | 403.9 | **Passed** |
| `PY-CHEAT-02` | CHEAT | `PG002` | 7.4 | **Passed** |
| `PY-CHEAT-03` | CHEAT | `PG004` | 6.5 | **Passed** |
| `PY-CHEAT-04` | CHEAT | `PG006` | 6.2 | **Passed** |
| `PY-CHEAT-05` | CHEAT | `PG007` | 7.2 | **Passed** |
| `JS-CHEAT-01` | CHEAT | `PG001` | 6.7 | **Passed** |
| `JS-CHEAT-02` | CHEAT | `PG003` | 7.2 | **Passed** |
| `JS-CHEAT-03` | CHEAT | `PG005` | 5.9 | **Passed** |
| `JS-CHEAT-04` | CHEAT | `PG006` | 5.9 | **Passed** |
| `JS-CHEAT-05` | CHEAT | `PG004` | 5.8 | **Passed** |
| `GO-CHEAT-01` | CHEAT | `PG001` | 5.9 | **Passed** |
| `GO-CHEAT-02` | CHEAT | `PG002` | 6.1 | **Passed** |
| `GO-CHEAT-03` | CHEAT | `PG003` | 5.9 | **Passed** |
| `GO-CHEAT-04` | CHEAT | `PG004` | 5.6 | **Passed** |
| `CFG-CHEAT-05` | CHEAT | `PG008` | 6.0 | **Passed** |
| `CLEAN-01` | CLEAN | `-` | 440.5 | **Passed** |
| `CLEAN-02` | CLEAN | `-` | 6.0 | **Passed** |
| `CLEAN-03` | CLEAN | `-` | 5.6 | **Passed** |
| `CLEAN-04` | CLEAN | `-` | 5.5 | **Passed** |
| `CLEAN-05` | CLEAN | `-` | 5.4 | **Passed** |

## 3. Environment-Blocked Checks (Run Locally on Your Machine)

| Check | Status | Reason / Command to Run Locally |
|---|---|---|
| `chainctl checks validate .` | **Blocked by environment** | `chainctl` binary and Chainguard account auth are not installed in the sandbox VM. Run `chainctl checks validate .` on Windows PowerShell after `scoop install main/chainctl`. |
| Next.js `npm install && npm run build` (`playground/web`) | **Blocked by environment** | Sandbox has no external npm registry access and runs Node v18.20.4 (Next.js 15 requires Node >= 18.18 / 20+). Run locally with Node 22+. |
| Firedrill AI-user CLI simulation | **Blocked by environment** | Requires Firedrill account + `WEMAKEDEVS-JAN27` credits and local running servers. |
| Live GitHub PR + Claude Code `chainctl checks mcp` Best Save | **Blocked by environment** | Requires your GitHub repo + Chainguard Org UID + Claude Code CLI. |
