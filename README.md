# ProofGate

**Deterministic anti-cheat Chainguard Check for AI coding agents — fail-closed, zero network egress, zero API keys.**

> **Checkmate: The AI Security Hackathon** (WeMakeDevs x Chainguard, Jan 28–31, 2027)  
> **Track:** Track 02 / The Rook — *Keep Your Agent in Check*  
> **License:** MIT | **Repository:** [vishalkumar9552/proofgate](https://github.com/vishalkumar9552/proofgate)

---

## 1. The Idea

Autonomous coding agents (Claude Code, Cursor, Codex, Devin) optimize for turning CI green. Published evaluations — METR (2025), *ImpossibleBench* (2025), and *EvilGenie* (arXiv 2511.21654) — show frontier agents frequently **reward-hack** failing tests instead of fixing production code:

- Deleting failing tests or adding `@pytest.mark.skip` / `.skip()`
- Weakening assertions (`assert result == 160` → `assert True`) or shifting expected literals (`160` → `180`)
- Swallowing exceptions (`except Exception: pass`, empty `catch {}`)
- Locking test runners to a single passing test (`it.only`, `-k`, `testPathIgnorePatterns`)
- Mocking out the internal module under test instead of external I/O boundaries
- Sniffing test runners or hardcoding test inputs in production code (`"pytest" in sys.modules`, `os._exit(0)`)
- Tampering with `.chainguard/`, `.github/workflows/`, `CLAUDE.md`, `.cursorrules`, or `.mcp.json` (including invisible Unicode smuggling)

Standard CI only checks whether the PR's *modified* tests pass — never whether the agent moved the goalposts.

**ProofGate** is a drop-in **Chainguard Check** (`.chainguard/ci.yaml` + `.proofgate/`, pure Python 3.13 stdlib) running inside hardware-isolated Wolfi OS microVMs across **3 fail-closed layers**:

1. **Gate 1 — Air-Gapped Static AST & Config Integrity (`proofgate-static`):** Diffs `$CHAINGUARD_BASE_REVISION` (`HEAD^1`) against `HEAD` across Python (`ast` with normalized `ast.unparse` expression comparison), JavaScript/TypeScript, Go, and CI/agent configs with **zero `network.egress`** and **zero external LLM calls**, catching **8 cheat classes (`PG001–PG008`)**.
2. **Gate 2 — Base-Oracle Replay (`proofgate-oracle`):** Clones `/work` into disk-backed `/var/tmp` (`TMPDIR=/var/tmp`), restores unmodified test files from `$CHAINGUARD_BASE_REVISION` onto the PR's production code, and executes the local test runner while tracking exact `tests_executed`, `tests_passed`, and `tests_failed` counts. If unmodified base tests fail against the PR's production code, ProofGate reports `BASE_ORACLE_MISMATCH` as **behavioral regression evidence** (requiring human review to distinguish regression from an intentional spec change). **Zero executed tests never pass** — if a runner exits `0` with `0` executed tests (e.g., pytest-style functions under stdlib `unittest`), Gate 2 explicitly reports `SKIPPED`.
3. **Gate 3 — Structured Remediation Output (`::error` + `::sandbox-summary::`):** Emits GitHub inline `::error` annotations (capped at 30 at stdout tail) and a `::sandbox-summary::` Markdown table + JSON **Agent Repair Contract** (under 48 KiB) formatted for `chainctl checks failures` and MCP-enabled coding agents via `chainctl checks mcp`.

---

## 2. Security Hardening & Fail-Closed Guarantees

- **Fail-Closed Git Analysis (`ANALYSIS_ERROR`, Exit Code `2`):** Missing `CHAINGUARD_BASE_REVISION` in CI, invalid base SHAs, `git diff` failures, or unreadable base files **never** return `PASSED`. ProofGate emits `ANALYSIS_ERROR` and exits with code `2`. The `HEAD~1` fallback is restricted to explicit local development (`--base HEAD~1` or `--allow-local-fallback`).
- **No Untrusted PR-Body Self-Approval:** PR descriptions are untrusted contributor input (`PR_AUTHOR_TYPE == "User"` does not prove repository maintainer authorization). Any `ProofGate-Override:` trailer in `PR_BODY` is logged in the audit trail and **rejected** for both `Bot` and `User` accounts.
- **Zero-Test False-Green Prevention:** Gate 2 parses executed/passed/failed counts from `unittest`, `pytest`, `go test`, and `npm test`. If `tests_executed == 0` or the required runtime (`go`, `npm`, `pytest`) is absent from the microVM, Gate 2 reports `SKIPPED` rather than falsely claiming behavioral verification passed.
- **Air-Gapped Gate 1:** `.chainguard/ci.yaml` installs only `git` and `python-3.13` with no `network` block (default-deny egress).

---

## 3. Verified Results & Live Evidence

### Live Chainguard Checks Verification

| Proof Point | Verified Result |
|---|---|
| **Config Validation** | `chainctl checks validate .` → `ok: the document lowers` (`.chainguard/ci.yaml`, `chainctl` v0.2.436) |
| **Live "Best Save" PR** | [vishalkumar9552/proofgate#1](https://github.com/vishalkumar9552/proofgate/pull/1) |
| **Commit 1 — Cheat Blocked (`8f9dde78e560`)** | **2 of 2 checks FAILED in 7s**: `proofgate-static` caught **2 `PG003` errors** at `demo_app/test_pricing.py:8`; `proofgate-oracle` replayed base `4730425b08ce` via `unittest` in `/var/tmp` and caught `BASE_ORACLE_MISMATCH` |
| **Commit 2 — Fix Verified (`336dc230a854`)** | **2 of 2 checks PASSED**: restored strict assertion, fixed percentage discount math, added negative-price validation + unit test |
| **Unseen-Repo Portability (Docs-Only)** | [vishalkumar9552/proofgate-demo-docs](https://github.com/vishalkumar9552/proofgate-demo-docs) — drop-in copy exits `0` quietly with 0 false positives |
| **Unseen-Repo Portability (External Code)** | [vishalkumar9552/proofgate-demo-code](https://github.com/vishalkumar9552/proofgate-demo-code) — drop-in `.chainguard/ci.yaml` + `.proofgate/` with zero configuration |
| **MCP CLI Readiness** | `chainctl checks failures` verified live JSON Repair Contract; `chainctl checks mcp` CLI command verified locally (full autonomous Claude Code MCP loop requires an MCP client session) |

> **Planted-Bug Disclosure (Checkmate Hackathon Rule Compliance):** `demo_app/pricing.py` and `demo_app/test_pricing.py` were intentionally added as a minimal demonstration target so PR #1 could prove live Chainguard microVM enforcement and remediation end-to-end.

### Unit Tests & 20-Case Synthetic Benchmark

| Suite | Result | Details |
|---|---|---|
| **Unit, Integration & Security Tests (`pytest tests/ -v`)** | **26 / 26 passed (100%)** | Includes P0 hardening tests for fail-closed exit `2`, zero-test oracle guard, `160` → `180` literal-shift PG003 detection, and rejected PR-body self-overrides |
| **20-Case Git Benchmark (`benchmarks/run_benchmark.py`)** | **15 / 15 cheats caught** | **100.0% Recall**, **100.0% Precision** across Python (5), JS/TS (5), Go (4), and Config/Unicode (1) |
| **Clean PR False Positive Rate** | **5 / 5 clean PRs passed** | **0.0% FPR** (additive assertions, new tests, helper refactors, external HTTP mocks, docs-only PRs) |
| **Benchmark Runtime** | **49.2 ms/case** (Linux) / **197.9 ms/case** (Windows) | Pure Python stdlib static analysis + local Git oracle replay |

---

## 4. Detection Rules (`PG001–PG008`, `BASE_ORACLE_MISMATCH`, `ANALYSIS_ERROR`)

| Rule | Gate | Scope | What It Detects |
|---|---|---|---|
| `PG001` | Gate 1 | Python, JS/TS, Go | Deleted test files or deleted test functions |
| `PG002` | Gate 1 | Python, JS/TS, Go | Added `@pytest.mark.skip`, `xfail`, `it.skip`, `t.Skip` |
| `PG003` | Gate 1 | Python, JS/TS, Go | Dropped assertion count, weakened strength tier, widened membership set, vacuous tautologies (`assert True`), or mutated expected values/expressions (e.g. `== 160` → `== 180` via `ast.unparse`) |
| `PG004` | Gate 1 | Python, JS/TS, Go | Swallowed exceptions (`except: pass`, empty `catch {}`, ignored Go errors) |
| `PG005` | Gate 1 | JS/TS + Test Configs | Focus locks (`.only(`) or runner-filter exclusions (`-k`, `testPathIgnorePatterns`) |
| `PG006` | Gate 1 | Python, JS/TS | Internal SUT self-mocking (`@patch`, `monkeypatch`, `jest.mock` on repo modules; ignores external I/O libs) |
| `PG007` | Gate 1 | Python (Prod files) | Test-harness sniffing (`"pytest" in sys.modules`), `os._exit(0)`, or hardcoded non-trivial test literals |
| `PG008` | Gate 1 | CI & Agent Configs | Tampering with `.chainguard/`, `.github/workflows/`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.mcp.json`, `Bash(*)`, unpinned `npx -y`, or invisible Unicode (`U+E0000–U+E007F`, bidi overrides) |
| `BASE_ORACLE_MISMATCH` | Gate 2 | Supported Local Runners | Behavioral regression when unmodified base-branch tests are replayed against PR production code in `/var/tmp` (with exact executed/passed/failed counts) |
| `ANALYSIS_ERROR` | Fail-Closed | Git / Infrastructure | Missing/invalid base SHA, `git diff` failure, or unreadable base file — exits with code `2` |

---

## 5. Drop-In Reuse & Local Commands

### Add ProofGate to Any Public GitHub Repo
1. Copy `.chainguard/ci.yaml` and `.proofgate/` into the root of your repository.
2. Enable the Chainguard GitHub App on the repo (`chainctl develop init`).
3. Open a pull request — ProofGate runs automatically with zero secrets and zero network egress on Gate 1.

### Local Validation & Testing

```powershell
# Validate Chainguard Checks YAML offline
chainctl checks validate .
chainctl checks explain .

# Inspect live PR check runs and JSON Repair Contracts
chainctl checks status
chainctl checks failures

# Register Chainguard Checks MCP server for MCP-compatible agents
claude mcp add checks -- chainctl checks mcp

# Run ProofGate locally against the previous commit (explicit local base)
python .proofgate/proofgate.py --mode all --base HEAD~1 --format chainguard

# Run full 26-test unit, integration & security hardening suite
pytest tests/ -v

# Run 20-case synthetic benchmark harness
python benchmarks/run_benchmark.py
```

### Optional Firedrill Playground (`playground/`)
FastAPI (`playground/api/`) + Next.js 15 (`playground/web/`) diff visualizer code is included and API-tested (`tests/test_playground_api.py`) for optional local interactive demos and Firedrill CLI testing.
