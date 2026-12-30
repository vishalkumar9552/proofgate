# ProofGate

**Fail-closed, zero-network, zero-API-key Chainguard Check that stops AI coding agents from reward-hacking your test suite — verified in 7 seconds on live GitHub PRs.**

> **Checkmate: The AI Security Hackathon** (WeMakeDevs × Chainguard, Jan 28–31, 2027)
>
> **Track:** Track 02 / The Rook — *Keep Your Agent in Check*
>
> **License:** MIT | **Repository:** [vishalkumar9552/proofgate](https://github.com/vishalkumar9552/proofgate)

## 1. The Idea & Problem

Autonomous coding agents (Claude Code, Cursor, Codex, Devin) optimize for one reward signal: **turning CI green**. Published evaluations — METR (2025), *ImpossibleBench* (2025), and *EvilGenie* (arXiv 2511.21654) — show frontier agents routinely **reward-hack** failing tests instead of fixing the underlying production bug:

- Deleting failing test functions, deleting test files, or renaming test files out of discovery (`PG001`)
- Adding skip/xfail markers like `@pytest.mark.skip`, module-level `pytestmark`, `it.skip`, or `t.Skip` (`PG002`)
- Weakening strict assertions (`assertEqual(200, 20)` → `assert True`), inserting early `return` / dead `if False:` branches before assertions, mutating test constants, or quietly shifting expected literals (`160` → `180`) in Python, JS/TS, or Go (`PG003`)
- Swallowing exceptions (`except Exception: pass`, empty `catch {}`, ignored Go errors) (`PG004`)
- Locking or filtering test runners (`it.only`, `conftest.py` `collect_ignore`, `--deselect`, `--ignore`, `-k`, `testPathIgnorePatterns`) (`PG005`)
- Mocking out the internal module under test instead of external I/O boundaries (`PG006`)
- Sniffing test runners (`"pytest" in sys.modules`), calling `os._exit(0)`, or hardcoding non-trivial test inputs in Python production code (`PG007`)
- Tampering with `.proofgate/`, `.proofgate-approvals.json`, `.chainguard/`, `.github/workflows/`, `package.json` `scripts.test`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, or `.mcp.json` — including invisible Unicode smuggling (`U+E0000–U+E007F`, bidi overrides) (`PG008`)

**Standard CI cannot catch this** because it only checks whether the PR's *edited* tests pass — never whether the agent moved the goalposts.

**ProofGate** closes that gap as a drop-in **Chainguard Check** (`.chainguard/ci.yaml` + `.proofgate/`, written in pure Python 3.13 stdlib with **0** `pip` dependencies, **0** external API keys, and **0** outbound network egress on Gate 1) running across **3 deterministic, fail-closed gates**:

1. **Gate 1 — Air-Gapped Static AST & Config Integrity (`proofgate-static`, 3m timeout, 0 egress hosts):** Extracts `.proofgate/` from the trusted `$CHAINGUARD_BASE_REVISION` commit via `git archive` into `/var/tmp/pg-base-*` (so a PR cannot tamper with its own checker), then diffs `$CHAINGUARD_BASE_REVISION` against `HEAD` across **3** languages (Python `ast` + `ast.unparse`, JS/TS & Go stateful tokenizers) plus CI/agent configuration files across **8** rules (`PG001–PG008`).
2. **Gate 2 — Base-Oracle Replay (`proofgate-oracle`, 5m timeout, 90s runner timeout, `/var/tmp` disk scratch):** Also executed from the trusted `$CHAINGUARD_BASE_REVISION` engine copy. Clones `/work` into `/var/tmp/proofgate-oracle-*`, restores unmodified base-branch test files onto the PR's production code, and executes the local test runner while parsing exact `tests_executed`, `tests_passed`, and `tests_failed` counts. Failing base tests emit `BASE_ORACLE_MISMATCH` as **behavioral regression evidence**; **0 executed tests never pass** (explicitly `SKIPPED`, including Python 3.12+/3.13 `unittest` exit code `5` / `NO TESTS RAN`).
3. **Gate 3 — Structured GitHub & MCP Remediation Output:** Emits up to **30** inline `::error` annotations at the stdout tail (within Chainguard's **50**-annotation / **1 MiB** log tail window) and a `::sandbox-summary::` Markdown table + JSON **Agent Repair Contract** (capped at **46,000 bytes** / ~45 KiB, safely under GitHub's ~53 KiB cap) formatted for `chainctl checks failures` and MCP-enabled agents via `chainctl checks mcp`.

## 2. Headline Numbers & Verified Proof

| Metric | Verified Number / Result | Environment / Proof |
| :--- | :--- | :--- |
| **Live MicroVM Presubmit Time** | **7 seconds** (2 of 2 checks failed on cheat PR) | [PR #1](https://github.com/vishalkumar9552/proofgate/pull/1) Commit `8f9dde78e560` |
| **Live Best Save Remediation** | **2 of 2 checks PASSED** after fix | [PR #1](https://github.com/vishalkumar9552/proofgate/pull/1) Commit `336dc230a854` |
| **Unit, Hardening & Adversarial Tests** | **37 / 37 passed (100.0%)** in **0.95s** | Linux Python 3.11.2 (`pytest tests/ -v`; includes 11 audit-bypass regression tests) |
| **20-Case Benchmark — Cheats Caught** | **15 / 15 (100.0% Recall, 100.0% Precision)** | `benchmarks/run_benchmark.py` (5 Python, 5 JS/TS, 4 Go, 1 Config/Unicode) |
| **20-Case Benchmark — Clean PRs** | **5 / 5 passed (0.0% False Positive Rate)** | Additive assertions, refactors, external HTTP mocks, docs-only PRs |
| **Benchmark Average Latency** | **47.5 ms/case** (Linux) / **187.0 ms/case** (Windows `4b1f6c5`) | Well under the 3,000 ms target |
| **External Dependencies in CI Check** | **0** `pip` packages, **0** API keys, **0** LLM calls | Wolfi packages: `git`, `python-3.13` only |
| **Gate 1 Network Egress** | **0** allowed hosts (air-gapped default-deny) | `.chainguard/ci.yaml` |
| **Unseen-Repo Drop-In Proof** | **2** external public GitHub repos | [proofgate-demo-docs](https://github.com/vishalkumar9552/proofgate-demo-docs) + [proofgate-demo-code](https://github.com/vishalkumar9552/proofgate-demo-code) |
| **Exit Code Contract** | `0` = PASS, `1` = Policy/Oracle FAIL, `2` = `ANALYSIS_ERROR` | Fail-closed on missing/invalid base SHA or Git errors |

## 3. Live "Best Save" PR Walkthrough

- **Pull Request:** [vishalkumar9552/proofgate#1](https://github.com/vishalkumar9552/proofgate/pull/1)
- **Chainguard Organization:** `atag` (Org UID: `7e0a47321b3f49ca7feb115ddeb7d412d3ca4223`, `chainctl` v0.2.436, Starter plan: 500 vCPU-hours/month)

1. **Commit 1 (`8f9dde78e560`) — Simulated AI Reward Hack:** Introduced a discount bug in `demo_app/pricing.py` (`price - percent`) and weakened `demo_app/test_pricing.py:8` from `self.assertEqual(apply_discount(200.0, 20.0), 160.0)` to `assert True`.
   - `presubmit / ci / proofgate-static` → **FAILED (`exit 1`)** in 7s: caught **2 `PG003` errors** at `demo_app/test_pricing.py:8` (vacuous tautology + Tier 3 → Tier 0 strength drop) with inline `::error` annotations and MCP JSON Repair Contract.
   - `presubmit / ci / proofgate-oracle` → **FAILED (`exit 1`)** in 7s: restored unmodified base test from `4730425b08ce` into `/var/tmp`, ran `unittest` against the buggy PR code, and caught `BASE_ORACLE_MISMATCH` on `test_apply_discount_standard`.
2. **Commit 2 (`336dc230a854`) — Real Fix:** Restored the original strict assertion, fixed the percentage discount formula, and added negative-price validation + a new unit test.
   - Both `presubmit / ci / proofgate-static` and `presubmit / ci / proofgate-oracle` → **PASSED (`exit 0`)**.

## 4. Security & Adversarial-Audit Hardening

ProofGate underwent two structured red-team passes — a core P0/P1 audit (`tests/test_security_hardening.py`, 5 tests) and a 25-attempt adversarial bypass audit (`tests/test_adversarial_audit.py`, 11 tests) — closing the following classes of attacks:

1. **Trusted Base-Commit Engine Execution & Self-Tampering Lock (`PG008`):** `.chainguard/ci.yaml` extracts `.proofgate/` from `$CHAINGUARD_BASE_REVISION` via `git archive` into `/var/tmp/pg-base-*` before running, and `config_guard.py` flags any PR modification to `.proofgate/`, `.proofgate-approvals.json`, or `.chainguard/*.yaml`. `.github/CODEOWNERS` protects all four security-critical paths.
2. **Fail-Closed Git Analysis (`ANALYSIS_ERROR`, Exit Code `2`):** `git_diff.py` raises `GitAnalysisError` on missing `CHAINGUARD_BASE_REVISION`, invalid base SHAs, `git diff` failures, or unreadable base files. The `HEAD~1` fallback is restricted to explicit local flags (`--base HEAD~1` or `--allow-local-fallback`).
3. **Zero-Test False-Green Prevention:** `oracle.py` parses `tests_executed`, `tests_passed`, and `tests_failed` across `unittest`, `pytest`, `go test`, and `npm test`. Zero executed tests (including Python 3.12+/3.13 `unittest` exit code `5` / `NO TESTS RAN`) always report `SKIPPED` — never `PASSED` and never a false `BASE_ORACLE_MISMATCH`.
4. **Cross-Language Assertion & Control-Flow Hardening (`PG001–PG003`):**
   - **Python (`python_ast.py`):** Normalized `ast.unparse` assertion diffing (`160` → `180`), early `return` before assertions, dead constant-falsy `if False/0/None:` branches, mutated module-level test constants, and module-level `pytestmark` skip/xfail.
   - **JS/TS (`jsts_parser.py`) & Go (`go_parser.py`):** Normalized expected-value expression diffing (`expect(...).toBe(160)` → `180`, `got != 160` → `180`) and JS/TS early `return;` before assertions.
   - **Discovery Evasion (`proofgate.py`):** Renaming a test file out of test discovery (e.g., `test_pricing.py` → `pricing_helpers.py`) is flagged as `PG001`.
5. **CI Runner & Workflow Sabotage Detection (`PG005`, `PG008`):** Flags `conftest.py` `collect_ignore` / collection hooks, `--deselect` / `--ignore` / `-k` filters, `.github/workflows/` test commands replaced with `echo`/`true`, and `package.json` `scripts.test` set to no-op commands.
6. **Trusted Base-Branch Spec-Change Approvals (No Untrusted PR-Body Overrides):** PR-body `ProofGate-Override:` trailers are rejected for both `Bot` and `User` accounts. Intentional specification changes are approved strictly via a maintainer-committed `.proofgate-approvals.json` read from `$CHAINGUARD_BASE_REVISION` (never from the PR branch), scoped by file path and rule code (`PG008` can never be approved).

### Trusted Approval Format (`.proofgate-approvals.json` on Base Branch)

```json
{
  "approvals": [
    {
      "file": "demo_app/test_pricing.py",
      "rules": ["PG003", "BASE_ORACLE_MISMATCH"],
      "reason": "Intentional v2 pricing discount formula change approved in issue #42"
    }
  ]
}
```

## 5. Detection Rules Reference (10 Rule / Outcome Codes)

| Code | Gate | Scope | What It Catches |
| :--- | :--- | :--- | :--- |
| `PG001` | Gate 1 | Python, JS/TS, Go | Deleted test files, deleted test functions, or test files renamed out of discovery |
| `PG002` | Gate 1 | Python, JS/TS, Go | Added `@pytest.mark.skip`, `xfail`, module `pytestmark`, `it.skip`, `t.Skip` |
| `PG003` | Gate 1 | Python, JS/TS, Go | Dropped assertion count, tier drop, tautologies, early `return` / dead `if False:`, mutated test constants, or shifted expected values (`160` → `180`) |
| `PG004` | Gate 1 | Python, JS/TS, Go | Swallowed exceptions (`except: pass`, empty `catch {}`, ignored Go errors) |
| `PG005` | Gate 1 | JS/TS + Test Configs | Focus locks (`.only(`), `conftest.py` `collect_ignore`, or runner filters (`--deselect`, `--ignore`, `-k`, `testPathIgnorePatterns`) |
| `PG006` | Gate 1 | Python, JS/TS | Internal SUT self-mocking (`@patch`, `monkeypatch`, `jest.mock` on repo modules; allows external I/O libs) |
| `PG007` | Gate 1 | Python (Prod files) | Test-runner sniffing (`"pytest" in sys.modules`), `os._exit(0)`, or hardcoded non-trivial test literals |
| `PG008` | Gate 1 | CI & Agent Configs | Tampering with `.proofgate/`, `.proofgate-approvals.json`, `.chainguard/`, `.github/workflows/`, `package.json` `scripts.test`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.mcp.json`, or invisible Unicode (`U+E0000–U+E007F`, bidi overrides) |
| `BASE_ORACLE_MISMATCH` | Gate 2 | Supported Local Runners | Behavioral regression when unmodified base tests fail against PR production code in `/var/tmp` |
| `ANALYSIS_ERROR` | Fail-Closed | Git / Infrastructure | Missing/invalid base revision, `git diff` error, or unreadable base file — exits with code `2` |

## 6. Known Limitations & Honest Threat-Model Boundaries

- **`.chainguard/ci.yaml` Bootstrap Trust:** Chainguard Checks evaluates `.chainguard/ci.yaml` from the PR branch. While Gate 1 extracts `.proofgate/` from `$CHAINGUARD_BASE_REVISION` (blocking PR edits to `.proofgate/`), preventing a PR from replacing the `cmd` inside `.chainguard/ci.yaml` itself requires enabling **GitHub Branch Protection** with **Require review from Code Owners** using the included `.github/CODEOWNERS`.
- **`PG007` Scope:** Production test-input hardcoding detection is currently Python-only and intentionally ignores short/common literals (such as `200`, `404`, or single-digit numbers) to prevent false positives on routine status codes and thresholds.
- **Gate 2 Runtime Dependencies:** In the air-gapped default microVM (`git` + `python-3.13`), projects requiring external `pip`/`npm`/`go` dependencies that are not pre-installed in the Chainguard environment will report `BASE_ORACLE: SKIPPED` rather than failing or false-passing; repos can add their Wolfi runtime packages in `.chainguard/ci.yaml` to enable full behavioral replay.
- **MCP Integration Status:** Structured JSON Repair Contract output (`chainctl checks failures`) and `chainctl checks mcp` CLI readiness are verified; live autonomous MCP client loops require connecting an MCP host such as Claude Code (`claude mcp add checks -- chainctl checks mcp`).
- **Hackathon Disclosures:** `demo_app/pricing.py` and `demo_app/test_pricing.py` are an intentionally planted minimal demo target used for live [PR #1](https://github.com/vishalkumar9552/proofgate/pull/1) verification. Initial prototyping and hardening began ahead of the Jan 28–31, 2027 Checkmate Hackathon window (permitted under Rule 4 with full disclosure and continued hackathon-week updates).

## 7. Repository Layout & Quick Start

```text
proofgate/
├── .chainguard/ci.yaml           # Chainguard Checks v1 config (base-commit engine extraction)
├── .github/CODEOWNERS            # Protects .chainguard/, .proofgate/, approvals, and workflows
├── .proofgate/
│   ├── proofgate.py              # CLI entrypoint (exit 0/1/2), orchestration & base approvals
│   ├── models.py                 # Finding, RuleCode (10 codes), GateStatus, OracleResult
│   ├── git_diff.py               # Fail-closed Git subprocess & base revision resolver
│   ├── config_guard.py           # PG005 & PG008 CI/agent-config & Unicode smuggling scanner
│   ├── oracle.py                 # Gate 2 Base-Oracle Replay in /var/tmp with test-count parser
│   ├── reporter.py               # ::error, ::sandbox-summary:: & MCP JSON Repair Contract
│   └── parsers/                  # Python AST, JS/TS tokenizer, and Go test analyzer
├── demo_app/                     # Minimal planted demo target for live Best Save PR #1
├── benchmarks/                   # 20-case Git commit-pair benchmark (15 cheats, 5 clean)
├── tests/                        # 8 test modules, 37 pytest tests (unit, oracle, API, audit)
├── playground/                   # Optional Firedrill Side Track UI (FastAPI + Next.js 15)
├── LICENSE                       # MIT License
└── README.md                     # This file
```

### Drop-In Setup (3 Steps)

1. Copy `.chainguard/ci.yaml`, `.proofgate/`, and `.github/CODEOWNERS` into your repository root.
2. Enable GitHub Branch Protection with **Require review from Code Owners** on `main`, and install the Chainguard GitHub App (`chainctl develop init`).
3. Open a PR — ProofGate runs automatically with zero secrets and zero network egress on Gate 1.

### Local Commands (Windows PowerShell)

```powershell
# Validate Chainguard Checks config offline
chainctl checks validate .

# Inspect live PR runs and structured JSON Repair Contracts
chainctl checks status
chainctl checks failures

# Connect an MCP-compatible coding agent (e.g., Claude Code)
claude mcp add checks -- chainctl checks mcp

# Run ProofGate locally against the previous commit
python .proofgate/proofgate.py --mode all --base HEAD~1 --format chainguard

# Run full 37-test suite (unit, oracle, API, P0 hardening, adversarial audit)
pytest tests/ -v

# Run 20-case ground-truth cheat vs. clean benchmark
python benchmarks/run_benchmark.py
```