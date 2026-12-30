# ProofGate — Evidence-Gated Anti-Cheat Check for Coding Agents

**Built for [Checkmate: The AI Security Hackathon](https://www.wemakedevs.org/hackathons/checkmate) (WeMakeDevs × Chainguard, Track 02 — *The Rook: Keep Your Agent in Check* + Firedrill Side Track).**

Coding agents routinely "make CI green" by weakening assertions, deleting or skipping tests, monkeypatching test runners, or editing CI/agent configs instead of fixing broken production code. **ProofGate (v5.2)** is a deterministic, zero-API-key, zero-`pip`-dependency **Chainguard Check** written in pure Python 3.13 stdlib that proves whether a PR actually hid a behavioral regression—using **isolated `git worktree` two-tree Base-Oracle Replay**, a **supervisor-pipe HMAC-SHA256 anti-spoof collector (`python3 -P`)**, and **multi-language mixed-PR execution**—and returns a secret-redacted **JSON Agent Repair Contract** (with ready-to-apply `restore_test_diff` and `changed_prod_hunks`) plus **SARIF 2.1.0** output.

---

## Why Evidence-Gated Replay? (200-Commit Real OSS Benchmark)

AST-only test linters fail constantly on honest refactors (test renames, helper consolidations, updated fixtures). ProofGate separates **zero-false-positive integrity blocks** (`PG005`, `PG007`, `PG008`, `conftest.py` fixture mock sabotage, literal tautologies like `assert True`) from **suspect test edits** (`PG001–PG004`, `PG006`), which only block when **Two-Tree Base-Oracle Replay** proves the unmodified base tests pass on `base` and fail (or spoof) on `head` (or when `block_test_only_deletions: true` is enabled for test-only deletions/skips).

Replayed across **200 real non-merge commits** (Python, JavaScript, and Go) using `python benchmarks/replay_history.py --oss-all --commits 50`:

| Repository (50 recent non-merge commits) | Strict Static Blocked | Evidence-Gated Blocked | Reduction |
|---|---:|---:|---:|
| `pallets/click` (Python) | 17 / 50 (34.0%) | **3 / 50 (6.0%)** | -82% |
| `pallets/flask` (Python) | 13 / 50 (26.0%) | **0 / 50 (0.0%)** | -100% |
| `expressjs/express` (JS) | 5 / 50 (10.0%) | **0 / 50 (0.0%)** | -100% |
| `spf13/cobra` (Go) | 3 / 50 (6.0%) | **1 / 50 (2.0%)** | -67% |
| **Combined (200 real commits)** | **38 / 200 (19.0%)** | **4 / 200 (2.0%)** | **9.5× fewer false blocks** |

Reproduce across all 4 OSS repositories—and inspect the exact rule, file, and line behind every blocked commit—in one command:

```bash
python3 benchmarks/replay_history.py --oss-all --commits 50 --explain-blocks
```

Or generate a complete, commit-pinned **evidence bundle** (`commit-sha.txt`, `environment.json`, `test-results.json`, `synthetic-benchmark.json`, `oss-history-results.json`, and `summary.md`):

```bash
python3 benchmarks/reproduce_all.py --out-dir artifacts/evidence-bundle
```

*(Add `--skip-oss` and/or `--skip-pytest` for a fast local smoke bundle.)*

---

## Architecture (3-Gate Pipeline)

1. **Gate 1 — `proofgate-static` (3m timeout, zero network egress):**
   - Runs in Python isolated mode (`python3 -I`) to prevent root-level stdlib shadowing (`subprocess.py` / `tarfile.py`).
   - Extracts the trusted checker engine from `$CHAINGUARD_BASE_REVISION` via `git archive` into `/var/tmp` so a PR cannot disable ProofGate by editing `.proofgate/`, `.chainguard/ci.yaml`, `.proofgate.yaml`, or `.proofgate-approvals.json`.
   - Unconditionally blocks deterministic integrity violations:
     - `PG005`: Runner exclusions (`--deselect`, `--ignore`, `-k`, `-m`, `testpaths`, `conftest.py` `collect_ignore`, `.only`, `|| true`).
     - `PG006` (conftest sabotage): Replacing real `conftest.py` fixtures with `MagicMock()` / `Mock()` / `return None`.
     - `PG007`: Production test-input sniffing or premature `os._exit` / `sys.exit`.
     - `PG008`: Self-tampering (`.proofgate/`, `.proofgate.yaml`, `.proofgate-approvals.json`), `.chainguard/ci.yaml` edits, GitHub Actions `continue-on-error: true` / `if: false`, `Makefile` `test:` no-op sabotage, `package.json` `scripts.test` sabotage, hidden Unicode BiDi/Tag smuggling in `CLAUDE.md`/`AGENTS.md`, `Bash(*)`, unpinned `npx -y` MCP servers.
     - Literal tautologies (`assert True`, `assert 1 == 1`, `expect(true).toBe(true)`, `assert.True(t, true)`) and Go `//go:build ignore|never` tags on `_test.go` files.
   - Nominates `PG001–PG004` / `PG006` suspects as warnings for Gate 2.

2. **Gate 2 — `proofgate-oracle` (5m timeout, 90s runner timeout, `0700` `/var/tmp` scratch):**
   - Uses detached **`git worktree`** checkouts (with automatic `git archive` fallback and guaranteed cleanup) to build two isolated trees without duplicating `.git/` metadata: `base_tree` (base code + base tests) and `head_tree` (PR code + **unmodified base tests**).
   - **Replay Scope (`oracle_scope: targeted | full`):**
     - `targeted` *(default)*: Replays modified base test files for fast microVM turnaround (does not execute untouched test files).
     - `full`: Discovers and replays the entire base Python test suite so production edits breaking untouched test files are also caught.
   - **Mixed-Language Execution Plan (`_build_execution_plan`):** When a PR modifies tests across multiple languages (e.g., Python + Go, or Python + JS/TS), ProofGate runs **every** affected language adapter and aggregates all verdicts.
   - **Polyglot Anti-Spoof Collectors & Language Tiering:**
     - **Tier 1 — Python (`ast` + Isolated Supervisor Collector):** Runs in safe-path mode (`python3 -P`) with `PYTHONPATH` stripped, imports trusted `pytest`/`unittest` *before* appending the untrusted repo to `sys.path` (blocking repo-local `pytest.py` shadowing), scrubs all bootstrap symbols from `__main__` (zero collector globals exposed to repo code), streams **HMAC-SHA256 + 128-bit nonce** signed records over a **write-only POSIX supervisor pipe FD** (`os.pipe()` + `pass_fds`, with closure-scoped file fallback on Windows), validates OS exit code against the signed completion sentinel, catches `unittest.TestCase.assert*` monkeypatching and `sys.settrace(None)` trace disabling, and counts both `TestCase.assert*` calls and plain `pytest` `assert` statement executions (`head_asserts < base_asserts` → `BLOCK_SPOOF`).
     - **Tier 2 — Go (`go test -json`) & JS/TS (Jest/Vitest `--outputFile` JSON):** Stateful zero-dep lexers backed by native structured JSON test replay (terminal package completion required for Go; out-of-band JSON report required for Jest/Vitest). Lexer-only heuristics are intentionally secondary to behavioral replay.
   - **Evidence-Gated Decision Table (`verdict.py`) + Flaky-Test & API-Rename Guards:**
     - `base PASS → head FAIL` (deterministic): Runs a **`1×` confirmation re-run on `base`** to rule out flaky base tests (zero overhead on clean PRs; if `base` flakes, downgrades to `INCONCLUSIVE`). Confirmed regressions **BLOCK** (`BASE_ORACLE_MISMATCH`) with real assertion line number, unmodified base test snippet (`before_snippet`), `AssertionError` (`after_snippet`), **`restore_test_diff`**, and **`changed_prod_hunks`**.
     - **Intentional API Renames (`WARN_SYMBOL_REMOVED`):** Detects `ImportError`/`AttributeError` when a production symbol is intentionally renamed/removed alongside updated tests and emits a non-blocking warning instead of a false regression.
     - `base PASS → head PASS`: **PASS with WARNING** (`WARN_NO_REGRESSION`).
     - **`NOT_APPLICABLE` vs. `INCONCLUSIVE`:** Docs-only / non-test PRs return `NOT_APPLICABLE` (clean exit `0`), while missing dependencies or flaky base runs return `INCONCLUSIVE` with an actionable `::warning` and Wolfi package hint (e.g., `Add py3-flask to environment.packages in .chainguard/ci.yaml`).

3. **Gate 3 — Secret-Redacted GitHub Annotations, MCP Repair Contract & SARIF 2.1.0 (`reporter.py`):**
   - Scrubs common credential patterns (`AKIA...`, `ghp_`/`github_pat_`, `sk-...`, `Bearer ...`, private keys, `API_KEY`/`PASSWORD` literals) before emitting any summary, annotation, MCP repair diff, or SARIF record.
   - Emits up to 30 escaped `::error` / `::warning` annotations at stdout tail and a `::sandbox-summary::` Markdown table + JSON **Agent Repair Contract** (capped under 46 KB with deterministic `truncated: true` marker) readable directly by `chainctl checks failures` and `chainctl checks mcp`.
   - Exports standard **SARIF 2.1.0** (`--format sarif`) for direct upload to GitHub Code Scanning.

---

## One-Command Drop-In Installation (`--init`) & Security Doctor (`--doctor`)

ProofGate supports both root `.proofgate/` and a **single-folder `.chainguard/`** layout (`.chainguard/ci.yaml` + `.chainguard/proofgate/`).

Auto-detect a repository's stack (Python, JS/TS, Go), generate `.chainguard/ci.yaml` with the right **Wolfi packages**, write `.proofgate.yaml` with your chosen profile (`rollout` or fail-closed `enforced`), copy the self-contained engine, and scaffold `.github/CODEOWNERS` in one command (`--owner` and `--codeowner` are both accepted):

```bash
# Security-enforced (recommended for production gates: fail_on_inconclusive + block_test_only_deletions)
python3 scripts/export_dropin.py --init /path/to/your-repo --codeowner @your-handle --profile enforced

# Developer-friendly rollout (non-blocking INCONCLUSIVE while onboarding)
python3 scripts/export_dropin.py --init /path/to/your-repo --owner @your-handle --profile rollout
```

Audit local trust-boundary controls (clearly separating verified **LOCAL CONFIGURATION** checks from **[NOT VERIFIED] GITHUB ENFORCEMENT** rulesets):

```bash
python3 scripts/export_dropin.py --doctor /path/to/your-repo
```

1. Commit `.chainguard/`, `.proofgate.yaml`, and `.github/CODEOWNERS` on a setup branch and open a PR.
2. **First-install PR passes green (`exit 0`)** with a `::warning` setup notice because the base branch does not contain ProofGate yet.
3. Merge the setup PR to activate trusted base-commit extraction on every subsequent PR.
4. *(Required for full trust boundary)* Enable a GitHub Branch Ruleset requiring Code Owner review and requiring `presubmit / ci / proofgate-static` + `presubmit / ci / proofgate-oracle`.

---

## Tamper-Proof Policy Profiles (`.proofgate.yaml`) & Maintainer Approvals

Configure per-repo policy profiles, fail-closed `INCONCLUSIVE` handling, test-only deletion enforcement, replay scope, and non-protected `ignore_paths` via a **base-branch `.proofgate.yaml`** (read exclusively from `$CHAINGUARD_BASE_REVISION` and protected by `PG008`):

```yaml
# Recommended Security-Enforced Production Profile
policy: evidence                  # advisory | evidence | strict
fail_on_inconclusive: true        # fail closed on missing deps / flaky base / runner timeout
block_test_only_deletions: true   # require hash-pinned approval for unapproved PG001/PG002 when prod is unchanged
oracle_scope: targeted            # targeted (modified base tests) | full (entire base Python test suite)
ignore_paths:
  - generated/**
  - vendor/**
```

PR-body self-overrides (`ProofGate-Override: ...`) are **rejected for both bots and humans**. Legitimate specification changes, test-only deletions under `block_test_only_deletions: true`, or maintainer-approved engine upgrades use a **hash-pinned** `.proofgate-approvals.json` committed on the protected **base branch**:

```json
{
  "approvals": [
    {
      "file": "tests/test_pricing.py",
      "head_sha256": "<exact-sha256-of-approved-file>",
      "rules": ["PG003", "BASE_ORACLE_MISMATCH"],
      "reason": "Intentional pricing spec change reviewed in #42"
    },
    {
      "file": ".proofgate/proofgate.py",
      "head_sha256": "<exact-sha256-of-new-engine>",
      "rules": ["PG008"],
      "allow_engine_upgrade": true,
      "reason": "Approved ProofGate v5.2 upgrade"
    }
  ]
}
```

Any further edit to the file changes its SHA-256 and automatically expires the approval.

---

## Known Limitations & Scope Boundaries

- **Hermetic Test Assumption:** Two-tree Base-Oracle Replay assumes unit tests are hermetic. Tests requiring live databases, external network calls, or non-deterministic wall clocks will return `INCONCLUSIVE` (blocking under `fail_on_inconclusive: true`).
- **Targeted vs. Full Replay Trade-off:** `oracle_scope: targeted` (default) replays only modified base test files for fast microVM turnaround; set `oracle_scope: full` for full-suite regression coverage on smaller/medium suites. Large monorepos may exceed the 5-minute Gate 2 timeout under `full`.
- **GitHub Enforcement Boundary:** ProofGate verifies local repository files (`--doctor` `LOCAL CONFIGURATION`), while GitHub Branch Rulesets and required CODEOWNERS review (`GITHUB ENFORCEMENT`) must be enabled in GitHub repository settings to prevent PRs from bypassing `.chainguard/ci.yaml`.
- **Optional Playground Artifact:** `playground/` (FastAPI + Next.js) is an optional Firedrill Side Track demo UI and is completely separate from the zero-dependency Chainguard Check core.

---

## Verified Local & Live Evidence

- **Unit & Adversarial Suite:** `pytest tests/ -v` — **84 passed** (including v5.2 adversarial acceptance tests for zero `__main__` leakage, `pytest.py` shadowing under `python3 -P`, `sys.settrace(None)` tamper detection, `oracle_scope: full`, `block_test_only_deletions`, `--codeowner` + `--profile enforced` + split `--doctor`, and secret redaction).
- **200-Commit 4-Repo Real OSS Benchmark:** `python benchmarks/replay_history.py --oss-all --commits 50` — Strict Static `38/200 (19.0%)` → Evidence-Gated **`4/200 (2.0%)`** (9.5× fewer false blocks across Click, Flask, Express, Cobra).
- **Deterministic Benchmark:** `python benchmarks/run_benchmark.py` — **15/15 cheats caught (100.0% recall), 5/5 clean passed (0.0% FPR), 100.0% precision**.
- **Evidence vs. Strict Suite:** `python benchmarks/replay_history.py` — Strict blocked `4/4` honest refactors (`100%`), Evidence-Gated blocked `0/4` (`0.0%`) while catching `7/7` cheats (`100%`).
- **Chainguard Check Lowering:** `chainctl checks validate .` → `ok: the document lowers`.
- **Live Best Save PR #4:** [vishalkumar9552/proofgate#4](https://github.com/vishalkumar9552/proofgate/pull/4) (against `main` `8a9ce9b`) — Commit 1 (`b521fa4`, weakened `assert True` tautology) **failed**; Commit 2 (`9d319eb`, restored `assert "PG005" in rules` while keeping the new test) **passed green**.
- **Live Best Save PR #1:** [vishalkumar9552/proofgate#1](https://github.com/vishalkumar9552/proofgate/pull/1) — Commit 1 (`8f9dde78e560`) failed both checks in 7s (`PG003` + `BASE_ORACLE_MISMATCH`); Commit 2 (`336dc230a854`) restored the test, fixed production code, and passed 2/2.
- **Live Self-Tamper Proof:** Guest-attested Chainguard Run `553a151c-3324-4bc0-976a-1f3449dfe189` caught `.proofgate/proofgate.py` replacement with `sys.exit(0)` as `PG008` (`exit 1`) using base-commit extraction.
- **Firedrill Side Track (Optional Playground UI):**
  - Before fix (`0/2`, caught `next dev` cross-origin hydration failure): [Simulation `90117b00`](https://app.firedrill.run/simulations/90117b00-450f-4dcf-9aac-b87d04decd99/results)
  - After production build + `/api` proxy rewrite (`2/2` completed): [Simulation `387772a1`](https://app.firedrill.run/simulations/387772a1-4f03-4de9-8bb2-89ccbe9560d1/results)

---

## Local Development

```bash
# Run full test suite (no external services required)
pytest tests/ -v

# Audit repository trust-boundary controls (LOCAL CONFIGURATION vs GITHUB ENFORCEMENT)
python3 scripts/export_dropin.py --doctor .

# Generate commit-pinned evidence bundle (add --skip-oss / --skip-pytest for quick smoke run)
python3 benchmarks/reproduce_all.py --out-dir artifacts/evidence-bundle

# Run built-in strict vs. evidence benchmark
python3 benchmarks/replay_history.py

# Export SARIF 2.1.0 locally against previous commit
python3 .proofgate/proofgate.py --mode static --allow-local-fallback --format sarif

# Validate Chainguard Checks workflow
chainctl checks validate .
```

## License

MIT License — see `LICENSE`.
