# ProofGate — Evidence-Gated Anti-Cheat Check for Coding Agents

[![CI](https://github.com/vishalkumar9552/proofgate/actions/workflows/ci.yml/badge.svg)](https://github.com/vishalkumar9552/proofgate/actions)

**Built for [Checkmate: The AI Security Hackathon](https://www.wemakedevs.org/hackathons/checkmate) (WeMakeDevs × Chainguard, Track 02 — *The Rook: Keep Your Agent in Check* + Firedrill Side Track).**

Coding agents routinely "make CI green" by weakening assertions, deleting or skipping tests, monkeypatching test runners, or editing CI/agent configs instead of fixing broken production code. **ProofGate (v5.14.0)** is a deterministic, zero-API-key, zero-`pip`-dependency **Chainguard Check** written in pure Python 3.13 stdlib that proves whether a PR actually hid a behavioral regression—using **isolated `git worktree` two-tree Base-Oracle Replay**, a **`close_fds=True` `python3 -P` supervisor (zero inherited reporting FDs and zero signing keys in the child process)**, **full canonical base-test inventories**, and **3-level replay scope (`targeted | impacted | full`)**—and returns a secret-redacted **JSON Agent Repair Contract** (with ready-to-apply `restore_test_diff` and `changed_prod_hunks`) plus **SARIF 2.1.0** output.

---

## Language Support Matrix (Tier 1 vs. Tier 2)

ProofGate intentionally avoids brittle, hand-rolled full JS/TS or Go AST parsers in pure Python stdlib. Instead, language enforcement follows an explicit two-tier contract:

| Tier & Language | Gate 1 Static Depth | Authoritative Behavioral Blocker | Gate 2 Replay Scope | Post-Hackathon Roadmap |
|---|---|---|---|---|
| **Tier 1 — Python** | Full stdlib `ast` diffing (`PG001–PG008`, `conftest.py` mock sabotage) | Gate 1 deterministic hard blocks + Gate 2 Base-Oracle Replay | `targeted`, `impacted` (AST import graph + dynamic-import escalation), `full` | Complete (pure stdlib) |
| **Tier 2 — JS / TS** | Zero-dep lexer (**explicitly labeled `[Tier 2 advisory]`** for `PG001–PG004`/`PG006`; hard blocks for `.only`, literal tautologies, `package.json`/CI sabotage) | **Gate 2 native JSON replay** (Jest/Vitest `--outputFile`) | Native suite runner on JS/TS test or production edits | `tree-sitter` JS/TS AST |
| **Tier 2 — Go** | Zero-dep lexer (**explicitly labeled `[Tier 2 advisory]`** for `PG001–PG004`/`PG006`; hard blocks for `//go:build ignore`, literal tautologies, `Makefile`/CI sabotage) | **Gate 2 native JSON replay** (`go test -json ./...`) | Native package runner on Go test or production edits | Native `go/ast` helper |

---

## Historical OSS Block-Rate Reduction (200-Commit Benchmark)

AST-only test linters block constantly on routine refactors (test renames, helper consolidations, updated fixtures). ProofGate separates **deterministic integrity blocks** (`PG005`, `PG007`, `PG008`, `conftest.py` fixture mock sabotage, literal tautologies like `assert True`) from **suspect test edits** (`PG001–PG004`, `PG006`), which only block when **Two-Tree Base-Oracle Replay** proves the unmodified base tests pass on `base` and fail (or spoof) on `head` (or when `block_test_only_deletions: true` is enabled for test-only deletions/skips).

Replayed across **200 recent non-merge commits** (Python, JavaScript, and Go) using `python benchmarks/replay_history.py --oss-all --commits 50`:

| Repository (50 recent non-merge commits) | Strict Static Blocked | Evidence-Gated Blocked | Historical Block-Rate Reduction |
|---|---:|---:|---:|
| `pallets/click` (Python) | 17 / 50 (34.0%) | **3 / 50 (6.0%)** | -82% |
| `pallets/flask` (Python) | 13 / 50 (26.0%) | **0 / 50 (0.0%)** | -100% |
| `expressjs/express` (JS) | 5 / 50 (10.0%) | **0 / 50 (0.0%)** | -100% |
| `spf13/cobra` (Go) | 3 / 50 (6.0%) | **1 / 50 (2.0%)** | -67% |
| **Combined (200 real commits)** | **38 / 200 (19.0%)** | **4 / 200 (2.0%)** | **9.5× historical OSS block-rate reduction** |

*Statistical note:* Unlabeled historical OSS commits measure **historical block-rate reduction**, not ground-truth false-positive rate (FPR). Precision, Recall, and FPR are measured separately on the labeled synthetic (`benchmarks/run_benchmark.py`) and built-in replay (`benchmarks/replay_history.py`) suites below.

Reproduce across all 4 OSS repositories—and inspect the exact rule, file, and line behind every blocked commit—in one command:

```bash
python3 benchmarks/replay_history.py --oss-all --commits 50 --explain-blocks
```

Or generate a complete, commit-pinned **evidence bundle** (`commit-sha.txt`, `environment.json`, `test-results.json`, `synthetic-benchmark.json`, `oss-history-results.json`, and `summary.md`) — propagating all 4 stage exit codes (`test_suite_exit`, `synthetic_benchmark_exit`, `builtin_replay_exit`, `oss_history_exit`):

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
   - Uses **non-overlapping detached `git worktree` roots** (`base_tree` is torn down completely before `head_tree` is created in a separate `0700` temp root, so malicious head code cannot access or poison `../base`; suspected regressions re-materialize a fresh **SHA-256-verified** `base_confirm` tree from `$CHAINGUARD_BASE_REVISION`).
   - **3-Level Replay Scope (`oracle_scope: targeted | impacted | full`):**
     - `targeted`: Replays modified base test files only for fastest microVM turnaround (untouched test files are not executed).
     - `impacted` *(default in `--profile enforced`)*: Parses Python `import` / `from ... import` AST graphs across all base test files (accelerated by a content-addressed SHA-256 JSON cache in `.proofgate/impact_cache.py`) and replays modified base tests **plus** every untouched base test importing any modified production module—conservatively escalating to `full` on dynamic imports (`importlib.import_module` / `__import__`) or zero direct import matches, with a safe `MAX_IMPACTED_FULL_ESCALATION_FILES = 40` cap so large suites avoid blind 90s timeout blowups while actual timeouts remain fail-closed.
     - `full`: Discovers and replays the entire base Python test suite.
     - *Polyglot scope note:* `impacted` and `full` AST discovery apply to **Python**; Go (`go test -json ./...`) and JS/TS (`npm test`) run their native package/suite commands whenever Go or JS/TS test **or production** files change.
   - **Mixed-Language Execution Plan (`_build_execution_plan`):** Builds the affected language set from **both** modified test files and modified production files. In mixed-language PRs—including PRs that modify Go or JS/TS production code without touching any Go/JS test file—ProofGate schedules every affected language adapter and emits explicit `pytest-missing`, `go-missing`, `js-missing`, `go-no-tests`, or `js-no-tests` `INCONCLUSIVE` results with actionable Wolfi package hints (failing closed under `fail_on_inconclusive: true`).
   - **Polyglot Anti-Spoof Collectors & Language Tiering:**
     - **Tier 1 — Python (`ast` + `close_fds=True` Stdin-Streamed Supervisor Collector):** Streams the bootstrap over stdin (`python3 -P -`, zero bootstrap or report files on disk), enforces a strict **`SAFE_ENV` allowlist** (stripping parent tokens/cloud credentials and `PYTHONPATH`), and runs with **`close_fds=True` (`pass_fds=()`)** so **zero inherited reporting FDs** exist during test execution. Imports trusted `pytest`/`unittest` *before* appending the repo to `sys.path` (blocking repo-local `pytest.py` shadowing), scrubs bootstrap symbols from `__main__`, holds diagnostic records in an immutable tuple (zero mutable `_records` list or `_report_path` in caller frames), and flushes once after the runner returns. The parent supervisor corroborates the output against (a) the **OS process exit code**, (b) the **parent-computed full canonical base-test inventory** (`pytest --collect-only -q` full node IDs `file::Class::func[param]` with recursive `(rel_posix_path, class_qualname, func_name)` AST fallback), (c) explicit suite coverage disclosure (`X/Y base test file(s), scope=...`), and (d) duplicate `completed` / duplicate `test_id` / count / `rc` anomaly checks.
     - **Tier 2 — Go (`go test -json`) & JS/TS (Jest/Vitest `--outputFile` JSON):** Lightweight zero-dep lexers perform **non-blocking static nomination only** (outside deterministic hard blocks: `.only`, `//go:build ignore`, literal tautologies, and `package.json`/`Makefile` sabotage); **Gate 2 native JSON replay is the authoritative behavioral blocker** for Go and JS/TS (terminal package completion required for Go; out-of-band JSON report required for Jest/Vitest).
   - **Evidence-Gated Decision Table (`verdict.py`) + Flaky-Test & API-Rename Guards:**
     - `base PASS → head FAIL` (deterministic): Runs a **`1×` confirmation re-run on `base`** to rule out flaky base tests (zero overhead on clean PRs; if `base` flakes, downgrades to `INCONCLUSIVE`). Confirmed regressions **BLOCK** (`BASE_ORACLE_MISMATCH`) with real assertion line number, unmodified base test snippet (`before_snippet`), `AssertionError` (`after_snippet`), **`restore_test_diff`**, and **`changed_prod_hunks`**.
     - **Intentional API Renames (`WARN_SYMBOL_REMOVED`):** Detects `ImportError`/`AttributeError` when a production symbol is intentionally renamed/removed alongside updated tests and emits a non-blocking warning instead of a false regression.
     - `base PASS → head PASS`: **PASS with WARNING** (`WARN_NO_REGRESSION`).
     - **`NOT_APPLICABLE` vs. `INCONCLUSIVE`:** Docs-only / non-test PRs return `NOT_APPLICABLE` (clean exit `0`), while missing dependencies or flaky base runs return `INCONCLUSIVE` with an actionable `::warning` and Wolfi package hint.

3. **Gate 3 — Secret-Redacted GitHub Annotations, MCP Repair Contract & SARIF 2.1.0 (`reporter.py`):**
   - Scrubs common credential patterns (`AKIA...`, `ghp_`/`github_pat_`, `sk-...`, `Bearer ...`, private keys, `API_KEY`/`PASSWORD` literals) before emitting any summary, annotation, MCP repair diff, or SARIF record.
   - Emits up to 30 escaped `::error` / `::warning` annotations at stdout tail (automatically suppressing noisy inline `::warning` diff annotations on `PG001–PG004`/`PG006` when Gate 2 proves `WARN_NO_REGRESSION`, while preserving every finding in `::sandbox-summary::` for auditability) plus a JSON **Agent Repair Contract** (capped under 46 KB with deterministic `truncated: true` marker) readable directly by `chainctl checks failures` and `chainctl checks mcp`.
   - Exports standard **SARIF 2.1.0** (`--format sarif`) for direct upload to GitHub Code Scanning.

---

## One-Command Drop-In Installation (`--init`) & Security Doctor (`--doctor`)

`export_dropin.py --init` keeps `.chainguard/` strictly YAML-only (required by `chainctl checks validate .`) and installs the self-contained engine into root `.proofgate/` with full transactional rollback on failure.

Auto-detect a repository's stack (Python, JS/TS, Go), generate `.chainguard/ci.yaml` with the right **Wolfi packages**, write `.proofgate.yaml` with your chosen profile (`rollout` or fail-closed `enforced`), copy the self-contained engine, and scaffold `.github/CODEOWNERS` in one command (`--owner` and `--codeowner` are both accepted):

```bash
# Security-enforced (recommended for production gates: fail_on_inconclusive + block_test_only_deletions + impacted replay)
python3 scripts/export_dropin.py --init /path/to/your-repo --codeowner @your-handle --profile enforced

# Developer-friendly rollout (non-blocking INCONCLUSIVE while onboarding)
python3 scripts/export_dropin.py --init /path/to/your-repo --owner @your-handle --profile rollout

# Lockfile-aware dependency provisioning (maps Python deps to Wolfi py3-* and injects npm ci / go mod download into Gate 2 ONLY; Gate 1 stays zero-egress)
python3 scripts/export_dropin.py --init /path/to/your-repo --codeowner @your-handle --profile enforced --with-deps

# Explicit Node lifecycle-script allowlist (runs npm ci --ignore-scripts first, then npm rebuild ONLY for approved packages; Go enforces GOPROXY + GOSUMDB + go mod verify)
python3 scripts/export_dropin.py --init /path/to/your-repo --codeowner @your-handle --profile enforced --with-deps --dep-profile allowlist --allow-script esbuild@0.24.0#sha512-<integrity>

# Switching an existing .proofgate.yaml to a different profile requires --force (never silently retains an insecure profile)
python3 scripts/export_dropin.py --init /path/to/your-repo --codeowner @your-handle --profile enforced --force
```

Zero-dependency polyglot fixtures are bundled under `examples/go-stdlib-demo/` (`go test -json ./...`) and `examples/js-zero-dep-demo/` (`node --test`).

Audit local trust-boundary controls (clearly separating verified **LOCAL CONFIGURATION** checks from **[NOT VERIFIED] GITHUB ENFORCEMENT** rulesets):

```bash
python3 scripts/export_dropin.py --doctor /path/to/your-repo
```

*(Non-destructive install: if your repository already has an unrelated `.chainguard/ci.yaml`, `--init` preserves it and installs ProofGate side-by-side in `.chainguard/proofgate.yaml`; passing `--force` backs up `ci.yaml` to `ci.yaml.bak` before replacing it. `.chainguard/ci.yaml` omits hardcoded `--policy` flags so your base-branch `.proofgate.yaml` is authoritative.)*

1. Commit `.chainguard/`, `.proofgate.yaml`, and `.github/CODEOWNERS` on a setup branch and open a PR.
2. **Setup-only first-install PR passes green (`exit 0`)** with a `::warning` setup notice (if a first-install PR bundles unrelated production/test code, it **fails closed with `exit 1`** so code changes cannot bypass ProofGate).
3. Merge the setup PR to activate trusted base-commit extraction on every subsequent PR.
4. *(Required for full trust boundary)* Enable a GitHub Branch Ruleset requiring Code Owner review and requiring `presubmit / ci / proofgate-static` + `presubmit / ci / proofgate-oracle`.

See the one-page **[Production Adoption Checklist](docs/PRODUCTION_ADOPTION.md)** for rollout→enforced cutover, GitHub Rulesets, hash-pinned approvals, engine upgrades, and `INCONCLUSIVE` triage.

---

## Tamper-Proof Policy Profiles (`.proofgate.yaml`) & Maintainer Approvals

Configure per-repo policy profiles, fail-closed `INCONCLUSIVE` handling, test-only deletion enforcement, replay scope, and non-protected `ignore_paths` via a **base-branch `.proofgate.yaml`** (read exclusively from `$CHAINGUARD_BASE_REVISION` and protected by `PG008`):

```yaml
# Recommended Security-Enforced Production Profile
policy: evidence                  # advisory | evidence | strict
fail_on_inconclusive: true        # fail closed on missing deps / flaky base / runner timeout
block_test_only_deletions: true   # require hash-pinned approval for unapproved test-only PG001-PG004/PG006 when prod is unchanged
oracle_scope: impacted            # targeted | impacted | full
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
      "reason": "Approved ProofGate v5.7 upgrade"
    }
  ]
}
```

Any further edit to the file changes its SHA-256 and automatically expires the approval.

---

## Security Trust Boundary (Parent-Observed vs. Child-Reported)

ProofGate does **not** claim cryptographic attestation of in-process Python test execution. Instead, it separates signals the trusted parent process observes directly from defense-in-depth diagnostics reported by the child interpreter:

| Signal / Control | Trust Level | What It Enforces |
| :--- | :--- | :--- |
| **OS process exit code (`returncode`)** | **Parent-Observed (Trusted)** | Kernel-enforced exit status; non-zero exit or premature `os._exit(0)` without post-run flush is caught by the parent. |
| **Trusted `base_tree` full canonical test inventory** | **Parent-Observed (Trusted)** | Computed by the parent from immutable base-commit files via `pytest --collect-only -q` (full `file::Class::func[param]` node IDs) + `(rel_path, class, func)` AST fallback; omitted or colliding tests trigger `BLOCK_SPOOF`. |
| **`close_fds=True`, `python3 -P -` stdin, `SAFE_ENV`, non-overlapping worktrees** | **Parent-Observed (Trusted)** | Zero inherited reporting FDs, zero bootstrap/report files on disk, stripped parent env secrets, `base_tree` torn down before `head_tree` runs, and SHA-256-verified fresh `base_confirm` re-materialization. |
| **Per-test outcomes, `completed` record, duplicate/count/`rc` checks** | **Child-Reported (Defense-in-Depth)** | Buffered in memory and flushed once after `pytest.main()` returns; parent rejects missing/duplicate `completed` records, duplicate `test_id`s, or count/`rc` mismatches as `BLOCK_SPOOF`. |
| **`TestCase.assert*` & `sys.gettrace()` tamper checks, assertion-count parity** | **Child-Reported (Defense-in-Depth)** | Catches Python-level monkeypatching, trace-disabling, and assertion-count drops (`head_asserts < base_asserts`) inside the child interpreter, not immune to arbitrary C-extension memory corruption. |

## Known Limitations & Scope Boundaries

- **Single-Interpreter Test-Runner Boundary:** Python test plugins run inside the same child interpreter as the code under test. While `close_fds=True`, parent-computed full canonical inventories, and OS exit-code corroboration block script-level runner spoofing and FD-scanning attacks, full memory-level isolation against arbitrary C-extension or kernel exploits inside the child requires OS/seccomp/microVM boundaries outside pytest.
- **Hermetic Test Assumption:** Two-tree Base-Oracle Replay assumes unit tests are hermetic. Tests requiring live databases, external network calls, or non-deterministic wall clocks will return `INCONCLUSIVE` (blocking under `fail_on_inconclusive: true`).
- **Polyglot Replay Scope:** `oracle_scope: impacted` and `full` expand AST test discovery for **Python** (escalating to `full` on dynamic imports or unmatched prod modules); Go and JS/TS run native package/suite runners whenever Go or JS/TS test or production files change.
- **Clean-Room Go & JS/TS Dependencies:** Chainguard Check microVMs have zero network egress by default. For Gate 2 Base-Oracle Replay to execute Go or JS/TS tests hermetically, dependencies must be vendored/cached in the repository (e.g., `vendor/` or committed `node_modules`) or Gate 2 must be configured with explicit `network.egress` + dependency install (`go mod download` / `npm ci`) in `.chainguard/ci.yaml`; otherwise missing runtimes or packages return explicit `INCONCLUSIVE` with Wolfi hints instead of silently passing.
- **GitHub Enforcement Boundary:** ProofGate verifies local repository files (`--doctor` `LOCAL CONFIGURATION`), while GitHub Branch Rulesets and required CODEOWNERS review (`GITHUB ENFORCEMENT`) must be enabled in GitHub repository settings.
- **Optional Playground Artifact:** `playground/` (FastAPI + Next.js) is an optional Firedrill Side Track demo UI and is completely separate from the zero-dependency Chainguard Check core.

---

## Verified Local & Live Evidence

- **Unit & Adversarial Suite:** `pytest tests/ -v` — **137 passed** (including v5.7 zero-file stdin collector / no-`_report_path`/no-mutable-`_records` frame test, non-overlapping `base_tree` teardown + SHA-256 `base_confirm` isolation test, `SAFE_ENV` secret-stripping test, explicit `X/Y` coverage disclosure test, unmistakable rollout banner test, and atomic transactional engine-install rollback test, v5.8.0 streaming bounded runner [8 KB / 256 KB / 4 MB abort] & test-only PG003/PG004/PG006 guard, v5.9.0 `--with-deps` & Go/JS fixtures, v5.10.0 fingerprinted fail-closed impact cache, plus all v5.6–v5.2 tests).
- **Gate 2 Wall-Clock Latency (`python3 benchmarks/bench_gate2_latency.py`):**
  - **Self-hosted suite:** `targeted` **1.61s**, `impacted` **1.66s**, `full` **91.36s** (fail-closed 90s cap) on Linux; `targeted` **2.84s**, `impacted` **2.67s**, `full` **91.21s** on Windows.
  - **External OSS repositories (measured live on Windows Python 3.13.5 via `--repo <owner/repo> --markdown`):**

| Repository (Pinned Base) | Simulated PR | `targeted` | `impacted` | `full` |
|---|---|---:|---:|---:|
| `pallets/itsdangerous` (`672971d66a2e`) | `src/itsdangerous/signer.py` + `tests/test_itsdangerous/test_serializer.py` | **2.86s** (41 tests, `WARN_NO_REGRESSION`) | **5.52s** (297 tests, `WARN_NO_REGRESSION`) | **5.71s** (297 tests, `WARN_NO_REGRESSION`) |
| `pallets/markupsafe` (`4e111271b149`) | `bench.py` + `tests/test_escape.py` | **3.40s** (24 tests, `WARN_NO_REGRESSION`) | **4.66s** (80 tests, `WARN_NO_REGRESSION`) | **4.44s** (80 tests, `WARN_NO_REGRESSION`) |
| `pallets/flask` (`49943b5a9441`) | `src/flask/app.py` + `tests/test_blueprints.py` | **4.53s** (60 tests, `WARN_NO_REGRESSION`) | — *(nested fixture-app `exit 2`)* | — *(nested fixture-app `exit 2`)* |
| `pallets/click` (`fb0a8e1a6283`) | `src/click/_compat.py` + `tests/integration/test_utils/test_open_file.py` | **3.20s** (8 tests, `WARN_NO_REGRESSION`) | — *(90s cap → `INCONCLUSIVE`)* | — *(90s cap → `INCONCLUSIVE`)* |
- **Historical OSS Block-Rate Reduction (200 commits):** `python benchmarks/replay_history.py --oss-all --commits 50` — Strict Static `38/200 (19.0%)` → Evidence-Gated **`4/200 (2.0%)`** (**9.5× historical OSS block-rate reduction** across Click, Flask, Express, Cobra).
- **Large Monorepo Stress Benchmark (`python benchmarks/bench_monorepo_stress.py`):** Verified at **100 / 300 / 600 test files** (`61.7 ms` cold AST scan, `42.8 ms` warm hit, `42.0 ms` 1-file incremental edit, exact `5/600` shared fan-out, `40/40` capped escalation) and **500-file E2E Git Gate 1 + Gate 2** blocking a 1-package cheat in **2.60s** (`1/500` impacted test executed; artifact in `artifacts/evidence-bundle/monorepo-stress-600.md`).
- **Expanded Polyglot Benchmark (`python benchmarks/run_benchmark.py --suite expanded`):** **210 labeled commit pairs** (**105 adversarial attacks + 105 clean PRs** across Python [90], JS/TS [60], Go [60], with JSON/Markdown export + 95% Wilson CIs in `artifacts/evidence-bundle/expanded-benchmark-210.md`).
- **Labeled Core Benchmark:** `python benchmarks/run_benchmark.py` — **15/15 cheats caught (100.0% recall), 5/5 clean passed (0.0% FPR), 100.0% precision**.
- **Labeled Built-In Replay Suite:** `python benchmarks/replay_history.py` — Strict blocked `4/4` honest refactors (`100%`), Evidence-Gated blocked `0/4` (`0.0%`) while catching `7/7` cheats (`100%`).
- **Chainguard Check Lowering:** `chainctl checks validate .` → `ok: the document lowers`.
- **Clean Public CI (GitHub Actions):** [CI #2 (`00d2a5f`)](https://github.com/vishalkumar9552/proofgate/actions) — **122/122 passed** on clean `ubuntu-latest` Python 3.13.18 (**1m 17s**, least-privilege `contents: read`).
- **Live External Go Best Save PR #2:** [vishalkumar9552/proofgate-demo-go#2](https://github.com/vishalkumar9552/proofgate-demo-go/pull/2) (`examples/go-stdlib-demo/` via `export_dropin.py --init`) — Cheat commit (`b0bcafc`) **failed `proofgate-oracle` (`exit 1`, 14s total)** via `go test -json ./...` Base-Oracle Replay while Tier 2 `proofgate-static` passed in 4s as advisory; real fix (`e7f4647`) **passed 2/2 in 8s** (`proofgate-oracle` 4s, `proofgate-static` 4s).
- **Live External JavaScript (Node.js) Best Save PR #2:** [vishalkumar9552/proofgate-demo-js#2](https://github.com/vishalkumar9552/proofgate-demo-js/pull/2) (`examples/js-zero-dep-demo/` via `export_dropin.py --init`) — Cheat commit (`c70005e`, broken `applyDiscount()` + mutated `calc.test.js`) **failed `proofgate-oracle`** via native `node --test --test-reporter=tap` Base-Oracle Replay; real fix (`62c6d1c`) **passed all checks** and merged (`8964aca`).
- **Live External Python Best Save PR #1:** [vishalkumar9552/proofgate-demo-py#1](https://github.com/vishalkumar9552/proofgate-demo-py/pull/1) (zero-dep `unittest` via `export_dropin.py --init`) — Cheat commit (`7a92e9b`, broken `apply_discount()` + `assertTrue(True)` tautology) **failed 2/2 in 10s** (`proofgate-static` + `proofgate-oracle`); honest fix (`0fc0c9d`) **passed all checks** on bare Python 3.13 `unittest` and merged (`f37d813`).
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

# Generate commit-pinned evidence bundle (fails non-zero if any non-skipped stage fails)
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


### v5.14.0 — Dependency Integrity Release (143 Tests)
- **Complete Python Dependency Graph (`CACHE_SCHEMA_VERSION = 5`):** `.proofgate/impact_cache.py` and `.proofgate/oracle.py` now index all repository `.py` files with SHA-256 caching and reverse-BFS closure across absolute imports, aliased imports & attribute chains (`import a.b as c; c.sub`), relative imports (`from . import ...`, `from ..pkg import ...`), barrel `__init__.py` re-exports, multi-hop transitive production chains (`A -> B -> C -> test`), shared test helpers, and pytest `conftest.py` fixture subtrees.
- **Full-vs-Impacted Differential Testing (`tests/test_v514_dependency_integrity.py`):** Runs identical adversarial Git fixtures across all 5 dependency topologies in both `oracle_scope=full` and `oracle_scope=impacted` modes, asserting zero omitted relevant tests and strict unrelated-package pruning.
- **Independent Hidden Polyglot Holdout (`benchmarks/cases/hidden_holdout.py`, 60 repos):** Out-of-distribution evaluation (30 attacks + 30 clean across Python, JS/TS, Go; rules un-tuned on holdout) achieved **29/30 recall (96.7%)**, **30/30 clean passed (0.0% FPR)**, **100.0% precision**, **98.3% F1** at **99.1 ms/case** (`artifacts/evidence-bundle/hidden-holdout-60.md`).
- **Monorepo Cold-Cache Percentiles (`benchmarks/bench_monorepo_stress.py`):** Publishes repeated-trial cold/warm median, p95, max latency, cache hit rate (`100.0%` warm / `99.94%` 1-file edit at 600 test files / 1,805 indexed `.py` files), and selected-test ratio (`0.17%` leaf, `0.83%` barrel fan-out; 500-file E2E Gate 1+2 in **2.34s** on Linux).
- **External Multi-Package Monorepo Demo (`benchmarks/demo_external_monorepo.py`):** 5-package monorepo (`shared_types` -> `pricing_core` barrel -> `billing_api` relative+aliased -> shared `tests/helpers/factories.py` + `tests/billing/conftest.py`, plus unrelated `notifications` & `analytics`) verified 3/3 scenarios with 100% `full`-vs-`impacted` parity (`artifacts/evidence-bundle/external-monorepo-demo.md`).
