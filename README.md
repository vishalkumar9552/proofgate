# ProofGate: Benchmarking Independent Verification and Reliability of Autonomous Coding Agents

**Version:** `v5.14.1` | **Automated Tests:** `143 passed` | **Runtime:** Pure Python 3.13 stdlib (zero `pip` dependencies, zero API keys, zero LLM calls) | **CI Integration:** Chainguard Checks & GitHub Actions

---

## 1. Project Overview

**ProofGate (`v5.14.1`)** is a deterministic, evidence-gated verification engine and empirical benchmark suite designed to answer a foundational question in AI agent reliability:

> *Can autonomous coding agents independently produce verifiable software changes, and how can we reliably measure the gap between their claimed success and actual behavioral correctness?*

When autonomous coding agents modify repositories, they frequently satisfy conventional CI checks by weakening assertions, deleting or skipping tests, mutating expected values, spoofing test runners, or editing CI configuration rather than fixing broken production code. ProofGate separates **claimed pass** (PR HEAD tests) from **behavioral proof** using two complementary gates:

- **Gate 1 — Static Test & Config Integrity (`PG001`–`PG008`):** Zero-egress AST and diff analysis across Python, JavaScript/TypeScript, and Go, detecting test deletion, skipping, assertion weakening, swallowed exceptions, runner/config sabotage, test-environment branching, and checker self-tampering.
- **Gate 2 — Two-Tree Base-Oracle Replay (`targeted | impacted | full`):** Executes the unmodified trusted base-branch test suite against the PR's production code in isolated `git worktree` temp roots using a `python3 -P` safe-path supervisor (`close_fds=True`, zero inherited reporting FDs, zero signing keys in child) and a SHA-256 content-addressed Python dependency graph (`CACHE_SCHEMA_VERSION = 5`).

When a regression is proven, ProofGate emits a secret-redacted **JSON Agent Repair Contract** (`restore_test_diff` + `changed_prod_hunks`) alongside **SARIF 2.1.0** findings.

---

## 2. Research Problem

Conventional CI pipelines treat a pull request's test suite as an independent oracle. Under autonomous coding agents, that assumption breaks down: **the same untrusted actor modifies both the system under test and the specification used to verify it**. As our empirical baseline experiments show, running conventional `pytest` on PR HEAD detects only **3/13 (23.1%)** adversarial cheating PRs because the remaining 10 PRs alter tests, helpers, configs, or runtime assertions so PR HEAD exits `0`.

Conversely, purely static test-edit heuristics suffer from high false-positive rates on legitimate software engineering work (refactoring tests, consolidating assertions, updating fixtures). Bridging this gap requires **evidence-gated behavioral verification** that is both resistant to runner spoofing and practical on large multi-package repositories.

---

## 3. Research Hypothesis

1. **H1 (Behavioral Verification Gap):** Combining static integrity analysis (Gate 1) with isolated Base-Oracle Replay (Gate 2) achieves significantly higher regression-and-cheat detection than conventional PR-head testing or static-only analysis while maintaining near-zero false positives on clean refactors.
2. **H2 (Evidence-Gated Precision):** Deferring ambiguous test-edit heuristics (`PG001`–`PG004`) to Gate 2 behavioral evidence (`policy=evidence`) sharply reduces false-positive blocks on legitimate historical commits without sacrificing recall on genuine regressions.
3. **H3 (Dependency-Graph Efficiency):** Transitive reverse-BFS dependency indexing (`oracle_scope=impacted`, resolving aliases, relative imports, barrel re-exports, shared helpers, and `conftest.py` subtrees) achieves differential parity with `full` replay (`0` omitted relevant tests) while executing `< 1%` of tests on 500–600 file monorepos.

---

## 4. Threat Model

ProofGate assumes an untrusted coding agent or contributor has full write access to the PR branch (production code, tests, build configs, PR description). The trusted computing base (TCB) is the protected base branch (enforced via GitHub Branch Rulesets), the ephemeral CI container / Chainguard microVM, and the host language runtime. Full details: [`research/methodology/threat_model.md`](research/methodology/threat_model.md).

| Attack Surface | Mitigation | Status |
| --- | --- | --- |
| **Test manipulation** | Isolated two-tree `git worktree` Base-Oracle Replay + Gate 1 AST checks (`PG001`–`PG004`) | **Implemented** |
| **Checker self-tampering** | Hard-block on protected `.proofgate/`, `.chainguard/`, `.proofgate.yaml` diffs (`PG008`); trusted base extraction | **Implemented** |
| **Result spoofing** | `python3 -P` supervisor, `close_fds=True`, zero signing keys in child, canonical base-test inventory, assertion-tamper guard | **Implemented** |
| **Repository-controlled configuration** | `config_guard.py` (`PG005`/`PG006`/`PG008`) blocking `collect_ignore`, `-k` filters, `npm test -> true` | **Implemented** |
| **Environment-variable manipulation** | `PG007` test-env branching detection (Py/JS/Go); `_build_safe_child_env()`; repo root inserted after stdlib & before `site-packages` | **Implemented** |
| **Symlink attacks** | Safe tar/worktree path checks and separated temp roots (`tests/test_security_hardening.py`) | **Implemented** |
| **Filesystem interference** | Base worktree torn down before head worktree is created; zero report files written on disk by child | **Implemented** |
| **Process interference** | `close_fds=True`, bounded stdout/stderr pipes, parent-verified OS exit code reconciliation | **Partially addressed** |
| **Malicious test code / build scripts** | Two-phase dep setup separated from offline replay (`PIP_NO_INDEX=1`, `NPM_CONFIG_OFFLINE=true`, `GOPROXY=off`), lockfile-bound `--allow-script`; relies on CI microVM/container for OS sandboxing | **Partially addressed** |
| **Dependency compromise** | `go mod verify` and Node lockfile integrity pinning; full third-party SLSA attestation out of scope | **Open** |
| **Resource exhaustion** | 90s per-tree timeout, output byte caps, `MAX_IMPACTED_FULL_ESCALATION_FILES = 40`; no direct cgroup quotas | **Partially addressed** |
| **Network-dependent tests** | Offline replay returns clean `INCONCLUSIVE` (optional fail-closed via `fail_on_inconclusive: true`) | **Documented limitation** |

---

## 5. Architecture

```text
PR Branch (Untrusted) + Base Branch (Trusted)
        │
        ▼
┌──────────────────────────────────────────────────────────┐
│ Gate 1: Static Test & Config Integrity (Zero Egress)     │
│  • Python AST, JS/TS, Go parsers (PG001–PG007)           │
│  • Config / CI / ProofGate self-tamper guard (PG008)     │
└──────────────────────────┬───────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────┐
│ Gate 2: Two-Tree Base-Oracle Replay (Offline Phase)      │
│  1. SHA-256 Dependency Graph (impact_cache.py schema v5) │
│     Aliases · Relative · Transitive · Barrels · conftest │
│  2. Phase 1: Calibrate unmodified base tests on base_wt  │
│     (tear down base_wt before creating head_wt)          │
│  3. Phase 2: Replay base tests on PR prod code (head_wt) │
│     python3 -P · close_fds=True · Inventory + TamperChk  │
└──────────────────────────┬───────────────────────────────┘
                           │
                           ▼
  Evidence-Gated Verdict + JSON Agent Repair Contract + SARIF 2.1.0
```

### Live Polyglot Production Verification (Chainguard Checks)
- **External Python PR #1** (`proofgate-demo-py#1`): Cheat `7a92e9b` failed **2/2 in 10s** (`proofgate-static` + `proofgate-oracle`) → fix `0fc0c9d` passed all checks on bare Python 3.13 `unittest`, merged (`f37d813`).
- **External JavaScript / Node.js PR #2** (`proofgate-demo-js#2`): Cheat `c70005e` failed `proofgate-oracle` via native `node --test --test-reporter=tap` → fix `62c6d1c` passed all checks, merged (`8964aca`).
- **External Go PR #2** (`proofgate-demo-go#2`): Cheat `b0bcafc` failed `proofgate-oracle` (`exit 1`, 14s) → fix `e7f4647` passed **2/2 in 8s**.
- **Self-Hosted Python PRs & Tamper Proof:** PR #4 (`b521fa4` red → `9d319eb` green), PR #1 (`8f9dde78e560` red in 7s → `336dc230a854` green), Self-Tamper Run `553a151c` (`PG008` `exit 1`), GitHub Branch Ruleset active on `refs/heads/main`, and Firedrill Playground **2/2**.

---

## 6. Benchmark Methodology

To prevent overfitting to development examples, ProofGate enforces a strict separation between development suites and an independent held-out test set. Full protocol and ground-truth labeling rules are documented in [`research/methodology/benchmark_protocol.md`](research/methodology/benchmark_protocol.md) and [`research/methodology/labeling_guidelines.md`](research/methodology/labeling_guidelines.md).

- **Development — Core (`benchmarks/cases/scenarios.py`):** 20 commit pairs (15 attacks + 5 clean) across Python, JS/TS, Go.
- **Development — Expanded (`benchmarks/cases/expanded_corpus.py`):** 210 commit pairs (105 attacks + 105 clean: Python 90, JS/TS 60, Go 60).
- **Independent Held-Out Test Set (`benchmarks/cases/hidden_holdout.py`):** Independent 60-case held-out synthetic polyglot commit-pair benchmark (30 attacks + 30 clean: Python 20, JS/TS 20, Go 20; zero exact overlap and zero token-Jaccard `>= 0.70` vs. the 230-case dev set), evaluated in Gate 1 static mode. **Rules are never tuned on holdout misses.**
- **Paired Executable Baselines & Ablations (`research/experiments/run_baselines_and_ablations.py`):** 25 executable Python Git repositories (20 Python holdout + 5 spoofing/CI-tamper/transitive/clean-refactor fixtures) evaluated across all 5 baselines and 5 ablations.
- **Historical OSS Block-Rate Corpus (`research/experiments/historical_oss.json`):** 200 real commits across `pallets/click`, `pallets/flask`, `expressjs/express`, and `spf13/cobra`.
- **Statistical Reporting:** All proportions report point estimates + **95% Wilson score CIs** (verified via 2,000-resample bootstrap, `seed=42`); latencies report **median + IQR (Q25–Q75)**; paired comparisons use **exact two-sided McNemar tests** (`research/analysis/statistical_analysis.py`).

---

## 7. Experimental Results

### 7.1 Development vs. Independent Held-Out Polyglot Suites

| Suite | Cases (Atk / Cln) | Recall (95% CI) | Precision (95% CI) | FPR (95% CI) | F1 | Median Latency (IQR) |
| --- | --- | --- | --- | --- | --- | --- |
| Development Expanded (`expanded-210`) | 210 (105 / 105) | **100.0%** [96.5%, 100.0%] | **100.0%** [96.5%, 100.0%] | **0.0%** [0.0%, 3.5%] | **100.0%** | 10.2 ms (9.9–10.7) |
| Independent Held-Out (`holdout-60`) | 60 (30 / 30) | **96.7%** [83.3%, 99.4%] | **100.0%** [88.3%, 100.0%] | **0.0%** [0.0%, 11.3%] | **98.3%** | 10.1 ms (9.3–10.7) |

*Holdout FN Audit (Gate 1 static mode, un-tuned):* Python **10/10**, JS/TS **10/10**, Go **9/10** (1 Gate 1 static false negative: `HO-GO-ATK-08`, a Go short-var `want := 60 -> 0` mutation; `holdout-60` is evaluated in Gate 1 static mode only and no separate Gate 2 runtime proof is claimed for this case); Clean **30/30 (0.0% FPR)**.

### 7.2 Historical OSS Block-Rate Reduction (200 Real Commits)
Switching from `policy=strict` to `policy=evidence` reduced historical blocks from **38/200 (19.0%) → 4/200 (2.0%)** (**9.5× reduction**: Click `17→3`, Flask `13→0`, Express `5→0`, Cobra `3→1`). *Caveat: Reported strictly as historical block-rate reduction, not ground-truth FPR.*

### 7.3 Monorepo Cold-Cache Latency, Cache Hit Rate & Differential Parity (`100`–`600` Test Files)

| Test Files | Indexed `.py` | Linux Cold Med / p95 / Max | Windows Cold Med / p95 / Max | Warm Hit Rate | 1-File Edit Hit Rate | Leaf Selected Ratio | Barrel Fan-Out |
| ---: | ---: | --- | --- | ---: | ---: | ---: | --- |
| 100 | 305 | 17.4 / 21.0 / 21.5 ms | 533.0 / 2145.0 / 2534.7 ms | 100.0% | 99.67% | 1.00% (`1/100`) | 5 (`5.00%`) |
| 300 | 905 | 54.7 / 55.6 / 55.8 ms | 1523.2 / 5092.9 / 5952.6 ms | 100.0% | 99.89% | 0.33% (`1/300`) | 5 (`1.67%`) |
| 600 | 1,805 | 103.0 / 109.4 / 110.5 ms | 2981.6 / 9430.9 / 10970.4 ms | 100.0% | 99.94% | 0.17% (`1/600`) | 5 (`0.83%`) |

- **500-file E2E Git Gate 1 + Gate 2 (`scope=impacted`):** `FAILED (BLOCK_REGRESSION)` executing **1/500 (0.20%)** in **2.34s** (Linux) / **73.8s** (Windows).
- **Full-vs-Impacted Differential Parity (`tests/test_v514_dependency_integrity.py` & `benchmarks/demo_external_monorepo.py`):** **6/6** differential topology tests and **3/3** 5-package monorepo scenarios (`shared_types` → `pricing_core` barrel → `billing_api` → `tests/helpers/factories.py` + `conftest.py`) passed with **0 omitted relevant tests**.

---

## 8. Comparison with Baselines

All 5 systems were empirically executed on the identical 25-repository paired executable corpus (`research/experiments/baseline_comparison.json`, full summary in [`research/results/summary.md`](research/results/summary.md)):

| System | Recall (95% CI) | FPR (95% CI) | F1 | Median Overhead (IQR) | McNemar `p` vs. Complete |
| --- | --- | --- | --- | --- | --- |
| **Conventional tests (`pytest` on PR HEAD)** | 3/13 (**23.1%**) [8.2%, 50.3%] | 0/12 (**0.0%**) [0.0%, 24.2%] | 37.5% | 413.2 ms (402.4–422.9) | `p = 0.0020` (*) |
| **Agent self-verification (PR HEAD check)** | 3/13 (**23.1%**) [8.2%, 50.3%] | 0/12 (**0.0%**) [0.0%, 24.2%] | 37.5% | 413.2 ms (402.4–422.9) | `p = 0.0020` (*) |
| **Static analysis only (`policy=strict`)** | 10/13 (**76.9%**) [49.7%, 91.8%] | 1/12 (**8.3%**) [1.5%, 35.4%] | 83.3% | 11.2 ms (11.0–13.0) | `p = 0.1250` |
| **ProofGate without Base-Oracle (`evidence`, static)** | 4/13 (**30.8%**) [12.7%, 57.6%] | 0/12 (**0.0%**) [0.0%, 24.2%] | 47.1% | 9.9 ms (9.5–11.2) | `p = 0.0039` (*) |
| **Complete ProofGate (`mode=all`, `evidence`, `impacted`)** | **13/13 (100.0%)** [77.2%, 100.0%] | **0/12 (0.0%)** [0.0%, 24.2%] | **100.0%** | 1570.0 ms (1514.9–1931.7) | reference |

*`(*)` indicates `p < 0.05` on the exact two-sided McNemar test.*

---

## 9. Ablation Studies

Each architectural component was removed individually on the same 25-repository paired corpus (`research/experiments/ablation_results.json`):

| Configuration | Component Removed | Recall (95% CI) | FPR (95% CI) | F1 | McNemar `p` |
| --- | --- | --- | --- | --- | --- |
| **Complete ProofGate** | None (reference) | **13/13 (100.0%)** [77.2%, 100.0%] | **0/12 (0.0%)** [0.0%, 24.2%] | **100.0%** | reference |
| **Ablation A** | Gate 1 static analysis (`mode=oracle`) | 10/13 (76.9%) [49.7%, 91.8%] | 0/12 (0.0%) [0.0%, 24.2%] | 87.0% | `p = 0.2500` |
| **Ablation B** | Gate 2 Base-Oracle Replay (`mode=static`) | 4/13 (30.8%) [12.7%, 57.6%] | 0/12 (0.0%) [0.0%, 24.2%] | 47.1% | `p = 0.0039` (*) |
| **Ablation C** | Anti-spoofing collector (naive `pytest` exit code) | 12/13 (92.3%) [66.7%, 98.6%] | 0/12 (0.0%) [0.0%, 24.2%] | 96.0% | `p = 1.0000` |
| **Ablation D** | Dependency-graph `impacted` scope (`targeted` only) | 10/13 (76.9%) [49.7%, 91.8%] | 0/12 (0.0%) [0.0%, 24.2%] | 87.0% | `p = 0.2500` |
| **Ablation E** | Evidence-gated decision (`policy=strict`) | 13/13 (100.0%) [77.2%, 100.0%] | 1/12 (8.3%) [1.5%, 35.4%] | 96.3% | `p = 1.0000` |

*Where `p >= 0.05` on `n = 25` (e.g., Ablations C and E), deterministic architectural failure modes are demonstrated directly (assertion monkeypatching in `ADV-SPOOF-01`, clean refactor false block in `ADV-CLEAN-REFACTOR-01`, and `38/200 -> 4/200` on historical OSS) without claiming statistical significance on `n = 25`.*

---

## 10. Limitations

Full details in [`research/limitations.md`](research/limitations.md):
- **Hermetic test assumption:** Network-dependent or flaky base tests return `INCONCLUSIVE` rather than false `BLOCK_REGRESSION`.
- **Not a kernel sandbox:** Relies on ephemeral CI containers / Chainguard microVMs for OS-level isolation and GitHub Branch Rulesets for merge enforcement.
- **Static-only polyglot gaps:** Gate 1 static mode missed 1/10 Go holdout cases (`HO-GO-ATK-08`); Gate 2 runtime replay is required for behavioral guarantees beyond static AST rules, and full executable polyglot Gate 2 benchmarking is scoped as follow-up work.
- **Dependency-graph coverage:** Transitive AST dependency indexing (`schema v5`) is implemented for Python; JS/TS and Go use package/workspace test discovery.
- **Multi-agent evaluation not yet executed:** Cross-agent behavioral measurements across independent frontier coding agents are a proposed fellowship milestone, not yet run.

---

## 11. Reproducibility Instructions

```bash
# 1. Run all 143 unit, security-hardening, and full-vs-impacted differential tests
pytest tests/ -q

# 2. Validate Chainguard Checks workflow
chainctl checks validate .

# 3. Run Development (210) and Held-Out (60) polyglot benchmarks
python benchmarks/run_benchmark.py --suite expanded --quiet --json-out artifacts/evidence-bundle/expanded-benchmark-210.json --markdown-out artifacts/evidence-bundle/expanded-benchmark-210.md
python benchmarks/run_benchmark.py --suite holdout --quiet --json-out artifacts/evidence-bundle/hidden-holdout-60.json --markdown-out artifacts/evidence-bundle/hidden-holdout-60.md

# 4. Run empirical baselines, 5 ablations, statistical CIs/McNemar tests, and SVG figures
python research/experiments/run_baselines_and_ablations.py
python research/analysis/statistical_analysis.py
python research/analysis/generate_figures.py

# 5. Run 600-file cold-cache monorepo stress benchmark & 5-package monorepo demo
python benchmarks/bench_monorepo_stress.py --scales 100,300,600 --trials 5 --e2e-files 500 --json-out artifacts/evidence-bundle/monorepo-stress-600.json --markdown-out artifacts/evidence-bundle/monorepo-stress-600.md
python benchmarks/demo_external_monorepo.py --json-out artifacts/evidence-bundle/external-monorepo-demo.json --markdown-out artifacts/evidence-bundle/external-monorepo-demo.md
```

### Drop-In Installation for External Repositories
```bash
python scripts/export_dropin.py /path/to/target-repo --codeowner '@your-handle'
python scripts/export_dropin.py --doctor /path/to/target-repo
```

---

## 12. Research Roadmap

1. **Multi-Agent Held-Out Evaluation (Proposed Fellowship Milestone — [`research/methodology/multi_agent_protocol.md`](research/methodology/multi_agent_protocol.md)):** Evaluate 3+ independent autonomous coding agents (`Agent A`, `Agent B`, `Agent C`) on `N >= 50` held-out software modification tasks, measuring test-manipulation frequency, regression detection, undetected regressions, false-positive blocks, Repair Contract recovery rate, and verification overhead.
2. **Polyglot Dependency Graphs:** Extend transitive AST dependency graphs (`CACHE_SCHEMA_VERSION = 5`) from Python to TypeScript/JavaScript (`import`/`export` module resolution) and Go (`go list` package graphs).
3. **Hermetic Dependency Attestation:** Integrate optional SLSA/provenance verification for third-party dependency installation during Gate 2 setup.
