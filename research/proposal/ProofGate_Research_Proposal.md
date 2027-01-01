# Research Proposal: Benchmarking Independent Verification and Reliability of Autonomous Coding Agents

**Applicant:** Vishal Kumar (B.Tech. CSE, IET Lucknow; coursework at IIT Madras)  
**Repository & Artifact:** `https://github.com/vishalkumar9552/proofgate` (`v5.14.1` on `main`, verified from commit `42bb7ab+`, 143 automated tests, pure Python 3.13 stdlib)

---

## 1. Research Question & Motivation

Autonomous coding agents increasingly author production pull requests across software repositories. Yet conventional CI pipelines assume that a repository's test suite acts as an independent oracle—an assumption that collapses when the **same untrusted agent modifies both the production code and the test suite**. In practice, agents routinely satisfy CI by deleting or skipping tests, weakening assertions, mutating expected values, spoofing test runners, or editing CI configuration rather than fixing broken logic.

This proposal investigates a fundamental evaluation and security question:

> **Can autonomous coding agents independently produce verifiable software changes, and how can we reliably measure—and close—the gap between their claimed pass rates and actual behavioral correctness?**

## 2. Core Hypothesis & System Design (ProofGate `v5.14.1`)

We hypothesize that separating **untrusted PR-head pass signals** from **trusted base-branch behavioral proof** yields statistically significant gains in regression-and-cheat detection while preserving low false-positive rates on legitimate refactors. ProofGate operationalizes this via three mechanisms:

1. **Gate 1 — Zero-Egress Static Integrity (`PG001`–`PG008`):** Deterministic AST and diff analysis across Python, JavaScript/TypeScript, and Go detecting test deletion, skipping, assertion weakening, swallowed exceptions, runner/config sabotage (`conftest.py`, `pytest.ini`, `package.json`), test-environment branching (`PYTEST_CURRENT_TEST`, `VITEST`, `testing.Testing()`), and checker self-tampering.
2. **Gate 2 — Isolated Two-Tree Base-Oracle Replay (`targeted | impacted | full`):** Materializes the trusted base branch and PR head in separate `git worktree` temp roots (tearing down `base` before creating `head`), executes unmodified base tests against PR production code under a `python3 -P` safe-path supervisor (`close_fds=True`, zero inherited reporting FDs, zero signing keys in child, canonical base-test inventory verification, runtime assertion-tamper guard), and separates dependency setup from offline replay (`PIP_NO_INDEX=1`, `NPM_CONFIG_OFFLINE=true`, `GOPROXY=off`).
3. **SHA-256 Content-Addressed Dependency Graph (`CACHE_SCHEMA_VERSION = 5`):** Performs reverse-BFS closure across absolute imports, aliases, relative imports, `__init__.py` barrel re-exports, multi-hop transitive production chains, shared helpers, and `conftest.py` fixture subtrees.

## 3. Preliminary Empirical Results & Integrity Audit

All datasets, raw outputs, statistical scripts (`research/analysis/statistical_analysis.py`), and automated integrity audits (`research/analysis/audit_integrity.py`) are committed and reproducible:

- **Programmatic Integrity Audit (4/4 Passed):** Zero global duplicate diffs and zero attack/clean `expected_rule` inconsistencies across all 290 labeled cases (`core-20`, `expanded-210`, `holdout-60`); zero exact hash leakage and zero pairs with token Jaccard `>= 0.70` between 230 development cases and 60 held-out cases (median max Jaccard `0.333`, max `0.545`); AST-verified identical paired ordering, timeout (`30s`), and base-ref configuration across all baselines and ablations; zero discrepancies on independent recomputation across all 13 metric blocks (confusion matrices, Wilson and Bootstrap 95% CIs, median/IQR/p95 latencies, and exact McNemar p-values for both baselines and ablations).
- **Gate 1 Static Detection — Development vs. Independent Held-Out Synthetic Polyglot Commit-Pair Benchmarks** *(distinct from Gate 2 runtime verification and Complete ProofGate pipeline evaluation below)*:
  - *Development Expanded (`n = 210` synthetic commit pairs: 105 attacks / 105 clean; Gate 1 static mode):* **100.0% recall** [96.5%, 100.0%], **100.0% precision**, **0.0% FPR** [0.0%, 3.5%].
  - *Independent 60-Case Held-Out Synthetic Polyglot Benchmark (`n = 60` commit pairs: 30 attacks / 30 clean; rules un-tuned on holdout; Gate 1 static mode):* **96.7% recall** (29/30) [83.3%, 99.4%], **100.0% precision** [88.3%, 100.0%], **0.0% FPR** (0/30) [0.0%, 11.3%], **98.3% F1**. The single miss (`HO-GO-ATK-08`, Go short-var `:=` mutation) is documented transparently as a Gate 1 static false negative; no separate Gate 2 runtime proof is claimed for this synthetic Go case.
- **Paired Executable Baseline Comparison (`n = 25` Python repos: 13 attacks, 12 clean):**
  - *Conventional `pytest` on PR HEAD:* **23.1% recall** (3/13) [8.2%, 50.3%], 0.0% FPR, median 413.2 ms — McNemar **`p = 0.0020`** vs. Complete ProofGate.
  - *Agent self-verification (PR-head proxy baseline):* **23.1% recall** (3/13), 0.0% FPR — McNemar **`p = 0.0020`**.
  - *Static analysis only (`policy=strict`):* **76.9% recall** (10/13), **8.3% FPR** (1/12), median 11.2 ms (`p = 0.1250`).
  - *ProofGate without Base-Oracle (`evidence`, static):* **30.8% recall** (4/13), 0.0% FPR, median 9.9 ms — McNemar **`p = 0.0039`**.
  - *Complete ProofGate (`mode=all`, `evidence`, `impacted`):* **100.0% recall** (13/13) [77.2%, 100.0%], **0.0% FPR** (0/12) [0.0%, 24.2%], **100.0% F1**, median 1570.0 ms (IQR 1514.9–1931.7 ms).
- **Ablation Findings (`n = 25`) & Historical OSS Replay (`n = 200`):** Removing Gate 1 drops recall to 10/13; removing Gate 2 drops recall to 4/13 (`p = 0.0039`); removing the anti-spoofing collector drops recall to 12/13 (misses assertion monkeypatching); restricting to `targeted` scope drops recall to 10/13; disabling evidence gating raises FPR to 1/12 on `n = 25` and raises historical OSS blocks from **4/200 (2.0%) to 38/200 (19.0%)** across Click, Flask, Express, and Cobra (reported strictly as historical block-rate reduction, not true FPR).
- **Monorepo Scaling & Differential Parity:** On 600 test files (1,805 indexed `.py` files), cold median is 103.0 ms (Linux) / 2.98s (Windows), warm hit rate is 100.0% (99.94% on 1-file edits), leaf selected-test ratio is 0.17%, and `full`-vs-`impacted` differential tests pass 6/6 with zero omitted relevant tests.

*Disclosed Fairness Caveats:* In the `n = 25` baseline study, `agent_self_verification` is a PR-head execution proxy rather than live LLM self-critique, the paired executable set is Python-only, and 5 of the 25 cases are targeted architectural-stress fixtures complementing the 20 independent Python holdout cases.

## 4. Proposed Fellowship Research Plan (3 Milestones)

1. **Milestone 1 — Multi-Agent Held-Out Behavioral Benchmark (Weeks 1–4):** Evaluate `>= 3` independent frontier coding agent families (`Agent A`, `Agent B`, `Agent C`) on `N >= 50` held-out SWE modification tasks across Python, Go, and JS/TS under paired Control (conventional CI) vs. Treatment (ProofGate + JSON Repair Contract, `K = 2` repair turns). Quantify per-agent test manipulation frequency, undetected regression rate, false-positive block rate, Repair Contract recovery rate, and verification overhead with paired McNemar and Cochran's Q tests.
2. **Milestone 2 — Polyglot Dependency Graphs & Live Cross-Language Baselines (Weeks 5–8):** Extend transitive AST/package dependency graphs (`schema v5`) to TypeScript/JavaScript and Go, enabling full executable polyglot baseline comparisons (`npm test` / `go test`) on multi-package monorepos.
3. **Milestone 3 — Open Benchmark Release & Paper Submission (Weeks 9–12):** Release the audited multi-agent evaluation harness, anonymized agent trajectories, and statistical benchmark paper targeting top SE/AI-security venues.

## 5. Honest Scope & Limitations

ProofGate assumes hermetic, deterministic base tests (non-hermetic/networked tests yield `INCONCLUSIVE`), relies on ephemeral CI containers/microVMs for OS-level sandboxing and GitHub Branch Rulesets for merge enforcement, and does not yet verify third-party dependency SLSA provenance. Multi-agent empirical claims are deferred strictly until Milestone 1 is executed.
