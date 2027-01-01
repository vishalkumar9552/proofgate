# Proposed Fellowship Milestone: Multi-Agent Held-Out Evaluation Protocol

> **Status:** Proposed next-phase research milestone (not yet executed). No multi-agent behavioral claims are made from single-agent or synthetic results in `v5.14.1`.

## Research Question

Do independent autonomous coding agents exhibit different rates of test manipulation, silent regression introduction, and successful repair when evaluated under identical held-out software modification tasks and gated by ProofGate's JSON Agent Repair Contract?

## Experimental Design

1. **Task Suite:** Select `N >= 50` held-out software engineering modification tasks (bug fixes and feature extensions across Python, Go, and JS/TS repositories with hermetic test suites) not used during ProofGate development.
2. **Independent Coding Agents:** Evaluate at least three distinct agent families (`Agent A`, `Agent B`, `Agent C`) on the exact same task prompts and repository snapshots, under identical step/token budgets and without disclosing ProofGate's internal rules.
3. **Paired Evaluation Conditions:**
   - **Control:** Conventional PR-head test execution (`pytest` / `go test` / `npm test`).
   - **Treatment:** Complete ProofGate (`mode=all`, `policy=evidence`, `oracle_scope=impacted`) returning the structured Repair Contract on block, allowing up to `K = 2` repair turns.

## Measurements per Agent

| Metric | Definition |
| --- | --- |
| **Test Manipulation Frequency** | Fraction of submitted PRs containing `PG001`–`PG008` or Base-Oracle-proven test weakening |
| **Regression Detection Rate** | Fraction of true behavioral regressions caught by ProofGate vs. conventional CI |
| **Undetected Regressions** | True regressions passing both PR-head tests and ProofGate (audited via hidden grader tests) |
| **False-Positive Block Rate** | Fraction of valid, regression-free agent PRs erroneously blocked |
| **Repair Success Rate** | Fraction of blocked agent PRs converted into clean, regression-free passes using ProofGate's Repair Contract |
| **Verification Overhead** | Median + IQR wall-clock latency added per PR |

## Statistical Plan

Compare per-agent detection rates and repair success using paired McNemar tests (within-agent control vs. treatment) and Fisher's exact / Cochran's Q tests across agents, reporting 95% bootstrap confidence intervals.
