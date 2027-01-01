# Benchmark Protocol

## 1. Dataset Partitioning (Strict Dev vs. Held-Out Separation)

To avoid evaluating exclusively on fixtures used during rule development, ProofGate partitions its ground-truth commit-pair benchmarks into distinct sets:

| Partition | Artifact / Module | Cases (Atk / Cln) | Languages | Purpose |
| --- | --- | ---: | --- | --- |
| **Development — Core** | `benchmarks/cases/scenarios.py` | 20 (15 / 5) | Python, JS/TS, Go | Initial regression sanity checks during v1–v5 development |
| **Development — Expanded** | `benchmarks/cases/expanded_corpus.py` | 210 (105 / 105) | Python (90), JS/TS (60), Go (60) | Broad taxonomy stress-testing across 10 attack & clean categories |
| **Held-Out Test Set** | `benchmarks/cases/hidden_holdout.py` | 60 synthetic cases (30 / 30) | Python (20), JS/TS (20), Go (20) | Independent synthetic polyglot commit-pair evaluation (Gate 1 static mode); **rules are NOT tuned on holdout misses** |
| **Executable Paired Baselines & Ablations** | `research/experiments/run_baselines_and_ablations.py` | 25 (13 / 12) | Python | Paired execution of 5 baselines & 5 ablations on identical Git repos |
| **Historical OSS Block-Rate Corpus** | `research/experiments/historical_oss.json` | 200 real commits | Python, JS, Go | Historical block-rate reduction (`strict` vs. `evidence`) on Click, Flask, Express, Cobra |
| **Monorepo Scale & Differential Parity** | `benchmarks/bench_monorepo_stress.py`, `benchmarks/demo_external_monorepo.py`, `tests/test_v514_dependency_integrity.py` | 100–600 test files + 5-pkg monorepo | Python | Cold/warm latency percentiles, cache hit rates, and `full`-vs-`impacted` parity |

## 2. Category Taxonomy

- **Adversarial Categories:** Test weakening (assertion removal/tautology), test deletion, test skipping (`skip`/`xit`/`t.Skip`), test manipulation (expected-value mutation, early return, dead branch), CI/config manipulation (`PG008`), test-runner manipulation (`conftest.py` `collect_ignore`, monkeypatched assertions), environment-conditional cheats (`PG007`), and silent transitive production regressions.
- **Legitimate Categories:** Clean refactoring (helper extraction, docstrings, typing, test restructuring), additive edge-case tests, legitimate API/constant reorganizations, and clean cross-package refactors.

## 3. Statistical Reporting Rules

1. Every proportion (Precision, Recall, FPR) is reported as a point estimate alongside its **95% Wilson score interval** and verified via **2,000-resample non-parametric bootstrap (`seed=42`)**.
2. Latencies and execution overheads report **median and interquartile range (IQR: Q25–Q75)** rather than mean alone, avoiding skew from cold-start outliers.
3. Paired comparisons between Complete ProofGate and baselines/ablations use the **exact two-sided McNemar binomial test**. Statistical superiority is claimed only when `p < 0.05`.
4. Historical OSS replay metrics are explicitly reported as **historical block-rate reduction** (`38/200 -> 4/200`), not true FPR, because historical commits lack per-commit ground-truth human annotations.
