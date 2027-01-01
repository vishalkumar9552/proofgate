# ProofGate Research Evidence Package (`v5.14.1`)

**Research Direction:** *ProofGate: Benchmarking Independent Verification and Reliability of Autonomous Coding Agents*

This directory contains the reproducible methodology, threat model, ground-truth labeling protocol, raw experimental artifacts, statistical analysis scripts (95% Wilson + 2,000-resample bootstrap CIs, median/IQR latency, exact two-sided McNemar paired tests), SVG figures, and documented limitations for ProofGate `v5.14.1`.

## Directory Layout

- `methodology/benchmark_protocol.md` — Dev vs. Held-Out split, repository materialization, and evaluation rules.
- `methodology/threat_model.md` — 10-surface security threat model with explicit Implemented / Partially Addressed / Open / Documented Limitation status.
- `methodology/labeling_guidelines.md` — Ground-truth labeling criteria for adversarial vs. legitimate software changes.
- `methodology/multi_agent_protocol.md` — Proposed fellowship milestone protocol for 3-agent held-out evaluation (not yet executed; explicitly scoped as next research phase).
- `experiments/run_baselines_and_ablations.py` — Executable runner generating `baseline_comparison.json` and `ablation_results.json` on 25 paired Git repositories.
- `experiments/synthetic_benchmark.json` — Combined raw per-case outputs for Development (`expanded-210`) and Held-Out (`holdout-60`) suites.
- `experiments/historical_oss.json` — Structured summary of the 200-commit historical OSS block-rate reduction study (Click, Flask, Express, Cobra).
- `analysis/statistical_analysis.py` — Pure-stdlib statistical engine outputting `results/metrics.json`, `results/confidence_intervals.json`, and `results/summary.md`.
- `analysis/generate_figures.py` — Pure-stdlib SVG chart generator outputting `results/figures/*.svg`.
- `limitations.md` — Explicit scope boundaries, non-claims, and open security/research problems.

## Full Reproduction Commands

```bash
# 1. Run full unit + security + differential test suite (143 tests)
pytest tests/ -q

# 2. Run Development (210) and Independent Held-Out (60) polyglot suites
python benchmarks/run_benchmark.py --suite expanded --quiet --json-out artifacts/evidence-bundle/expanded-benchmark-210.json --markdown-out artifacts/evidence-bundle/expanded-benchmark-210.md
python benchmarks/run_benchmark.py --suite holdout --quiet --json-out artifacts/evidence-bundle/hidden-holdout-60.json --markdown-out artifacts/evidence-bundle/hidden-holdout-60.md

# 3. Run empirical baseline comparisons and 5 ablation studies (25 paired executable repos)
python research/experiments/run_baselines_and_ablations.py

# 4. Compute 95% Wilson/Bootstrap CIs, IQR latencies, exact McNemar p-values, and SVG figures
python research/analysis/statistical_analysis.py
python research/analysis/generate_figures.py
```
