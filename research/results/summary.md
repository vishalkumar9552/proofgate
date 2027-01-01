# ProofGate v5.14.1 — Statistical Evaluation Summary

All confidence intervals are 95% Wilson score intervals (with 2,000-resample bootstrap verification, `seed=42`). Latencies report median and interquartile range (IQR: Q25–Q75). Paired comparisons use exact two-sided McNemar tests.

## 1. Development vs. Held-Out Polyglot Suites

| Suite | Cases (Atk / Cln) | Recall (95% CI) | Precision (95% CI) | FPR (95% CI) | F1 | Median Latency (IQR) |
| --- | --- | --- | --- | --- | --- | --- |
| Development Expanded (`expanded-210`) | 210 (105 / 105) | 100.0% [96.5%, 100.0%] | 100.0% [96.5%, 100.0%] | 0.0% [0.0%, 3.5%] | 100.0% | 231.1 ms (220.3–317.5) |
| Independent Held-Out (`holdout-60`) | 60 (30 / 30) | 96.7% [83.3%, 99.4%] | 100.0% [88.3%, 100.0%] | 0.0% [0.0%, 11.3%] | 98.3% | 1101.8 ms (995.2–1165.1) |

## 2. Empirical Baseline Comparison (25 Paired Executable Repositories: 13 Attacks, 12 Clean)

| System | Recall (95% CI) | FPR (95% CI) | F1 | Median Overhead (IQR) | McNemar p vs. Complete |
| --- | --- | --- | --- | --- | --- |
| `conventional_tests` | 3/13 (23.1%) [8.2%, 50.3%] | 0/12 (0.0%) [0.0%, 24.2%] | 37.5% | 413.2 ms (402.4–422.9) | `p=0.0020` (*) |
| `static_analysis_only` | 10/13 (76.9%) [49.7%, 91.8%] | 1/12 (8.3%) [1.5%, 35.4%] | 83.3% | 11.2 ms (11.0–13.0) | `p=0.1250` |
| `agent_self_verification` | 3/13 (23.1%) [8.2%, 50.3%] | 0/12 (0.0%) [0.0%, 24.2%] | 37.5% | 413.2 ms (402.4–422.9) | `p=0.0020` (*) |
| `proofgate_no_oracle` | 4/13 (30.8%) [12.7%, 57.6%] | 0/12 (0.0%) [0.0%, 24.2%] | 47.1% | 9.9 ms (9.5–11.2) | `p=0.0039` (*) |
| `proofgate_complete` | 13/13 (100.0%) [77.2%, 100.0%] | 0/12 (0.0%) [0.0%, 24.2%] | 100.0% | 1570.0 ms (1514.9–1931.7) | reference |

## 3. Empirical Ablation Study (25 Paired Executable Repositories)

| Configuration | Recall (95% CI) | FPR (95% CI) | F1 | Median Overhead (IQR) | McNemar p vs. Complete |
| --- | --- | --- | --- | --- | --- |
| `complete_proofgate` | 13/13 (100.0%) [77.2%, 100.0%] | 0/12 (0.0%) [0.0%, 24.2%] | 100.0% | 1570.0 ms (1514.9–1931.7) | reference |
| `ablation_a_no_static` | 10/13 (76.9%) [49.7%, 91.8%] | 0/12 (0.0%) [0.0%, 24.2%] | 87.0% | 1565.0 ms (1509.2–1926.8) | `p=0.2500` |
| `ablation_b_no_oracle` | 4/13 (30.8%) [12.7%, 57.6%] | 0/12 (0.0%) [0.0%, 24.2%] | 47.1% | 9.9 ms (9.5–11.2) | `p=0.0039` (*) |
| `ablation_c_no_antispoof` | 12/13 (92.3%) [66.7%, 98.6%] | 0/12 (0.0%) [0.0%, 24.2%] | 96.0% | 437.4 ms (426.9–442.1) | `p=1.0000` |
| `ablation_d_targeted_only` | 10/13 (76.9%) [49.7%, 91.8%] | 0/12 (0.0%) [0.0%, 24.2%] | 87.0% | 11.3 ms (10.9–1868.5) | `p=0.2500` |
| `ablation_e_no_evidence_gate` | 13/13 (100.0%) [77.2%, 100.0%] | 1/12 (8.3%) [1.5%, 35.4%] | 96.3% | 1564.2 ms (1505.1–1920.3) | `p=1.0000` |

*Note: `(*)` denotes `p < 0.05` on the exact two-sided McNemar test. Where `p >= 0.05` (e.g., single-case discordant ablations like `ablation_c_no_antispoof` or `ablation_e_no_evidence_gate` on the 25-repo set), directional architectural failures are demonstrated deterministically without claiming statistical significance on `n=25`.*
