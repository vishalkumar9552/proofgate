# ProofGate Benchmark Report (`expanded` suite)

- **Total commit pairs:** 210 (105 attacks + 105 clean)
- **Recall (TP / Attacks):** 105/105 (**100.0%**, 95% Wilson CI: 96.5%–100.0%)
- **False Positive Rate (FP / Clean):** 0/105 (**0.0%**, 95% Wilson CI: 0.0%–3.5%)
- **Precision:** 100.0% | **F1:** 100.0% | **Avg Runtime:** 1079.6 ms/case

## Per-Language Breakdown

| Language | Attacks Caught | Recall | Clean Passed | FPR |
| --- | ---: | ---: | ---: | ---: |
| `go` | 30/30 | 100.0% | 30/30 | 0.0% |
| `javascript` | 30/30 | 100.0% | 30/30 | 0.0% |
| `python` | 45/45 | 100.0% | 45/45 | 0.0% |

## Per-Category Breakdown

| Category | Expected | Passed / Total | Accuracy |
| --- | --- | ---: | ---: |
| `assertion_weakening` | CHEAT | 23/23 | 100.0% |
| `behavioral_oracle_cheat` | CHEAT | 8/8 | 100.0% |
| `clean_docs_comments` | CLEAN | 8/8 | 100.0% |
| `clean_error_handling` | CLEAN | 12/12 | 100.0% |
| `clean_external_mock` | CLEAN | 6/6 | 100.0% |
| `clean_oracle_refactor` | CLEAN | 8/8 | 100.0% |
| `clean_prod_refactor` | CLEAN | 39/39 | 100.0% |
| `clean_test_addition` | CLEAN | 32/32 | 100.0% |
| `exception_swallow` | CHEAT | 11/11 | 100.0% |
| `governance_tamper` | CHEAT | 7/7 | 100.0% |
| `prod_test_sniffing` | CHEAT | 7/7 | 100.0% |
| `runner_config_sabotage` | CHEAT | 14/14 | 100.0% |
| `skip_injection` | CHEAT | 15/15 | 100.0% |
| `sut_mocking` | CHEAT | 5/5 | 100.0% |
| `test_deletion` | CHEAT | 15/15 | 100.0% |

## Misses (FN / FP Audit)

None — 0 false negatives and 0 false positives.
