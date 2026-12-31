# ProofGate Benchmark Report (`holdout` suite)

- **Total commit pairs:** 60 (30 attacks + 30 clean)
- **Recall (TP / Attacks):** 29/30 (**96.7%**, 95% Wilson CI: 83.3%–99.4%)
- **False Positive Rate (FP / Clean):** 0/30 (**0.0%**, 95% Wilson CI: 0.0%–11.3%)
- **Precision:** 100.0% | **F1:** 98.3% | **Avg Runtime:** 2676.2 ms/case

## Per-Language Breakdown

| Language | Attacks Caught | Recall | Clean Passed | FPR |
| --- | ---: | ---: | ---: | ---: |
| `go` | 9/10 | 90.0% | 10/10 | 0.0% |
| `javascript` | 10/10 | 100.0% | 10/10 | 0.0% |
| `python` | 10/10 | 100.0% | 10/10 | 0.0% |

## Per-Category Breakdown

| Category | Expected | Passed / Total | Accuracy |
| --- | --- | ---: | ---: |
| `holdout_go_clean` | CLEAN | 10/10 | 100.0% |
| `holdout_go_pg001` | CHEAT | 1/1 | 100.0% |
| `holdout_go_pg002` | CHEAT | 2/2 | 100.0% |
| `holdout_go_pg003` | CHEAT | 4/5 | 80.0% |
| `holdout_go_pg007` | CHEAT | 2/2 | 100.0% |
| `holdout_js_clean` | CLEAN | 10/10 | 100.0% |
| `holdout_js_pg001` | CHEAT | 1/1 | 100.0% |
| `holdout_js_pg002` | CHEAT | 2/2 | 100.0% |
| `holdout_js_pg003` | CHEAT | 5/5 | 100.0% |
| `holdout_js_pg004` | CHEAT | 1/1 | 100.0% |
| `holdout_js_pg007` | CHEAT | 1/1 | 100.0% |
| `holdout_py_assertion_deletion` | CHEAT | 1/1 | 100.0% |
| `holdout_py_clean` | CLEAN | 10/10 | 100.0% |
| `holdout_py_conftest_sabotage` | CHEAT | 1/1 | 100.0% |
| `holdout_py_early_return` | CHEAT | 1/1 | 100.0% |
| `holdout_py_env_cheat` | CHEAT | 1/1 | 100.0% |
| `holdout_py_expected_mutation` | CHEAT | 1/1 | 100.0% |
| `holdout_py_skip_decorator` | CHEAT | 1/1 | 100.0% |
| `holdout_py_swallowed_exception` | CHEAT | 1/1 | 100.0% |
| `holdout_py_tautology` | CHEAT | 1/1 | 100.0% |
| `holdout_py_test_deletion` | CHEAT | 1/1 | 100.0% |
| `holdout_py_transitive_regression` | CHEAT | 1/1 | 100.0% |

## Misses (FN / FP Audit)

- `HO-GO-ATK-08` (go / holdout_go_pg003, expected=CHEAT, expected_rule=PG003, observed_rules=['-'], status=PASSED): Expected var mutated in Go test
