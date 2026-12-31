# ProofGate External Multi-Package Monorepo Demonstration

Repository topology: 5 packages (`shared_types` -> `pricing_core` barrel -> `billing_api` relative + aliased -> `tests/helpers/factories.py` + `tests/billing/conftest.py`, plus unrelated `notifications` and `analytics` packages).

| Scenario | Expected | `full` Status / Tests | `impacted` Status / Tests | Differential Parity | Pruned Unrelated? | `impacted` Latency (ms) |
| --- | --- | --- | --- | --- | --- | ---: |
| `cross_package_transitive_cheat` | BLOCK | `FAILED` (4) | `FAILED` (2) | PASS | YES | 33944.6 |
| `shared_helper_and_prod_cheat` | BLOCK | `FAILED` (4) | `FAILED` (2) | PASS | YES | 38593.7 |
| `clean_cross_package_refactor` | PASS | `PASSED` (4) | `PASSED` (2) | PASS | YES | 23596.6 |
