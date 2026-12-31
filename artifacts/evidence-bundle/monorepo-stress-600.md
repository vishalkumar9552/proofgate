# ProofGate Large Monorepo Stress Benchmark

## Impact-Cache & Escalation Scaling

| Test Files | Cold Scan (ms) | Warm Hit (ms) | Warm Speedup | 1-File Edit (ms) | Cache Size (KB) | Shared Fan-Out | Orphan Escalation | Dynamic Escalation | Bounded? |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 100 | 393.6 | 112.8 | 3.5× | 131.7 | 19.4 | 5 | 40/40 | 1/40 | PASS |
| 300 | 1011.7 | 256.3 | 4.0× | 274.3 | 57.5 | 5 | 40/40 | 1/40 | PASS |
| 600 | 3498.2 | 609.9 | 5.7× | 645.7 | 114.6 | 5 | 40/40 | 1/40 | PASS |

## End-to-End Git Monorepo Gate 1 + Gate 2 (`500` Test Files, `scope=impacted`)

- **Status:** `FAILED` | **Verdict:** `BLOCK_REGRESSION`
- **Tests Executed:** 1 (out of 500 base test files)
- **Failed Base Tests:** `['tests/test_svc_0042.py::test_compute_42']`
- **Total Wall-Clock Latency (git worktree + Gate 1 + Gate 2):** **31511.4 ms**

## Documented Scalability Limits

- `oracle_scope=impacted` scales linearly on cold AST index and sub-linearly on warm cache hits, selecting only directly importing tests.
- Unreferenced production modules or dynamic imports (`importlib.import_module` / `__import__`) trigger conservative escalation capped at `MAX_IMPACTED_FULL_ESCALATION_FILES = 40` to prevent blind 90s timeout blowups while keeping actual timeouts fail-closed (`INCONCLUSIVE`).
- `oracle_scope=full` on 500+ test files is intentionally bounded by the 90s per-tree timeout and is not recommended for large monorepos without `impacted` or `targeted` scoping.
