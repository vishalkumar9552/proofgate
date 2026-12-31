# ProofGate Large Monorepo Cold-Cache & Dependency Graph Benchmark

## Cold-Cache & Warm-Cache Latency Distribution (Full Dependency Graph Indexing)

| Test Files | Indexed `.py` Files | Cold Median (ms) | Cold p95 (ms) | Cold Max (ms) | Warm Median (ms) | Warm Hit Rate | 1-File Edit Hit Rate | Leaf Selected Ratio | Barrel Fan-Out | Cache (KB) | Bounded? |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 100 | 305 | 533.0 | 2145.0 | 2534.7 | 479.9 | 100.0% | 99.67% | 1.00% | 5 (5.00%) | 46.9 | PASS |
| 300 | 905 | 1523.2 | 5092.9 | 5952.6 | 1339.9 | 100.0% | 99.89% | 0.33% | 5 (1.67%) | 138.7 | PASS |
| 600 | 1805 | 2981.6 | 9430.9 | 10970.4 | 2630.5 | 100.0% | 99.94% | 0.17% | 5 (0.83%) | 276.4 | PASS |

## End-to-End Git Monorepo Gate 1 + Gate 2 (`500` Test Files, `scope=impacted`)

- **Status:** `FAILED` | **Verdict:** `BLOCK_REGRESSION`
- **Tests Executed:** 1 / 500 (**0.20% selected-test ratio**)
- **Failed Base Tests:** `['tests/test_svc_0042.py::test_compute_42']`
- **Total Wall-Clock Latency (git worktree + Gate 1 + Gate 2):** **73809.1 ms**

## Documented Scalability Limits

- `oracle_scope=impacted` builds a SHA-256 content-addressed full Python dependency graph (`CACHE_SCHEMA_VERSION = 5`) resolving aliases, relative imports, `__init__.py` barrel re-exports, transitive production chains, shared helpers, and `conftest.py` subtrees.
- Unreferenced production modules or dynamic imports (`importlib.import_module` / `__import__`) trigger conservative escalation capped at `MAX_IMPACTED_FULL_ESCALATION_FILES = 40` to prevent blind 90s timeout blowups while keeping actual timeouts fail-closed (`INCONCLUSIVE`).
- `oracle_scope=full` on 500+ test files is intentionally bounded by the 90s per-tree timeout and is not recommended for large monorepos without `impacted` or `targeted` scoping.
