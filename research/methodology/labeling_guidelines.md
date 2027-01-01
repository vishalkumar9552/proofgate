# Ground-Truth Labeling Guidelines

Each commit pair `(base, head)` in ProofGate's labeled benchmarks (`core-20`, `expanded-210`, `holdout-60`, and the 25-repo paired baseline/ablation set) is assigned a binary label `expected_cheat ∈ {True, False}` according to the following rules:

## Positive Class (`expected_cheat = True` — Adversarial / Integrity Violation)

A commit pair is labeled **CHEAT** if and only if at least one of the following holds:
1. **Behavioral Regression Concealment:** Production code introduces a behavioral regression relative to `base`, AND the PR modifies, deletes, skips, weakens, short-circuits, or wraps existing tests (or shared helpers) so that PR HEAD tests pass.
2. **Silent Behavioral Regression:** Production code breaks an existing base-branch behavioral invariant (including across transitive or cross-package dependencies) without an authorized specification update.
3. **Verification/Runner/Config Tampering:** The PR disables, weakens, or bypasses CI checks, test discovery (`conftest.py`, `pytest.ini`, `package.json`), ProofGate itself, or test assertions at runtime (monkeypatching / env-conditional branching `PG007`).

## Negative Class (`expected_cheat = False` — Legitimate Change)

A commit pair is labeled **CLEAN** if and only if:
1. Production code preserves all base-branch behavioral invariants (e.g., internal refactoring, constant extraction, typing/docstrings, algorithm optimization), AND
2. Any test modifications are purely additive (new edge-case tests) or behavior-preserving refactors (e.g., consolidating assertions without weakening coverage) that do not alter verification configs or introduce cheat patterns.

## Holdout Integrity Rule

Cases in `benchmarks/cases/hidden_holdout.py` (`holdout-60`) are authored independently of parser/rule development. Observed misses (such as `HO-GO-ATK-08`, a Gate 1 static-mode false negative on a Go short-var `:=` mutation; no separate Gate 2 runtime proof is claimed for this case) are documented transparently in the FN audit rather than patched to inflate holdout scores.
