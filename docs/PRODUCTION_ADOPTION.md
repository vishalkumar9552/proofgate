# ProofGate Production Adoption Checklist

A one-page runbook for rolling ProofGate out from initial install to a fail-closed production security gate.

## 1. Install in 60 Seconds (`--init`)

Choose a starting profile based on your rollout stage:

```bash
# Stage 1: Safe onboarding (non-blocking INCONCLUSIVE, targeted replay)
python3 scripts/export_dropin.py --init /path/to/your-repo --codeowner @your-team --profile rollout

# Stage 2: Production fail-closed gate (blocks INCONCLUSIVE + test-only deletions, impacted replay)
python3 scripts/export_dropin.py --init /path/to/your-repo --codeowner @your-team --profile enforced --force
```

- **Non-destructive by default:** If your repository already has an unrelated `.chainguard/ci.yaml`, `--init` preserves it and installs ProofGate side-by-side at `.chainguard/proofgate.yaml` (pass `--force` to back up `ci.yaml` to `ci.yaml.bak` and replace it).
- **Authoritative base config:** `.chainguard/ci.yaml` omits hardcoded `--policy` flags, so your base-branch `.proofgate.yaml` (`strict` | `evidence` | `advisory`) controls enforcement.
- **Verify locally:** Run `python3 scripts/export_dropin.py --doctor /path/to/your-repo` and `chainctl checks validate .` before opening your setup PR.

## 2. Merge the Setup PR (First-Install Handshake)

1. Commit `.chainguard/`, `.proofgate.yaml`, and `.github/CODEOWNERS` on a setup branch and open a PR.
2. Because the base branch does not contain ProofGate yet, the first-install PR passes green (`exit 0`) with a `::warning` setup notice.
3. Merge the setup PR. Every subsequent PR now extracts ProofGate from `$CHAINGUARD_BASE_REVISION` via `git archive` + `python3 -I`.

## 3. Enable GitHub Branch Rulesets (Required Trust Boundary)

Local files alone cannot prevent a contributor or agent from force-pushing or bypassing review. In **GitHub Settings → Rules → Rulesets** on your default branch (`main`):

- [ ] **Require a pull request before merging** (block direct pushes to `main`).
- [ ] **Require review from Code Owners** (protects `.chainguard/`, `.proofgate/`, `.proofgate.yaml`, `.proofgate-approvals.json`, and `.github/workflows/`).
- [ ] **Require status checks to pass:** add `presubmit / ci / proofgate-static` and `presubmit / ci / proofgate-oracle`.
- [ ] **Block force pushes** and **restrict branch deletions**.

## 4. Rollout → Enforced Cutover

| Setting (`.proofgate.yaml`) | `rollout` (Onboarding) | `enforced` (Production Gate) |
|---|---|---|
| `policy` | `evidence` | `evidence` |
| `fail_on_inconclusive` | `false` (warn on missing deps/flaky base) | `true` (fail closed) |
| `block_test_only_deletions` | `false` | `true` (requires hash-pinned approval) |
| `oracle_scope` | `targeted` (modified base tests) | `impacted` (modified + AST-importing tests) |

Run in `rollout` for 1 week to confirm zero missing Wolfi packages or flaky base tests, then promote with `--profile enforced --force`.

## 5. Hash-Pinned Approvals & Engine Upgrades

PR-body overrides (`ProofGate-Override: ...`) are rejected for both bots and humans. Commit exact SHA-256 approvals to `.proofgate-approvals.json` on the protected **base branch**:

```json
{
  "approvals": [
    {
      "file": "tests/test_pricing.py",
      "head_sha256": "<sha256-of-approved-file>",
      "rules": ["PG003", "BASE_ORACLE_MISMATCH"],
      "reason": "Intentional pricing spec change reviewed in #42"
    },
    {
      "file": ".proofgate/proofgate.py",
      "head_sha256": "<sha256-of-new-engine>",
      "rules": ["PG008"],
      "allow_engine_upgrade": true,
      "reason": "Approved ProofGate v5.5 upgrade"
    }
  ]
}
```

Any subsequent edit changes the file's SHA-256 and automatically expires the approval.

## 6. Fast `INCONCLUSIVE` Triage

- **Missing Python package (`py3-pytest`, `py3-flask`, etc.):** Add the suggested Wolfi package to `environment.packages` in `.chainguard/ci.yaml`.
- **Missing Go or JS/TS runtime / dependencies:** Add `go` or `nodejs` + `npm` to `environment.packages`, and vendor dependencies (`vendor/` / `node_modules`) or configure explicit Gate 2 `network.egress` + `go mod download` / `npm ci`.
- **Flaky base test:** Gate 2 automatically runs a `1×` confirmation re-run on `base` when a regression is suspected and downgrades flaky tests to `INCONCLUSIVE` instead of false-blocking. Fix or quarantine the flaky test on `main`.
