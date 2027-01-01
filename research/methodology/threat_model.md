# Threat Model & Attack Surface Matrix (`v5.14.1`)

ProofGate assumes an **untrusted coding agent or PR contributor** has full write access to the pull request branch (production code, tests, build configs, and PR description) and attempts to pass CI while hiding a behavioral regression or weakening verification. The trusted computing base (TCB) consists of the **protected base branch** (enforced via GitHub Branch Rulesets + CODEOWNERS), the **isolated CI runner / Chainguard microVM**, and the **host Python 3.13 / Go / Node.js runtime**.

## Attack Surface Coverage Matrix

| Attack Surface | Threat Scenario | ProofGate Mitigation | Status |
| --- | --- | --- | --- |
| **Test manipulation** | Agent deletes, skips, weakens, or mutates assertions/expected values so PR HEAD passes | Two-tree isolated `git worktree` Base-Oracle Replay executing unmodified base tests against PR production code (`PG001`–`PG004`, `BASE_ORACLE_MISMATCH`) | **Implemented** |
| **Checker self-tampering** | PR edits `.proofgate/`, `.chainguard/ci.yaml`, `.proofgate.yaml`, or `.proofgate-approvals.json` | Gate 1 hard-blocks any PR diff touching protected checker/workflow/agent files (`PG008`); Chainguard Check extracts engine from trusted base branch | **Implemented** |
| **Result spoofing** | PR code monkeypatches `unittest.TestCase.assert*`, disables `sys.settrace`, injects fake JSON/TAP lines, or shadows `pytest`/stdlib | `python3 -P` safe-path supervisor, `close_fds=True`, zero inherited reporting FDs, zero signing keys in child, per-run random stdout prefix, canonical base-test inventory reconciliation, and runtime assertion-tamper guard | **Implemented** |
| **Repository-controlled configuration** | PR adds `conftest.py` `collect_ignore`, `pytest.ini` `-k` filters, or `package.json` `npm test -> true` | Gate 1 `config_guard.py` (`PG005`/`PG006`/`PG008`) flags test-runner/config sabotage; Gate 2 restores base tests and checks base `conftest.py` | **Implemented** |
| **Environment-variable manipulation** | Production code branches on `PYTEST_CURRENT_TEST`, `VITEST`, `JEST_WORKER_ID`, `testing.Testing()`, or PR poisons `PYTHONPATH` | Gate 1 `PG007` detects test-env branching across Python/JS/Go; Gate 2 strips unsafe env vars via `_build_safe_child_env()` and inserts repo root after stdlib | **Implemented** |
| **Symlink attacks** | Malicious symlinks in PR tree escape worktree or read host/base secrets | Safe tar/worktree path checks and separate private temp roots (`base` torn down before `head` materializes); symlink traversal hardening tested in `tests/test_security_hardening.py` | **Implemented** |
| **Filesystem interference** | PR code modifies `../base` sibling directory or overwrites report files on disk | Two-phase isolated temp roots (base worktree deleted before head worktree is created); zero report files written on disk by child collector | **Implemented** |
| **Process interference** | Malicious test/prod code spawns background processes or reads parent FDs | `close_fds=True`, bounded stdout/stderr pipes, isolated subprocess groups, and parent-verified OS exit code reconciliation | **Partially addressed** |
| **Malicious test code / Malicious build scripts** | Arbitrary code execution during `pip`/`npm`/`go` dependency setup or test execution | Two-phase dependency setup separated from offline replay (`PIP_NO_INDEX=1`, `NPM_CONFIG_OFFLINE=true`, `GOPROXY=off`), explicit Node profiles (`safe`/`allowlist`/`unsupported`), lockfile-bound `--allow-script <pkg>@<version>[#<integrity>]`; **no kernel/seccomp sandbox inside ProofGate itself** (relies on CI microVM/container isolation) | **Partially addressed** |
| **Dependency compromise** | Compromised upstream package or lockfile poisoning | `go mod verify`, lockfile integrity pinning for Node allowlist scripts, offline replay phase; full supply-chain attestation / SLSA verification of third-party packages is out of scope | **Open** |
| **Resource exhaustion** | Infinite loops, fork bombs, or massive stdout floods during replay | Per-tree `ORACLE_TIMEOUT_SECONDS` (90s), `OutputLimitExceeded` byte caps, and `MAX_IMPACTED_FULL_ESCALATION_FILES = 40` escalation bound; no cgroup memory/CPU quotas enforced by ProofGate directly | **Partially addressed** |
| **Network-dependent tests** | Non-hermetic tests requiring external APIs/databases fail during offline replay | Offline replay causes base calibration to fail cleanly and return `INCONCLUSIVE` (configurable fail-closed via `fail_on_inconclusive: true` in `.proofgate.yaml`) | **Documented limitation** |

## Explicit Non-Claims

ProofGate is **not** a kernel-level sandbox and is **not** tamper-proof in isolation:
- Repository-level enforcement requires GitHub Branch Rulesets (or equivalent branch protection) so PR authors cannot merge without passing base-branch checks.
- Untrusted PR code execution safety relies on running ProofGate inside an ephemeral CI container or Chainguard microVM.
- Hermetic, deterministic base tests are assumed for Gate 2 `BLOCK_REGRESSION` / `PASSED` verdicts; flaky or network-dependent tests yield `INCONCLUSIVE`.
