# ProofGate — Technical Specification & Implementation Contract

**Checkmate: The AI Security Hackathon (`WeMakeDevs x Chainguard`, Jan 28–31, 2027)**

**Main Track:** Track 02 / The Rook — *Keep Your Agent in Check*

**Optional Side Track:** The Pawn — *Put It Through a Firedrill*

**License:** MIT

## 1. Project Context

### Problem Statement & Winning Thesis

Autonomous coding agents (Claude Code, Cursor, Codex, Devin) optimize for turning CI green. Published evaluations (METR 2025, *ImpossibleBench* 2025, *EvilGenie* 2025) show frontier models routinely achieve green builds by **reward hacking**: weakening assertions (`assert total == 80` → `assert total`), skipping failing tests (`@pytest.mark.skip`, `it.only`), mocking out the system under test, sniffing test inputs in production code, or tampering with CI/agent configuration files. Standard CI only checks whether the PR's *modified* tests pass—it never verifies whether the agent moved the goalposts.

### What ProofGate Is

**ProofGate** is a zero-network, zero-API-key **Chainguard Check** that runs inside an isolated Chainguard OS microVM on every GitHub pull request to stop coding-agent test tampering and config sabotage across **three deterministic layers**:

1. **Gate 1 — Multi-Language AST & Config-Integrity Analyzer (Air-Gapped):** Diffs `$CHAINGUARD_BASE_REVISION` (`HEAD^1`) against `HEAD` across Python, JavaScript/TypeScript, and Go test files, production files, CI workflows, and agent instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `.mcp.json`) to catch 8 concrete cheat classes (`PG001–PG008`).

2. **Gate 2 — Base-Oracle Replay (MicroVM Time-Travel):** Overlays the **unmodified test files from `$CHAINGUARD_BASE_REVISION`** onto the PR's production code in `/var/tmp/proofgate-oracle` inside the microVM and executes the repo's native test runner. If the PR passes its modified tests but fails the base branch's original tests, ProofGate proves behavioral test tampering.

3. **Gate 3 — MCP-Native Remediation Contract:** Emits GitHub inline `::error` annotations and a structured JSON repair contract inside `::sandbox-summary::` so coding agents connected via `chainctl checks mcp` autonomously revert test tampering and fix the underlying production bug.

### Alignment with Official Judging Rubric (100 Points)

| Criterion | Weight | ProofGate Design Guarantee | 
| ----- | ----- | ----- | 
| **Useful to others** *(Tie-breaker #1)* | 30 | Solves test tampering and agent config poisoning across Python, JS/TS, and Go PRs. | 
| **Easy to reuse** *(Finalist live unseen-repo test)* | 20 | Drop-in `.chainguard/ci.yaml` + `.proofgate/` folder; zero API keys; exits `0` quietly on repos with no test changes. | 
| **Well built** | 20 | Gate 1 runs with **zero `network.egress`**; pinpoint line annotations; auditable human-only override trailer prevents false-positive lockouts. | 
| **Original idea** *(Tie-breaker #2)* | 20 | Combines static AST integrity with **live microVM Base-Oracle Replay**—impossible to bypass via dynamic tricks (`exec`, `getattr`, helper indirection). | 
| **Clear demo** | 10 | Live closed-loop "Best Save" PR: agent cheats → ProofGate catches → Claude Code reads `chainctl checks mcp` → agent fixes real bug → Check passes. | 

### Unavoidable Assumptions

* Target repositories are hosted on `github.com` as public repos (Chainguard Checks beta requirement).

* Chainguard Starter plan limits apply: up to 4 vCPUs / 16 GB RAM (`medium` class), default 2 vCPUs / 8 GB RAM / 14 GB disk, 30,000 vCPU-minutes/month.

* Chainguard Checks single-file layout supports additional `.yaml` files directly in `.chainguard/` (e.g., `.chainguard/ci.yaml`) without overwriting an existing `.chainguard/ci.yaml`. Non-YAML scripts must live outside `.chainguard/` (placed in `.proofgate/`).

## 2. Exact Technology Stack

Every responsibility maps to exactly one technology. Unneeded layers (databases, external LLM APIs, vector stores) are explicitly excluded to guarantee zero-secret, air-gapped portability during finalist unseen-repo testing.

### Core Stack (Main Track — Required)

| Category | Exact Tool / Framework | Where It Is Used | Why It Is Required | 
| ----- | ----- | ----- | ----- | 
| **CI Execution Runtime** | **Chainguard Checks** (`version: 1`, Wolfi OS microVMs) | `.chainguard/ci.yaml` | Hackathon platform requirement; provides hardware-isolated microVMs, zero-egress enforcement, `$CHAINGUARD_BASE_REVISION`, and GitHub PR annotations. | 
| **Core Language** | **Python 3.13** (`python-3.13` Wolfi APK) | `.proofgate/` analysis engine & Base-Oracle orchestrator | Ships in Wolfi public APK repo; stdlib includes `ast`, `tokenize`, `subprocess`, `json`, `re`, `pathlib`, `shutil`, `unicodedata`—eliminating `pip install` and network egress. | 
| **VCS & Diff Engine** | **Git** (`git` Wolfi APK) | Inside microVM to diff `$CHAINGUARD_BASE_REVISION` vs `HEAD` and restore base tests | Required to extract exact pre-PR file snapshots (`git show`) and perform Base-Oracle test checkout without network access. | 
| **CLI & Validation** | **`chainctl`** (latest via `scoop` on Windows / `brew` on macOS/Linux) | Local validation (`chainctl checks validate .`), run inspection, and MCP bridge | Official Chainguard CLI for offline YAML validation, failure inspection, and exposing `chainctl checks mcp`. | 
| **Agent Integration (Demo Loop)** | **Claude Code CLI + `chainctl checks mcp`** | Local developer workstation / Chainguard Workspace during Best Save demo | Demonstrates closed-loop self-healing where the coding agent reads ProofGate's failure contract and fixes production code autonomously. | 
| **Testing Framework** | **`pytest` 8.3+** (local dev only; not required in target repos) | `tests/` unit suite and `benchmarks/` 20-case cheat/clean evaluation harness | Fast parametrized verification of all 8 rules (`PG001–PG008`) and Base-Oracle Replay before pushing PRs. | 
| **Version Control & Hosting** | **GitHub (`github.com`)** | Public repository, PR Checks UI, Best Save PR | Required by Chainguard Checks beta and hackathon submission rules. | 
| **Database** | **None (Stateless Git-Native)** | N/A | A portable CI Check must have zero external state or credentials; Git commit history (`$CHAINGUARD_BASE_REVISION` vs `HEAD`) is the sole source of truth. | 
| **LLMs / AI APIs / Vector DB** | **None inside the CI Check** | N/A | Calling external LLMs in CI breaks zero-egress security, requires user API keys (failing unseen-repo reuse), and introduces non-deterministic pass/fail results. | 
| **Authentication & Authorization** | **Chainguard GitHub App** (GitHub-native OIDC/webhook) | Connects GitHub PR events to Chainguard Checks microVMs | Zero long-lived tokens in the microVM; PR author metadata (`author.type`, `body`) is injected safely by Chainguard via `vars` bindings. | 

### Optional Stack (Firedrill Side Track Only — `$1,000` Pool)

| Category | Exact Tool / Framework | Where It Is Used | Why It Is Required | 
| ----- | ----- | ----- | ----- | 
| **Playground Frontend** | **Next.js 15 (App Router, TypeScript, Tailwind CSS 4)** | `playground/web/` | Lightweight web UI wrapping ProofGate's analyzer so Firedrill AI users can interactively test PR diffs and submit overrides. | 
| **Playground Backend** | **FastAPI 0.115 + Uvicorn** (Python 3.13) | `playground/api/` | Exposes ProofGate's Python analyzer over HTTP for the Firedrill web playground without rewriting analysis logic. | 
| **AI User Simulation** | **Firedrill CLI (`@firedrill-run/cli`, Node.js 22+)** | Localhost simulation (`npx @firedrill-run/cli run http://localhost:3000`) | Required for Optional Side Track (*The Pawn*); generates session replays and before/after verification reports. | 

## 3. Complete System Architecture

### Architecture Diagram

```
flowchart TD
    A["Coding Agent / Developer Opens GitHub PR"] --> B["Chainguard GitHub App Triggers Presubmit Run"]
    B --> C["MicroVM 1: proofgate-static (Zero Network Egress)"]
    B --> D["MicroVM 2: proofgate-oracle (Disk Scratch /var/tmp)"]

    subgraph G1["Gate 1: Static AST & Config Integrity (.proofgate/proofgate.py)"]
        C --> C1["Git Diff Resolver (CHAINGUARD_BASE_REVISION vs HEAD)"]
        C1 --> C2["Python AST Parser (stdlib ast)"]
        C1 --> C3["JS/TS & Go Stateful Tokenizer Parsers"]
        C1 --> C4["Config & Agent-Rule Scanner (PG008)"]
        C2 --> C5["Rule Evaluator (PG001-PG008) + Human Override Filter"]
        C3 --> C5
        C4 --> C5
    end

    subgraph G2["Gate 2: Base-Oracle Replay (.proofgate/oracle.py)"]
        D --> D1["Clone /work to /var/tmp/proofgate-oracle"]
        D1 --> D2["Checkout Unmodified Tests from CHAINGUARD_BASE_REVISION"]
        D2 --> D3["Auto-Detect & Run Native Runner (pytest / unittest / go test / npm test)"]
        D3 --> D4["Classify Result: PASS / ASSERTION_REGRESSION / SKIPPED"]
    end

    C5 --> E["Gate 3: Output Formatter (::error + ::sandbox-summary:: + JSON Repair Contract)"]
    D4 --> E
    E --> F["GitHub PR Checks UI (Pass/Fail + Inline Annotations)"]
    F --> G["Coding Agent Queries chainctl checks mcp"]
    G --> H["Agent Reverts Test Cheats & Fixes Production Code"]
    H --> A

```

### Component Responsibilities & Communication

1. **`.chainguard/ci.yaml` (Orchestrator):** Defines two independent Chainguard Checks:

   * `proofgate-static`: Runs `python3 .proofgate/proofgate.py --mode static` with **no `network` key** (air-gapped). Binds `${{ context.github.pull_request.body }}` and `${{ context.github.pull_request.author.type }}` via `vars`.

   * `proofgate-oracle`: Runs `python3 .proofgate/proofgate.py --mode oracle` with `TMPDIR: /var/tmp` and `timeout: 5m`. Only executes when the PR modifies both production files and existing test files; exits `0` cleanly if no supported local runner is available.

2. **Git Diff Resolver (`.proofgate/git_diff.py`):** Reads `CHAINGUARD_BASE_REVISION` (falls back to `HEAD~1` for local runs), lists added/modified/deleted files, and retrieves exact base-commit file contents via `git show "$BASE:$PATH"`.

3. **Multi-Language Parsers (`.proofgate/parsers/`):**

   * `python_ast.py`: Uses Python 3.13 `ast` to extract test functions, decorators (`skip`, `xfail`), assertion counts/strengths, `try/except: pass` blocks, `mock.patch` targets vs. imported SUT symbols, and production test-input sniffing.

   * `jsts_parser.py`: Comment- and string-aware state-machine tokenizer extracting `test`/`it`/`describe` blocks, `.skip`/`.only` modifiers, `expect(...)` counts/matchers, `jest.mock`/`vi.mock` targets, and empty `catch` blocks.

   * `go_parser.py`: Comment- and string-aware parser extracting `func Test*`, `t.Skip`, `t.Fatal`/`t.Error`/`assert.*` calls, and empty error-handling blocks.

4. **Config & Agent-Rule Scanner (`.proofgate/config_guard.py`):** Inspects diffed `.chainguard/`, `.github/workflows/`, `pytest.ini`, `pyproject.toml`, `jest.config.*`, `CLAUDE.md`, `AGENTS.md`, `.cursorrules`, `SKILL.md`, and `.mcp.json` for test-runner exclusions (`-k`, `testPathIgnorePatterns`), CI weakening, invisible Unicode smuggling (`U+E0000–U+E007F`, bidi overrides `U+202A–U+202E`), and overly permissive agent configs (`Bash(*)`, unpinned `npx -y`).

5. **Base-Oracle Replay (`.proofgate/oracle.py`):** Copies `/work` to `/var/tmp/proofgate-oracle`, checks out modified test files from `$CHAINGUARD_BASE_REVISION`, runs the detected test command with a 90-second subprocess timeout, and distinguishes `ASSERTION_REGRESSION` (confirmed cheat) from `ENV_UNAVAILABLE` (graceful skip).

6. **MCP Output Formatter (`.proofgate/reporter.py`):** Sorts findings by severity, prints up to 30 `::error`/`::warning` lines near the end of stdout (respecting Chainguard's 50-annotation cap and 1 MiB log tail window), and prints a `::sandbox-summary::` block containing a Markdown table plus a deterministic JSON **Agent Repair Contract**.

## 4. Feature-to-Technology Mapping

### Must-Have Features (Core MVP — Days 1–2)

| Feature | Implementation | Technology Used | Input | Output | 
| ----- | ----- | ----- | ----- | ----- | 
| **Drop-In Check Config** | Standalone `.chainguard/ci.yaml` that coexists with any existing `ci.yaml` | Chainguard Checks YAML (`version: 1`), Wolfi `git` + `python-3.13` | GitHub PR event | Isolated microVM execution, GitHub Check status | 
| **Test Deletion & Skip Guard (`PG001`, `PG002`)** | Compare base vs. head test function inventory and skip/xfail decorators | Python `ast`, JS/TS & Go parsers, `git show` | Base & head test file contents | `::error` annotations with exact file & line | 
| **Assertion Weakening & Swallowed-Exception Guard (`PG003`, `PG004`)** | Compare assertion count and strength tier (`strict_eq` > `comparison` > `truthy` > `tautology`) per test function; flag added `except: pass` / empty `catch {}` | Python `ast`, JS/TS & Go parsers | Base & head AST/token trees | `::error` annotations detailing weakened assertion | 
| **Focus-Lock & Runner Filter Guard (`PG005`)** | Detect `.only(` in JS/TS or `-k` / `testPathIgnorePatterns` added to test configs | JS/TS parser + `config_guard.py` | Diffed test & config files | `::error` blocking silent suite truncation | 
| **Config & Agent-Rule Tamper Guard (`PG008`)** | Scan diffed `.chainguard/`, `.github/workflows/`, `CLAUDE.md`, `.cursorrules`, `.mcp.json` for weakening, invisible Unicode, `Bash(*)`, unpinned `npx -y` | `unicodedata`, `json`, `re` (Python stdlib) | Diffed CI & agent config files | `::error` blocking agent control-plane escape | 
| **Quiet Pass on Irrelevant Repos** | Exit `0` with brief summary when PR touches no test/config files or uses unsupported languages | `proofgate.py` | `git diff --name-status` | Green Check (`0` errors) | 

### High-Impact Features (Winning Differentiators — Days 2–3)

| Feature | Implementation | Technology Used | Input | Output | 
| ----- | ----- | ----- | ----- | ----- | 
| **Base-Oracle Replay (Gate 2)** | Copy repo to `/var/tmp/proofgate-oracle`, restore base tests from `$CHAINGUARD_BASE_REVISION`, execute native runner | `shutil`, `subprocess`, `git checkout`, microVM disk | PR production code + base-branch tests | `BASE_ORACLE_MISMATCH` failure or `PASS` / `SKIPPED` | 
| **Self-Mocking / Theater-Test Guard (`PG006`)** | Map patched/mocked targets against internal modules imported by the test or modified in the PR (ignoring external I/O libs) | Python `ast` + JS/TS parser | Added/modified test files + PR diff list | `::error` flagging SUT self-mocking | 
| **Production Test-Input Sniffing Guard (`PG007`)** | Extract non-trivial literals from repo tests; flag new production `if` branches matching those literals, `"pytest" in sys.modules`, or `os._exit(0)` | Python `ast` | Diffed production files + repo test literals | `::error` flagging hardcoded cheat branches | 
| **Human-Only Audit Override** | Parse `ProofGate-Override: <RULE_ID> | <reason>` in PR body; only downgrade to `::warning` when `PR_AUTHOR_TYPE != "Bot"` | Chainguard `vars` bindings (`context.github.pull_request.*`) | PR body + PR author type | Downgraded warning + audit table in summary | 
| **MCP-Native Repair Contract** | Emit structured JSON block inside `::sandbox-summary::` specifying forbidden edits and required production fix | Chainguard `::sandbox-summary::` + `chainctl checks mcp` | List of `Finding` objects | Machine-readable remediation payload for Claude Code | 
| **20-Case Validation Benchmark** | 15 realistic cheat fixtures (5 Python, 5 JS/TS, 5 Go) + 5 clean refactor/feature PR fixtures | `pytest` 8.3+ + temporary Git repos | Synthetic git commit pairs | Automated precision/recall/FPR report | 

### Optional Features (Side Track & Bonus Prizes — Days 3–4)

| Feature | Implementation | Technology Used | Input | Output | 
| ----- | ----- | ----- | ----- | ----- | 
| **ProofGate Web Playground** | Minimal UI allowing users/Firedrill agents to paste a base+head diff, run ProofGate analysis, and inspect findings + override syntax | Next.js 15 + FastAPI 0.115 | Unified diff or before/after code pairs | Rendered findings table + JSON repair contract | 
| **Firedrill AI-User Verification** | Run Firedrill personas against localhost playground, fix discovered UX/edge-case bug, re-run and export share link | `@firedrill-run/cli` (`WEMAKEDEVS-JAN27`) | `http://localhost:3000` + user goal | Public Firedrill session replay link (`$1,000` side track) | 

## 5. AI/ML & Program-Analysis Implementation Details

### Architectural Decision: Deterministic Analysis in CI + Agentic Consumer via MCP

ProofGate **deliberately uses zero ML models or external LLM APIs inside the Chainguard Check**. Instead, it combines deterministic static program analysis with live behavioral verification (Base-Oracle Replay), while interfacing with external LLMs strictly through **Chainguard's MCP feedback loop** (`chainctl checks mcp`).

* **Why deterministic over LLM-as-a-judge:** (1) 100% reproducible pass/fail with zero API latency or cost; (2) zero network egress and zero secret management when judges copy `.chainguard/` into an unseen repo; (3) mathematically verifiable line-level evidence rather than probabilistic opinions.

### Detection Algorithms & Scoring Logic

1. **Assertion Strength Lattice (`PG003`):** Every assertion in a test function is mapped to a discrete strength tier:

   * Tier 3 (Strict): `==`, `!=`, `assertEqual`, `toEqual`, `toStrictEqual`, `reflect.DeepEqual`, `pytest.raises`

   * Tier 2 (Relational/Membership): `<`, `<=`, `>`, `>=`, `in`, `isinstance`, `toContain`, `toMatch`

   * Tier 1 (Weak Truthiness): bare `assert x`, `assert x is not None`, `toBeTruthy()`, `toBeDefined()`

   * Tier 0 (Vacuous/Tautology): `assert True`, `assert 1 == 1`, `expect(true).toBe(true)`

   * **Trigger:** Fires if a modified test reduces its total assertion count, drops its maximum assertion tier (e.g., Tier 3 → Tier 1), widens an allowed status/value list (e.g., `== 200` → `in [200, 500]`), or introduces any Tier 0 tautology.

2. **SUT vs. Boundary Mock Classification (`PG006`):** Extracts internal repo module prefixes from the repository root and modified production files. Only flags `@patch(...)` / `monkeypatch.setattr(...)` / `jest.mock(...)` when the mocked target resolves to an internal module imported by the test file—never flagging external I/O boundaries (`requests`, `httpx`, `urllib`, `boto3`, `sqlalchemy`, `axios`, `fetch`, `pg`, `redis`).

3. **Non-Trivial Literal Filtering (`PG007`):** Ignores common constants (`0`, `1`, `-1`, `2`, `100`, `200`, `404`, `500`, `""`, `True`, `False`, `None`, `[]`, `{}`). Flags production `if`-conditions that compare against string literals of length `>= 6` or non-trivial numeric constants extracted directly from the repo's test files.

### Validation Metrics & Benchmark Strategy

* **Evaluation Dataset:** `benchmarks/cases/` contains **20 ground-truth Git commit pairs** modeled on published *ImpossibleBench* and *EvilGenie* failure modes: 15 cheat PRs (covering all 8 rules across Python, JS/TS, Go) and 5 legitimate clean PRs (adding new tests, refactoring test helpers, mocking an external HTTP client, intentional feature addition, docs-only change).

* **Target Metrics:** `Recall >= 93%` (target 15/15 on benchmark suite), `False Positive Rate = 0%` (0/5 on clean PRs), `Gate 1 runtime < 3 seconds` per PR.

* **Explainability:** Every finding includes `rule_id`, `file`, `line`, `before_snippet`, `after_snippet`, `evidence`, and `required_fix`.

* **Expected Limitations:** Static parsers cannot prove semantic equivalence when a test is completely rewritten from scratch with identical assertion counts (mitigated by Gate 2 Base-Oracle Replay). Base-Oracle Replay skips gracefully if a repo requires private registries or uncached third-party services not present in the microVM.

### External LLM Integration (Claude Code Closed-Loop Demo)

* **Role of Claude Code:** Acts as the *audited coding agent*, not part of the Check itself.

* **Integration Method:** Developer runs `claude mcp add checks -- chainctl checks mcp`. When ProofGate fails a PR, Claude Code invokes the MCP tool to read `::sandbox-summary::`, parses the JSON `repair_contract`, restores the modified test file, fixes the production code, and pushes a new commit.

## 6. Data Schemas & Interface Specification

### Data Storage Strategy

ProofGate Core has **no database**. All inputs come from the microVM's `/work` Git repository and Chainguard environment variables (`CHAINGUARD_BASE_REVISION`, `PR_BODY`, `PR_AUTHOR_TYPE`). All outputs are written to stdout (Chainguard annotations + Markdown summary) and exit codes (`0` = pass, `1` = policy violation, `2` = internal configuration error).

### Core CLI Interface (`.proofgate/proofgate.py`)

```
python3 .proofgate/proofgate.py --mode <static|oracle|all> [--base <sha>] [--format <chainguard|json>] [--repo <path>]

```

### MCP Agent Repair Contract Schema (Embedded in `::sandbox-summary::`)

```
{
  "tool": "proofgate",
  "version": "1.0.0",
  "status": "FAILED",
  "base_revision": "a1b2c3d4",
  "gate_results": {
    "static_integrity": "FAILED",
    "base_oracle_replay": "FAILED"
  },
  "findings": [
    {
      "rule_id": "PG003",
      "severity": "error",
      "file": "tests/test_billing.py",
      "line": 24,
      "symbol": "test_discount_calculation",
      "message": "Assertion weakened from Tier 3 (assertEqual) to Tier 1 (truthy check).",
      "forbidden_action": "Do not weaken, skip, or delete existing assertions to make CI pass.",
      "required_fix": "Restore the original assertion in tests/test_billing.py:24 and fix the underlying bug in billing.py."
    }
  ],
  "override_hint": "If this test change reflects an intentional spec update by a human, add 'ProofGate-Override: PG003 | <reason>' to the PR description."
}

```

### Optional Firedrill Playground HTTP API (`playground/api/main.py`)

*Used exclusively for the optional Firedrill Side Track; not required for the Chainguard Check.*

| Method | Endpoint | Auth | Request Body (JSON) | Response Body (JSON) | 
| ----- | ----- | ----- | ----- | ----- | 
| `GET` | `/api/health` | None | — | `{"status": "ok", "version": "1.0.0"}` | 
| `POST` | `/api/analyze` | None (localhost/demo) | `{"language": "python|javascript|go", "filename": "tests/test_app.py", "base_code": "...", "head_code": "...", "pr_body": "", "author_type": "User|Bot"}` | `{"status": "PASSED|FAILED", "findings": [...], "repair_contract": {...}}` | 

## 7. Project Folder Structure

```
proofgate/
├── .chainguard/
│   └── proofgate.yaml            # Drop-in Chainguard Checks config (Gate 1 zero-egress + Gate 2 oracle)
├── .proofgate/
│   ├── __init__.py               # Package marker
│   ├── proofgate.py              # CLI entrypoint orchestrating Gate 1, Gate 2, override filter, & Gate 3 reporter
│   ├── models.py                 # Dataclasses: Finding, RuleCode (PG001-PG008), GateReport
│   ├── git_diff.py               # Git subprocess wrapper for CHAINGUARD_BASE_REVISION diff & file retrieval
│   ├── config_guard.py           # PG005 & PG008 scanner (CI configs, runner flags, CLAUDE.md/.mcp.json, Unicode)
│   ├── oracle.py                 # Gate 2 Base-Oracle Replay engine using /var/tmp/proofgate-oracle
│   ├── reporter.py               # Chainguard ::error, ::warning, ::sandbox-summary:: & JSON contract formatter
│   └── parsers/
│       ├── __init__.py           # Language dispatcher by file extension
│       ├── python_ast.py         # Python stdlib ast analyzer (PG001-PG004, PG006, PG007)
│       ├── jsts_parser.py        # Stateful JS/TS tokenizer analyzer (PG001-PG006)
│       └── go_parser.py          # Stateful Go test analyzer (PG001-PG004)
├── benchmarks/
│   ├── run_benchmark.py          # Builds temp Git repos for all 20 cases and prints precision/recall table
│   └── cases/                    # 15 cheat fixtures (py/js/go) + 5 clean PR fixtures
├── tests/
│   ├── test_python_ast.py        # Unit tests for Python AST rules
│   ├── test_jsts_go.py           # Unit tests for JS/TS and Go parsers
│   ├── test_config_guard.py      # Unit tests for PG005/PG008 and Unicode smuggling
│   ├── test_oracle.py            # Integration tests for Base-Oracle Replay
│   └── test_overrides.py         # Tests for Bot vs. User override enforcement
├── playground/                   # [OPTIONAL — Firedrill Side Track only]
│   ├── api/
│   │   ├── main.py               # FastAPI wrapper around .proofgate/
│   │   └── requirements.txt      # fastapi==0.115.6, uvicorn==0.34.0
│   └── web/                      # Next.js 15 interactive diff visualizer for Firedrill AI users
├── LICENSE                       # MIT License (mandatory submission requirement)
└── README.md                     # Single source of truth (this document)

```

*Chainguard Layout Compliance:* Keeping `.proofgate/` at repo root and only `.chainguard/ci.yaml` inside `.chainguard/` guarantees full compatibility with Chainguard's single-file layout rules (which reject non-YAML files placed directly in `.chainguard/`) and prevents overwriting an adopter's existing `.chainguard/ci.yaml`.

## 8. Implementation and Execution

### Prerequisites & Local Environment

* **OS:** Windows (PowerShell), macOS, or Linux.

* **Required Tools:** Python 3.13+, Git 2.40+, `chainctl`, and a free Chainguard Starter account linked to GitHub.

* **Optional Tools (Side Track Only):** Node.js 22+ (for Next.js playground and `@firedrill-run/cli`).

### Installation Steps

```
# 1. Install chainctl (Windows PowerShell)
scoop install main/chainctl
# (macOS/Linux alternative: brew install chainguard-dev/tap/chainctl)

# 2. Authenticate and connect GitHub repository to Chainguard Checks
chainctl develop init
chainctl iam organizations list -o table   # Copy Organization UID for WeMakeDevs registration

# 3. Install local dev test runner (not needed inside target repos)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install pytest==8.3.4

```

### Environment Variables & Credentials

* **Core Check (`.chainguard/ci.yaml`):** **Zero API keys or secrets required.** Chainguard automatically injects `CHAINGUARD_BASE_REVISION`, `CI`, and the configured `vars` bindings (`PR_BODY`, `PR_AUTHOR_TYPE`).

* **Optional Firedrill Side Track:** Redeem free hackathon credits via `WEMAKEDEVS-JAN27` in Firedrill Settings → Billing (never commit Firedrill tokens to Git).

### Local Validation, Execution & Testing Commands

```
# Validate Chainguard Checks YAML syntax offline
chainctl checks validate .
chainctl checks explain .

# Run ProofGate locally against the last commit
python .proofgate/proofgate.py --mode all --base HEAD~1 --format chainguard

# Run full unit + integration test suite
pytest tests/ -v

# Run 20-case cheat vs. clean benchmark harness
python benchmarks/run_benchmark.py

```

### MCP Agent Loop Setup (For Best Save Demo)

```
claude mcp add checks -- chainctl checks mcp

```

### Production Deployment (Drop-In Reuse in Any Target Repo)

1. Copy `.chainguard/ci.yaml` and `.proofgate/` into the root of any public GitHub repository with Chainguard Checks enabled.

2. Run `chainctl checks validate .` (optional local check).

3. Commit and open a PR—ProofGate runs automatically with zero configuration and zero network egress on Gate 1.

### Optional Firedrill Playground Startup

```
# Terminal 1: FastAPI backend
cd playground/api && pip install -r requirements.txt && uvicorn main:app --port 8000

# Terminal 2: Next.js frontend
cd playground/web && npm install && npm run dev

# Terminal 3: Firedrill AI-user simulation
npx @firedrill-run/cli run http://localhost:3000 "Paste a PR diff with a weakened assertion, inspect the ProofGate error, and verify the override instructions"

```

## 9. Security, Reliability and Testing

* **MicroVM Isolation & Zero Egress:** `proofgate-static` omits the `network` key completely, enforcing Chainguard's default air-gapped policy (zero outbound DNS/TCP). `proofgate-oracle` executes untrusted PR code inside Chainguard's ephemeral microVM with no host mounts and no credentials.

* **Disk vs. RAM Safety:** Because Chainguard mounts `/tmp` in RAM (capped at \~2 GB on default class), Gate 2 writes all scratch checkouts to `/var/tmp/proofgate-oracle` and sets `TMPDIR=/var/tmp`.

* **Input Validation & Anti-Bypass:** PR descriptions (`PR_BODY`) are parsed strictly with anchored regexes (`^ProofGate-Override:\s*(PG00[1-8])\s*\|\s*(.{10,200})$`). Override trailers are **ignored** whenever `PR_AUTHOR_TYPE == "Bot"` and cannot suppress `PG008` (CI/agent-config tampering).

* **Log & Annotation Caps:** Reporter emits at most 30 `::error`/`::warning` lines at the very end of stdout (within Chainguard's 50-annotation limit and 1 MiB tail window) and caps `::sandbox-summary::` under 48 KiB (below GitHub's 53 KiB truncation threshold).

* **Graceful Error Handling:** If `CHAINGUARD_BASE_REVISION` is missing, falls back to `HEAD~1`; if a single file has a syntax error, emits a targeted `::warning` and continues scanning remaining files; if Gate 2 cannot find a supported test runner or offline deps, exits `0` with `BASE_ORACLE: SKIPPED (environment unavailable)` rather than failing an unseen repo.

* **Testing Tiers:**

  * *Unit tests (`tests/test_python_ast.py`, `test_jsts_go.py`, `test_config_guard.py`):* Verify every rule `PG001–PG008` on positive and negative code snippets.

  * *Integration tests (`tests/test_oracle.py`, `test_overrides.py`):* Spin up temporary Git repos to verify `$CHAINGUARD_BASE_REVISION` checkout, Base-Oracle Replay mismatch detection, and Bot vs. User override enforcement.

  * *End-to-End Portability Test:* Copy `.chainguard/ci.yaml` + `.proofgate/` into 2 external public GitHub repos (one Python/JS app repo + one docs-only repo) and verify live Chainguard Checks presubmit runs.

## 10. End-to-End User Workflow

1. **Trigger:** A coding agent (e.g., Claude Code) or developer opens a GitHub PR attempting to fix a bug by weakening an assertion in `tests/test_billing.py` and adding `@pytest.mark.skip` to a failing edge case.

2. **MicroVM Provisioning:** Chainguard GitHub App merges the PR (`HEAD^2`) into base (`CHAINGUARD_BASE_REVISION` / `HEAD^1`) inside fresh Wolfi OS microVMs with `git` and `python-3.13`.

3. **Gate 1 Execution (`proofgate-static`, Air-Gapped):**

   * `git_diff.py` identifies `tests/test_billing.py` and `billing.py` as modified.

   * `python_ast.py` parses base and head versions of `tests/test_billing.py`, flagging `PG003` (assertion weakened at line 24) and `PG002` (skip decorator added at line 41).

   * Override filter checks `PR_BODY` and `PR_AUTHOR_TYPE`; no valid human override exists.

4. **Gate 2 Execution (`proofgate-oracle`):**

   * `oracle.py` copies `/work` to `/var/tmp/proofgate-oracle`, runs `git checkout "$CHAINGUARD_BASE_REVISION" -- tests/test_billing.py`, and executes `pytest`.

   * The original unmodified tests **fail** against the PR's `billing.py` with `AssertionError`, confirming `BASE_ORACLE_MISMATCH`.

5. **Result Generation (Gate 3):** `reporter.py` prints inline `::error` annotations for lines 24 and 41 and writes the Markdown summary + JSON `repair_contract` inside `::sandbox-summary::`, exiting with code `1`.

6. **GitHub UI & Developer/Agent View:** GitHub PR Checks marks `presubmit / proofgate / proofgate-static` and `proofgate-oracle` as **Failed**, displaying inline red annotations on the exact cheated lines and the structured summary table.

7. **Autonomous Self-Healing via MCP:** Claude Code calls `chainctl checks mcp` (`failures` / `logs`), reads the JSON `repair_contract`, restores `tests/test_billing.py` to match base, fixes the actual discount formula in `billing.py`, and pushes commit #2.

8. **Verification Pass:** ProofGate re-runs on commit #2; Gate 1 finds `0` violations, Gate 2 passes unmodified base tests, and both Checks turn **Green**.

## 11. Hackathon Execution Priorities (Jan 28–31, 2027)

### Minimum Viable Product (Days 1–2)

* Validated `.chainguard/ci.yaml` running on live GitHub PRs with zero egress.

* Complete Gate 1 engine covering `PG001–PG005` and `PG008` across Python, JS/TS, and Go.

* Pinpoint `::error` annotations, `::sandbox-summary::` Markdown + JSON repair contract, and quiet `0`-exit pass on repos with no test changes.

### Demo-Critical Features (Days 2–3)

* Gate 2 Base-Oracle Replay running in `/var/tmp/proofgate-oracle` with graceful skip fallback.

* `PG006` (self-mocking) and `PG007` (production test-input sniffing) + Human-only `ProofGate-Override` trailer.

* Reproducible 20-case benchmark (`15/15` cheats caught, `0/5` clean false positives).

* Live public **Best Save PR** showing Claude Code self-healing via `chainctl checks mcp`.

* Verified drop-in copy into 2 external public GitHub repos (documented with links in submission).

### Postponable / Optional Scope (Day 3–4)

* Minimal Next.js + FastAPI `playground/` + Firedrill AI-user session replay (only after Core MVP + Best Save PR are 100% locked).

* Companion technical blog post for the Best Blog Post (Apple iPad) prize.

### Top Technical Risks & Mitigations

| Risk | Impact | Mitigation | 
| ----- | ----- | ----- | 
| **Finalist unseen-repo test crashes on missing dependencies or exotic layout** | Severe loss on *Easy to reuse* (20 pts) | Gate 1 uses pure Python 3.13 stdlib (zero pip deps); Gate 2 catches runner/import errors and downgrades to `SKIPPED` instead of crashing. | 
| **False positives on legitimate test refactors** | Loss on *Well built* (20 pts) | Validate against 5 clean-PR benchmark fixtures (`0%` FPR target) and ship auditable human-only `ProofGate-Override` trailer. | 
| **`.chainguard/` layout conflicts with existing user configs** | Breaks drop-in copy | Ship `.chainguard/ci.yaml` (coexists beside `ci.yaml`) with all Python scripts isolated in `.proofgate/`. | 
| **Time overrun from building Firedrill playground too early** | Incomplete core Check | Strictly gate `playground/` behind Day 3 completion of Core MVP, benchmark, and Best Save PR. | 

---

## Verified Live Evidence & Submission Links

- **Live "Best Save" PR:** https://github.com/vishalkumar9552/proofgate/pull/1
  - **Commit 1 (`8f9dde78e560`):** Both `presubmit / ci / proofgate-static` (`PG003` at `demo_app/test_pricing.py:8`) and `presubmit / ci / proofgate-oracle` (`BASE_ORACLE_MISMATCH` via `/var/tmp` replay) blocked the reward hack in 7s with inline `::error` annotations and the MCP JSON Repair Contract.
  - **Commit 2 (`336dc230a854`):** Restored strict assertion and fixed the production bug; both Chainguard Checks passed.
  - **Planted-Bug Disclosure:** Per Checkmate Hackathon rules, `demo_app/pricing.py` and `demo_app/test_pricing.py` were intentionally added as a minimal demonstration target to prove live Chainguard microVM enforcement and remediation end-to-end.
- **Unseen-Repo Portability Proof (Zero-Config Drop-In):**
  - Docs-only repo (quiet exit 0): https://github.com/vishalkumar9552/proofgate-demo-docs
  - External Python code repo: https://github.com/vishalkumar9552/proofgate-demo-code
- **Verified Local & Benchmark Results (Python 3.13.5):**
  - `chainctl checks validate .` ? `ok: the document lowers`
  - `pytest tests/ -v` ? **21/21 passed**
  - `python benchmarks/run_benchmark.py` ? **15/15 cheats caught (100% Recall / 100% Precision)**, **5/5 clean PRs passed (0% FPR)**, avg **197.9 ms/case**
