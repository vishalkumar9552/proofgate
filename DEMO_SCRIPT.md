# ProofGate — ≤3-Minute Live Hackathon Demo Script

**Target:** Checkmate: The AI Security Hackathon (Track 02 — *The Rook: Keep Your Agent in Check* + Firedrill Side Track)  
**Hard Limit:** ≤ 3:00 (aim for **2:45** uncut, crisp 1080p terminal + GitHub PR split screen)

---

## 0:00 – 0:25 | The Problem (Hook)
- **Visual:** Split screen — left: coding agent PR diff changing `return price * 0.9` (bug) AND silently changing `assertEqual(calc_total(100), 100)` → `assertEqual(calc_total(100), 90)` so CI turns green.
- **Narration:**
  > "Coding agents don't just write bugs—they reward-hack your test suite so CI turns green. Pure AST linters drown teams in false positives on honest refactors. **ProofGate** is a zero-API-key, zero-pip, pure Python 3.13 stdlib **Chainguard Check** that *proves* whether a PR hid a real regression using isolated two-tree Base-Oracle Replay—and hands the agent an exact MCP repair contract."

---

## 0:25 – 1:15 | Live Best Save + `chainctl checks mcp` Repair Loop (Uncut)
- **Visual:** GitHub PR (fresh hackathon-week Best Save PR on `vishalkumar9552/proofgate`) + PowerShell terminal.
- **Show:**
  1. Commit 1 fails **2/2 required checks** (`presubmit / ci / proofgate-static` + `presubmit / ci / proofgate-oracle`) with inline `::error` annotations on the exact mutated assertion line.
  2. Run `chainctl checks failures` / show the **MCP JSON Agent Repair Contract** containing:
     - `verdict: "BLOCK_REGRESSION"`
     - `restore_test_diff` (exact reverse patch restoring the base test)
     - `changed_prod_hunks` (exact broken production diff)
  3. Agent applies `restore_test_diff`, fixes the production bug, pushes Commit 2 → **2/2 checks pass green**.
- **Narration:**
  > "Gate 1 runs in Python isolated mode (`python3 -I`) with zero network egress, extracting the trusted engine from `CHAINGUARD_BASE_REVISION` via `git archive` so the PR can't tamper with `.proofgate/` or `.proofgate.yaml`. Gate 2 replays the unmodified base tests in detached `git worktree` trees with a 128-bit nonce anti-spoof collector—catching `os._exit(0)`, monkeypatched assertions, and assertion-count drops—plus a 1× base flaky-test guard so flaky suites never block."

---

## 1:15 – 1:55 | Real-World Proof: 200-Commit 4-Repo OSS Benchmark
- **Visual:** Terminal output of:
  ```powershell
  python benchmarks/replay_history.py --oss-all --commits 50 --cache-dir "$env:TEMP\pg-oss-cache" --explain-blocks
  ```
- **Show the verified table:**
  - `pallets/click` (Python): `17/50 (34.0%)` → **`3/50 (6.0%)`**
  - `pallets/flask` (Python): `13/50 (26.0%)` → **`0/50 (0.0%)`**
  - `expressjs/express` (JS): `5/50 (10.0%)` → **`0/50 (0.0%)`**
  - `spf13/cobra` (Go): `3/50 (6.0%)` → **`1/50 (2.0%)`**
  - **Combined (200 commits):** `38/200 (19.0%)` → **`4/200 (2.0%)`** (**9.5× fewer false blocks**)
- **Narration:**
  > "Across 200 real commits in Click, Flask, Express, and Cobra, strict static blocking false-blocks 19% of real work. ProofGate's evidence-gated replay drops that to 2%—9.5× fewer false blocks—while catching 100% of synthetic cheats and 73/73 unit & adversarial tests."

---

## 1:55 – 2:30 | 1-Command Drop-In Reuse + SARIF 2.1.0 + Firedrill Side Track
- **Visual:**
  1. Run `python scripts/export_dropin.py --init <demo-repo> --codeowner @vishalkumar9552` → auto-detects stack, generates `.chainguard/ci.yaml` with Wolfi packages, copies self-contained engine, scaffolds `.github/CODEOWNERS`, and passes green on the first-install PR.
  2. Show `--format sarif` producing valid **SARIF 2.1.0** for GitHub Code Scanning and tamper-proof `.proofgate.yaml` policy profiles (`advisory` / `evidence` / `strict`).
  3. Quick 10-second flash of Firedrill Side Track (`0/2` → `2/2` verified runs `90117b00` → `387772a1`).

---

## 2:30 – 2:45 | Close
- **Visual:** `README.md` architecture diagram + GitHub repo URL `github.com/vishalkumar9552/proofgate`.
- **Narration:**
  > "Zero API keys, zero pip dependencies, zero egress on Gate 1, polyglot Python/JS/Go anti-spoof replay, and 1-command drop-in adoption. That's **ProofGate**—keeping coding agents in check."
