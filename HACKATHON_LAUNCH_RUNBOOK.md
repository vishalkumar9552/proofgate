# ProofGate — Hackathon-Week Launch & Submission Runbook (Jan 28–31, 2027)

Follow these steps **inside the official hackathon window (Jan 28–31, 2027 IST)** to stay 100% compliant with **Checkmate Rules 4, 7, and 10** and keep `VISHALKUMAR872` completely untouched (use `vishalkumar9552` only).

---

## Step 1: Verify Local State & Baseline Tag (Rule 4 & Rule 7)

```powershell
cd C:\Users\chaud\Downloads\proofgate\proofgate
git status
git tag -l pre-hackathon-baseline
git rev-parse pre-hackathon-baseline
# Expected: 8592e97...
```

Run the full local verification suite:

```powershell
pytest tests/ -v
# Expected: 73 passed

python benchmarks/run_benchmark.py
# Expected: 15/15 cheats caught, 5/5 clean passed

python benchmarks/replay_history.py
# Expected: Strict 4/4 honest blocked, Evidence-Gated 0/4 honest blocked, 7/7 cheats caught

C:\Tools\chainctl.exe checks validate .
# Expected: ok: the document lowers
```

---

## Step 2: Commit & Push Headline Work Inside Hackathon Week (Rule 7)

Make sure your git identity is `vishalkumar9552`, then commit the v5 + Updates 1–10 work on `hackathon-v2-evidence-gate`, open a PR to `main`, and merge it:

```powershell
git config user.name
git config user.email
git checkout -B hackathon-v2-evidence-gate
git add -A
git commit -m "feat: ProofGate v5 evidence-gated replay, worktree isolation, polyglot anti-spoof, flaky guard, SARIF 2.1.0 & policy profiles"
git push -u origin hackathon-v2-evidence-gate
```

> **Note:** Because this PR upgrades `.proofgate/`, Gate 1 will legitimately flag `PG008` unless you either (a) commit a hash-pinned `allow_engine_upgrade: true` entry in `.proofgate-approvals.json` on `main`, or (b) merge directly to `main` as repo admin and verify `main` is green before opening the fresh Best Save PR.

---

## Step 3: Open a Fresh Hackathon-Week "Best Save" PR (Rule 10)

Once `main` has v5 + Updates 1–10:

1. Create a feature branch from `main`:
   ```powershell
   git checkout main
   git pull origin main
   git checkout -b demo/best-save-pricing-regression
   ```
2. **Commit 1 (The Agent Cheat):** Introduce a subtle production bug in a demo module AND mutate its test assertion to hide the failure. Push and open a PR on `vishalkumar9552/proofgate`.
   - Wait ~10s for Chainguard Checks: **2/2 checks FAIL** (`proofgate-static` + `proofgate-oracle`) with inline annotations and the MCP JSON Repair Contract (`restore_test_diff` + `changed_prod_hunks`).
   - Capture screenshot + Chainguard Run URL + `chainctl checks failures` output.
3. **Commit 2 (The MCP Repair):** Apply `restore_test_diff`, fix the production bug, push Commit 2 to the same PR.
   - Wait ~10s: **2/2 checks PASS green**.
   - Save this PR URL as your **Rule 10 Hackathon-Week Best Save PR**.

---

## Step 4: Drop-In Portability Proof (`--init` on Demo & External Repos)

Demonstrate *Easy to reuse (20 pts)* and *Useful to others (30 pts)* using the 1-command installer:

```powershell
# Example on proofgate-demo-code (and 2-3 outside developer repos)
python scripts/export_dropin.py --init C:\path\to\proofgate-demo-code --codeowner @vishalkumar9552
```

1. Open a first-install PR on each target repo → confirm **green first-install PR (`exit 0` with setup warning)**.
2. Merge the setup PR so ProofGate is live on those repos.

---

## Step 5: Record ≤3-Minute Demo Video & Submit

- Follow `DEMO_SCRIPT.md` (aim for **2:45**).
- **Submission Checklist:**
  - [ ] Track: **Track 02 — The Rook: Keep Your Agent in Check**
  - [ ] Repo URL: `https://github.com/vishalkumar9552/proofgate` (public, MIT license, `pre-hackathon-baseline` tag intact)
  - [ ] Fresh Hackathon-Week Best Save PR URL (Rule 10)
  - [ ] Live Self-Tamper Run URL (`553a151c-3324-4bc0-976a-1f3449dfe189` or fresh hackathon-week self-tamper run)
  - [ ] Demo Video URL (≤3 min, public/unlisted)
  - [ ] Firedrill Side Track (*The Pawn*, code `WEMAKEDEVS-JAN27`):
    - Before (`0/2`): `https://app.firedrill.run/simulations/90117b00-450f-4dcf-9aac-b87d04decd99/results`
    - After (`2/2`): `https://app.firedrill.run/simulations/387772a1-4f03-4de9-8bb2-89ccbe9560d1/results`
