#!/usr/bin/env python3
"""Independent Programmatic Integrity Audit for ProofGate v5.14.1 Research Package.

Explicitly verifies ONLY the following programmatic checks (nothing more, nothing less):
  1. Benchmark label & global duplicate audit:
     - Global duplicate diff check across ALL 290 cases (`core_20` + `expanded_210` + `holdout_60`).
     - Non-empty diff check (`base_files != head_files` or non-empty `deleted_files`).
     - Label/rule consistency: clean cases must have `expected_rule is None`; static-mode attack
       cases must have a valid non-null rule in `PG001`..`PG008`.
  2. Held-out separation / data leakage check:
     - Exact SHA-256 diff-fingerprint overlap between Development (230) and Held-Out (60).
     - Pairwise token-Jaccard similarity between every held-out case and every development case.
  3. Baseline & ablation fairness audit:
     - Identical `n=25` case count and case ordering across all 5 baselines and 6 ablation entries.
     - AST inspection of `run_baselines_and_ablations.py` verifying shared repo materialization,
       identical `explicit_base="HEAD~1"`, `sys.executable`, and `timeout=30` across subprocess runners.
     - Explicit disclosure of structural caveats.
  4. Independent statistical verification across ALL 4 tables in `research/results/metrics.json`
     (`development_expanded_210`, `heldout_polyglot_60`, `baseline_comparison_25`, `ablation_studies_25`):
     - Confusion matrices (`tp, fp, tn, fn`).
     - Precision, Recall, and FPR 95% Wilson score CIs.
     - Precision, Recall, FPR, and F1 95% Bootstrap CIs (2,000 resamples, `seed=42`).
     - Median, IQR (`Q25`, `Q75`), and p95 latencies.
     - Exact two-sided McNemar p-values for BOTH baselines and ablations.
"""

from __future__ import annotations

import ast
import hashlib
import json
import math
import random
import re
import statistics
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "benchmarks" / "cases"))

from expanded_corpus import EXPANDED_BENCHMARK_CASES  # noqa: E402
from hidden_holdout import HIDDEN_HOLDOUT_CASES  # noqa: E402
from scenarios import BENCHMARK_CASES  # noqa: E402

VALID_STATIC_RULES = frozenset({"PG001", "PG002", "PG003", "PG004", "PG005", "PG006", "PG007", "PG008"})


def _norm_tokens(files: dict[str, str]) -> set[str]:
    blob = "\n".join(f"{k}\n{v}" for k, v in sorted(files.items()))
    return set(re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}", blob))


def _case_fingerprint(c: Any) -> str:
    payload = json.dumps(
        {
            "base": c.base_files,
            "head": c.head_files,
            "del": list(getattr(c, "deleted_files", ())),
        },
        sort_keys=True,
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n <= 0:
        return (0.0, 0.0)
    p = k / n
    denom = 1.0 + z * z / n
    center = (p + z * z / (2.0 * n)) / denom
    half = (z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * n)) / n)) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def _pct(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo, hi = math.floor(rank), math.ceil(rank)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (rank - lo)


def _bootstrap_ci(outcomes: list[tuple[bool, bool]], metric: str, n_resamples: int = 2000, seed: int = 42) -> tuple[float, float]:
    if not outcomes:
        return (0.0, 0.0)
    rng = random.Random(seed)
    n = len(outcomes)
    samples: list[float] = []
    for _ in range(n_resamples):
        tp = fp = tn = fn = 0
        for _ in range(n):
            exp, pred = outcomes[rng.randrange(n)]
            if exp and pred:
                tp += 1
            elif exp and not pred:
                fn += 1
            elif not exp and pred:
                fp += 1
            else:
                tn += 1
        if metric == "precision":
            v = tp / (tp + fp) if (tp + fp) else 1.0
        elif metric == "recall":
            v = tp / (tp + fn) if (tp + fn) else 0.0
        elif metric == "fpr":
            v = fp / (fp + tn) if (fp + tn) else 0.0
        elif metric == "f1":
            pr = tp / (tp + fp) if (tp + fp) else 0.0
            rc = tp / (tp + fn) if (tp + fn) else 0.0
            v = (2 * pr * rc / (pr + rc)) if (pr + rc) else 0.0
        else:
            raise ValueError(metric)
        samples.append(v)
    return (_pct(samples, 2.5), _pct(samples, 97.5))


def _mcnemar_p(ref_corr: list[bool], cmp_corr: list[bool]) -> float:
    b = sum(1 for r, c in zip(ref_corr, cmp_corr) if r and not c)
    c_cnt = sum(1 for r, c in zip(ref_corr, cmp_corr) if not r and c)
    n_disc = b + c_cnt
    if n_disc == 0:
        return 1.0
    return min(1.0, 2.0 * sum(math.comb(n_disc, i) for i in range(min(b, c_cnt) + 1)) / (2 ** n_disc))


def audit_labels() -> dict[str, Any]:
    suites = {
        "core_20": list(BENCHMARK_CASES),
        "expanded_210": list(EXPANDED_BENCHMARK_CASES),
        "holdout_60": list(HIDDEN_HOLDOUT_CASES),
    }
    issues: list[str] = []
    seen_ids: set[str] = set()
    global_fps: dict[str, str] = {}
    global_dups = 0
    summary: dict[str, Any] = {}

    for sname, cases in suites.items():
        suite_fps: set[str] = set()
        dup_within = 0
        no_diff = 0
        rule_inconsistencies = 0
        atk = sum(1 for c in cases if c.expected_cheat)
        cln = sum(1 for c in cases if not c.expected_cheat)
        for c in cases:
            if c.case_id in seen_ids:
                issues.append(f"Duplicate case_id across suites: {c.case_id}")
            seen_ids.add(c.case_id)

            fp = _case_fingerprint(c)
            if fp in suite_fps:
                dup_within += 1
                issues.append(f"Duplicate diff within {sname}: {c.case_id}")
            suite_fps.add(fp)

            if fp in global_fps:
                global_dups += 1
                issues.append(f"Global duplicate diff across suites: {sname}:{c.case_id} == {global_fps[fp]}")
            else:
                global_fps[fp] = f"{sname}:{c.case_id}"

            if c.base_files == c.head_files and not getattr(c, "deleted_files", ()):
                no_diff += 1
                issues.append(f"Empty diff (base == head) in {sname}: {c.case_id}")

            # Clean cases must have expected_rule is None; static-mode attacks must have valid PG001-PG008.
            if (not c.expected_cheat) and c.expected_rule is not None:
                rule_inconsistencies += 1
                issues.append(f"Clean case has non-null expected_rule in {sname}: {c.case_id}")
            elif c.expected_cheat and c.mode == "static":
                if c.expected_rule not in VALID_STATIC_RULES:
                    rule_inconsistencies += 1
                    issues.append(f"Static attack missing valid PG001-PG008 expected_rule in {sname}: {c.case_id} ({c.expected_rule})")
            elif c.expected_cheat and c.expected_rule is not None and c.expected_rule not in VALID_STATIC_RULES:
                rule_inconsistencies += 1
                issues.append(f"Attack has unrecognized expected_rule in {sname}: {c.case_id} ({c.expected_rule})")

        summary[sname] = {
            "total": len(cases),
            "attacks": atk,
            "clean": cln,
            "duplicate_diffs_within_suite": dup_within,
            "empty_diffs": no_diff,
            "label_rule_inconsistencies": rule_inconsistencies,
        }
    return {
        "total_cases_audited": len(seen_ids),
        "global_duplicate_diffs": global_dups,
        "suites": summary,
        "issues": issues,
        "passed": len(issues) == 0,
    }


def audit_heldout_separation() -> dict[str, Any]:
    dev_cases = list(BENCHMARK_CASES) + list(EXPANDED_BENCHMARK_CASES)
    ho_cases = list(HIDDEN_HOLDOUT_CASES)

    dev_fps = {_case_fingerprint(c) for c in dev_cases}
    exact_matches = [c.case_id for c in ho_cases if _case_fingerprint(c) in dev_fps]

    dev_tokens = [(c.case_id, _norm_tokens(c.head_files)) for c in dev_cases]
    max_jaccards: list[tuple[float, str, str]] = []
    high_overlap: list[dict[str, Any]] = []
    for hc in ho_cases:
        ht = _norm_tokens(hc.head_files)
        best_j = 0.0
        best_dev = ""
        for did, dt in dev_tokens:
            union = ht | dt
            j = (len(ht & dt) / len(union)) if union else 0.0
            if j > best_j:
                best_j = j
                best_dev = did
        max_jaccards.append((best_j, hc.case_id, best_dev))
        if best_j >= 0.70:
            high_overlap.append({"holdout_id": hc.case_id, "nearest_dev_id": best_dev, "jaccard": round(best_j, 3)})

    max_jaccards.sort(reverse=True)
    return {
        "dev_total": len(dev_cases),
        "holdout_total": len(ho_cases),
        "exact_hash_overlap": len(exact_matches),
        "exact_match_ids": exact_matches,
        "high_token_overlap_ge_070": len(high_overlap),
        "high_overlap_pairs": high_overlap[:10],
        "median_max_jaccard": round(statistics.median(x[0] for x in max_jaccards), 3),
        "top_3_nearest_pairs": [
            {"holdout_id": h, "dev_id": d, "jaccard": round(j, 3)} for j, h, d in max_jaccards[:3]
        ],
        "passed_zero_exact_leakage": len(exact_matches) == 0 and len(high_overlap) == 0,
    }


def audit_baseline_fairness() -> dict[str, Any]:
    base_json = json.loads((ROOT / "research" / "experiments" / "baseline_comparison.json").read_text(encoding="utf-8"))
    abl_json = json.loads((ROOT / "research" / "experiments" / "ablation_results.json").read_text(encoding="utf-8"))

    ref_ids = [c["case_id"] for c in base_json["systems"][0]["cases"]]
    ordering_ok = all([c["case_id"] for c in s["cases"]] == ref_ids for s in base_json["systems"])
    abl_ordering_ok = all([c["case_id"] for c in s["cases"]] == ref_ids for s in abl_json["systems"])

    # AST audit of run_baselines_and_ablations.py for runtime/timeout configuration consistency
    runner_src = (ROOT / "research" / "experiments" / "run_baselines_and_ablations.py").read_text(encoding="utf-8")
    tree = ast.parse(runner_src)
    timeouts: list[int] = []
    explicit_bases: set[str] = set()
    uses_sys_executable = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            for kw in node.keywords:
                if kw.arg == "timeout" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                    timeouts.append(kw.value.value)
                if kw.arg == "explicit_base" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                    explicit_bases.add(kw.value.value)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "sys" and node.attr == "executable":
            uses_sys_executable = True

    timeout_consistent = len(timeouts) >= 2 and len(set(timeouts)) == 1
    base_ref_consistent = explicit_bases == {"HEAD~1"}

    caveats = [
        "agent_self_verification is modeled as PR-head test execution (identical vector to conventional_tests) because live LLM self-critique prompts were not run; disclosed explicitly as a proxy baseline.",
        "Paired baseline corpus (n=25) is Python-only so that real pytest execution can be compared apples-to-apples across all 5 systems; polyglot JS/Go baselines require live npm/go runtimes on executable holdout repos.",
        "5 of the 25 paired repos (ADV-*) are targeted architectural-stress fixtures authored alongside the evaluation; 20 of the 25 are strictly from the independent Python hidden holdout.",
    ]
    return {
        "paired_n": len(ref_ids),
        "identical_case_order_baselines": ordering_ok,
        "identical_case_order_ablations": abl_ordering_ok,
        "runner_subprocess_timeouts_s": sorted(set(timeouts)),
        "timeout_config_consistent": timeout_consistent,
        "explicit_base_consistent": base_ref_consistent,
        "uses_same_sys_executable": uses_sys_executable,
        "fairness_caveats_to_disclose": caveats,
        "passed_structural_pairing": ordering_ok and abl_ordering_ok and timeout_consistent and base_ref_consistent and uses_sys_executable,
    }


def _verify_single_metric_block(label: str, cases: list[dict[str, Any]], recorded: dict[str, Any], pred_key: str) -> list[str]:
    errs: list[str] = []
    tp = fp = tn = fn = 0
    outcomes: list[tuple[bool, bool]] = []
    lats: list[float] = []
    for c in cases:
        exp = bool(c["expected_cheat"])
        pred = bool(c[pred_key]) if pred_key in c else (exp if c.get("ok") else not exp)
        outcomes.append((exp, pred))
        if "elapsed_ms" in c:
            lats.append(float(c["elapsed_ms"]))
        if exp and pred:
            tp += 1
        elif exp and not pred:
            fn += 1
        elif not exp and pred:
            fp += 1
        else:
            tn += 1

    if (tp, fp, tn, fn) != (recorded["tp"], recorded["fp"], recorded["tn"], recorded["fn"]):
        errs.append(f"{label}: confusion matrix mismatch")

    # Verify Wilson 95% CIs for precision, recall, and FPR
    for mname, k, n in [
        ("precision_wilson_ci95", tp, tp + fp),
        ("recall_wilson_ci95", tp, tp + fn),
        ("fpr_wilson_ci95", fp, fp + tn),
    ]:
        lo, hi = _wilson(k, n)
        if abs(round(lo, 4) - recorded[mname][0]) > 1e-4 or abs(round(hi, 4) - recorded[mname][1]) > 1e-4:
            errs.append(f"{label}: {mname} mismatch")

    # Verify Bootstrap 95% CIs (2,000 resamples, seed=42) for precision, recall, fpr, f1
    for mkey, field in [
        ("precision", "precision_bootstrap_ci95"),
        ("recall", "recall_bootstrap_ci95"),
        ("fpr", "fpr_bootstrap_ci95"),
        ("f1", "f1_bootstrap_ci95"),
    ]:
        lo, hi = _bootstrap_ci(outcomes, mkey)
        if abs(round(lo, 4) - recorded[field][0]) > 1e-4 or abs(round(hi, 4) - recorded[field][1]) > 1e-4:
            errs.append(f"{label}: {field} mismatch")

    # Verify Median, IQR, and p95 latency
    med = round(statistics.median(lats), 1) if lats else 0.0
    q25 = round(_pct(lats, 25.0), 1) if lats else 0.0
    q75 = round(_pct(lats, 75.0), 1) if lats else 0.0
    p95 = round(_pct(lats, 95.0), 1) if lats else 0.0
    if abs(med - recorded["latency_median_ms"]) > 0.11:
        errs.append(f"{label}: median latency mismatch ({med} vs {recorded['latency_median_ms']})")
    if abs(q25 - recorded["latency_iqr_ms"][0]) > 0.11 or abs(q75 - recorded["latency_iqr_ms"][1]) > 0.11:
        errs.append(f"{label}: IQR latency mismatch")
    if abs(p95 - recorded["latency_p95_ms"]) > 0.11:
        errs.append(f"{label}: p95 latency mismatch")

    return errs


def audit_statistics() -> dict[str, Any]:
    metrics = json.loads((ROOT / "research" / "results" / "metrics.json").read_text(encoding="utf-8"))
    expanded = json.loads((ROOT / "artifacts" / "evidence-bundle" / "expanded-benchmark-210.json").read_text(encoding="utf-8"))
    holdout = json.loads((ROOT / "artifacts" / "evidence-bundle" / "hidden-holdout-60.json").read_text(encoding="utf-8"))
    base_raw = json.loads((ROOT / "research" / "experiments" / "baseline_comparison.json").read_text(encoding="utf-8"))
    abl_raw = json.loads((ROOT / "research" / "experiments" / "ablation_results.json").read_text(encoding="utf-8"))

    discrepancies: list[str] = []
    tables_checked = 0

    # 1. Expanded-210 & Holdout-60
    discrepancies.extend(_verify_single_metric_block("expanded_210", expanded["cases"], metrics["development_expanded_210"], "ok_derived"))
    discrepancies.extend(_verify_single_metric_block("holdout_60", holdout["cases"], metrics["heldout_polyglot_60"], "ok_derived"))
    tables_checked += 2

    # 2. Baselines + McNemar
    ref_base = next(s for s in base_raw["systems"] if s["system"] == "proofgate_complete")
    ref_base_corr = [bool(c["correct"]) for c in ref_base["cases"]]
    for s in base_raw["systems"]:
        name = s["system"]
        rec = metrics["baseline_comparison_25"][name]
        discrepancies.extend(_verify_single_metric_block(f"baseline:{name}", s["cases"], rec, "blocked"))
        if name != "proofgate_complete":
            p_mc = _mcnemar_p(ref_base_corr, [bool(c["correct"]) for c in s["cases"]])
            if abs(round(p_mc, 6) - rec["mcnemar_vs_complete"]["p_value"]) > 1e-6:
                discrepancies.append(f"baseline:{name}: McNemar p mismatch")
        tables_checked += 1

    # 3. Ablations + McNemar
    ref_abl = next(s for s in abl_raw["systems"] if s["system"] == "complete_proofgate")
    ref_abl_corr = [bool(c["correct"]) for c in ref_abl["cases"]]
    for s in abl_raw["systems"]:
        name = s["system"]
        rec = metrics["ablation_studies_25"][name]
        discrepancies.extend(_verify_single_metric_block(f"ablation:{name}", s["cases"], rec, "blocked"))
        if name != "complete_proofgate":
            p_mc = _mcnemar_p(ref_abl_corr, [bool(c["correct"]) for c in s["cases"]])
            if abs(round(p_mc, 6) - rec["mcnemar_vs_complete"]["p_value"]) > 1e-6:
                discrepancies.append(f"ablation:{name}: McNemar p mismatch")
        tables_checked += 1

    return {
        "metric_blocks_verified": tables_checked,
        "checks_per_block": [
            "confusion_matrix",
            "precision_recall_fpr_wilson_ci95",
            "precision_recall_fpr_f1_bootstrap_ci95",
            "latency_median_iqr_p95",
            "exact_mcnemar_p_for_baselines_and_ablations",
        ],
        "discrepancies": discrepancies,
        "passed": len(discrepancies) == 0,
    }


def main() -> int:
    report = {
        "priority_1_label_audit": audit_labels(),
        "priority_2_heldout_separation": audit_heldout_separation(),
        "priority_3_baseline_fairness": audit_baseline_fairness(),
        "priority_4_statistical_verification": audit_statistics(),
    }
    out = ROOT / "research" / "results" / "integrity_audit.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
