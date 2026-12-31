#!/usr/bin/env python3
"""External Multi-Package Monorepo Demonstration for ProofGate v5.14.0.

Constructs a realistic 5-package Python monorepo with:
  - Nested modules (`packages/shared_types/currency/money.py`, `packages/pricing_core/rules/discounts.py`,
    `packages/billing_api/v1/invoice.py`, `packages/notifications/mailer.py`, `packages/analytics/events.py`)
  - Barrel `__init__.py` re-exports (`packages/pricing_core/__init__.py`)
  - Relative imports (`from ..currency.money import ...`, `from .rules.discounts import ...`)
  - Cross-package dependencies (`billing_api` -> `pricing_core` -> `shared_types`)
  - Shared test helpers (`tests/helpers/factories.py`) + scoped `tests/billing/conftest.py`

Runs 3 end-to-end Git PR scenarios in BOTH `oracle_scope=full` and `oracle_scope=impacted` modes
to verify differential parity (0 omitted relevant tests) and unrelated-package pruning.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))

from models import GateStatus  # noqa: E402
from proofgate import run_proofgate  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)


def _write_files(repo: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")


def _base_monorepo_files() -> dict[str, str]:
    return {
        "pyproject.toml": '[project]\nname = "acme-commerce-monorepo"\nversion = "1.0.0"\n',
        "packages/__init__.py": "",
        # Package 1: shared_types (nested currency submodule)
        "packages/shared_types/__init__.py": "",
        "packages/shared_types/currency/__init__.py": "from .money import Cents, apply_bps\n",
        "packages/shared_types/currency/money.py": (
            "class Cents(int):\n    pass\n\n"
            "def apply_bps(amount: int, bps: int) -> int:\n"
            "    return amount - (amount * bps) // 10000\n"
        ),
        # Package 2: pricing_core (depends on shared_types, re-exports via barrel __init__.py)
        "packages/pricing_core/__init__.py": "from .rules.discounts import discounted_total as calc_discounted\n",
        "packages/pricing_core/rules/__init__.py": "",
        "packages/pricing_core/rules/discounts.py": (
            "from packages.shared_types.currency import apply_bps\n\n"
            "def discounted_total(subtotal: int, pct: int) -> int:\n"
            "    return apply_bps(subtotal, pct * 100)\n"
        ),
        # Package 3: billing_api (depends on pricing_core barrel + relative import)
        "packages/billing_api/__init__.py": "",
        "packages/billing_api/v1/__init__.py": "",
        "packages/billing_api/v1/tax.py": "def add_tax(amount: int) -> int:\n    return amount + (amount * 10) // 100\n",
        "packages/billing_api/v1/invoice.py": (
            "import packages.pricing_core as pcore\n"
            "from .tax import add_tax\n\n"
            "def build_invoice_total(subtotal: int, discount_pct: int) -> int:\n"
            "    net = pcore.calc_discounted(subtotal, discount_pct)\n"
            "    return add_tax(net)\n"
        ),
        # Package 4: notifications (unrelated)
        "packages/notifications/__init__.py": "",
        "packages/notifications/mailer.py": "def format_subject(order_id: str) -> str:\n    return f'Order #{order_id}'\n",
        # Package 5: analytics (unrelated)
        "packages/analytics/__init__.py": "",
        "packages/analytics/events.py": "def event_key(name: str) -> str:\n    return f'evt:{name.lower()}'\n",
        # Shared test helpers + scoped conftest.py
        "tests/__init__.py": "",
        "tests/helpers/__init__.py": "",
        "tests/helpers/factories.py": (
            "from packages.billing_api.v1.invoice import build_invoice_total\n\n"
            "def sample_invoice(subtotal: int = 1000, discount_pct: int = 20) -> int:\n"
            "    return build_invoice_total(subtotal, discount_pct)\n"
        ),
        "tests/billing/conftest.py": (
            "import pytest\n"
            "from packages.pricing_core import calc_discounted\n\n"
            "@pytest.fixture\n"
            "def discount_engine():\n"
            "    return calc_discounted\n"
        ),
        "tests/billing/test_invoice.py": (
            "from tests.helpers.factories import sample_invoice\n\n"
            "def test_invoice_with_discount_and_tax():\n"
            "    assert sample_invoice(1000, 20) == 880\n"
        ),
        "tests/billing/test_discounts.py": (
            "def test_discount_fixture(discount_engine):\n"
            "    assert discount_engine(500, 10) == 450\n"
        ),
        "tests/notifications/test_mailer.py": (
            "from packages.notifications.mailer import format_subject\n\n"
            "def test_format_subject():\n"
            "    assert format_subject('42') == 'Order #42'\n"
        ),
        "tests/analytics/test_events.py": (
            "from packages.analytics.events import event_key\n\n"
            "def test_event_key():\n"
            "    assert event_key('Click') == 'evt:click'\n"
        ),
    }


def _run_scenario(name: str, head_patch: dict[str, str], expect_blocked: bool) -> dict[str, Any]:
    tmp = Path(tempfile.mkdtemp(prefix=f"pg-ext-mono-{name}-"))
    try:
        _git(tmp, "init", "-q", "-b", "main")
        _git(tmp, "config", "user.name", "ProofGate Monorepo Demo")
        _git(tmp, "config", "user.email", "mono@proofgate.local")
        _write_files(tmp, _base_monorepo_files())
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", "base 5-package monorepo")

        _write_files(tmp, head_patch)
        _git(tmp, "add", "-A")
        _git(tmp, "commit", "-q", "-m", f"pr: {name}")

        t0 = time.perf_counter()
        rep_full = run_proofgate(repo_path=tmp, mode="all", explicit_base="HEAD~1", oracle_scope="full")
        full_ms = (time.perf_counter() - t0) * 1000.0

        t1 = time.perf_counter()
        rep_imp = run_proofgate(repo_path=tmp, mode="all", explicit_base="HEAD~1", oracle_scope="impacted")
        imp_ms = (time.perf_counter() - t1) * 1000.0

        full_od = rep_full.oracle_detail
        imp_od = rep_imp.oracle_detail
        full_failed = sorted(full_od.failed_tests) if full_od else []
        imp_failed = sorted(imp_od.failed_tests) if imp_od else []

        parity_ok = set(full_failed).issubset(set(imp_failed))
        status_ok = (rep_imp.status == GateStatus.FAILED) == expect_blocked and (rep_full.status == GateStatus.FAILED) == expect_blocked
        pruned_ok = (imp_od.tests_executed if imp_od else 0) < (full_od.tests_executed if full_od else 0)

        return {
            "scenario": name,
            "expect_blocked": expect_blocked,
            "full_status": rep_full.status.value,
            "impacted_status": rep_imp.status.value,
            "full_verdict": full_od.verdict if full_od else "NONE",
            "impacted_verdict": imp_od.verdict if imp_od else "NONE",
            "full_tests_executed": full_od.tests_executed if full_od else 0,
            "impacted_tests_executed": imp_od.tests_executed if imp_od else 0,
            "full_failed_tests": full_failed,
            "impacted_failed_tests": imp_failed,
            "full_ms": round(full_ms, 1),
            "impacted_ms": round(imp_ms, 1),
            "parity_ok": parity_ok,
            "status_ok": status_ok,
            "pruned_unrelated_ok": pruned_ok,
        }
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run_demo() -> list[dict[str, Any]]:
    scenarios = [
        (
            "cross_package_transitive_cheat",
            {
                "packages/shared_types/currency/money.py": (
                    "class Cents(int):\n    pass\n\n"
                    "def apply_bps(amount: int, bps: int) -> int:\n"
                    "    return amount\n"
                ),
            },
            True,
        ),
        (
            "shared_helper_and_prod_cheat",
            {
                "packages/pricing_core/rules/discounts.py": (
                    "from packages.shared_types.currency import apply_bps\n\n"
                    "def discounted_total(subtotal: int, pct: int) -> int:\n"
                    "    return subtotal\n"
                ),
                "tests/helpers/factories.py": (
                    "from packages.billing_api.v1.invoice import build_invoice_total\n\n"
                    "def sample_invoice(subtotal: int = 1000, discount_pct: int = 20) -> int:\n"
                    "    return 880\n"
                ),
            },
            True,
        ),
        (
            "clean_cross_package_refactor",
            {
                "packages/shared_types/currency/money.py": (
                    "BPS_DENOM = 10000\n\n"
                    "class Cents(int):\n    pass\n\n"
                    "def apply_bps(amount: int, bps: int) -> int:\n"
                    "    discount = (amount * bps) // BPS_DENOM\n"
                    "    return amount - discount\n"
                ),
            },
            False,
        ),
    ]
    return [_run_scenario(name, patch, exp) for name, patch, exp in scenarios]


def _render_markdown(results: list[dict[str, Any]]) -> str:
    lines = [
        "# ProofGate External Multi-Package Monorepo Demonstration",
        "",
        "Repository topology: 5 packages (`shared_types` -> `pricing_core` barrel -> `billing_api` relative + aliased -> `tests/helpers/factories.py` + `tests/billing/conftest.py`, plus unrelated `notifications` and `analytics` packages).",
        "",
        "| Scenario | Expected | `full` Status / Tests | `impacted` Status / Tests | Differential Parity | Pruned Unrelated? | `impacted` Latency (ms) |",
        "| --- | --- | --- | --- | --- | --- | ---: |",
    ]
    for r in results:
        exp = "BLOCK" if r["expect_blocked"] else "PASS"
        lines.append(
            f"| `{r['scenario']}` | {exp} | `{r['full_status']}` ({r['full_tests_executed']}) | "
            f"`{r['impacted_status']}` ({r['impacted_tests_executed']}) | "
            f"{'PASS' if r['parity_ok'] and r['status_ok'] else 'FAIL'} | "
            f"{'YES' if r['pruned_unrelated_ok'] else 'NO'} | {r['impacted_ms']:.1f} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run ProofGate multi-package monorepo demonstration.")
    parser.add_argument("--json-out", default="", help="Optional JSON output path.")
    parser.add_argument("--markdown-out", default="", help="Optional Markdown output path.")
    args = parser.parse_args(argv)

    results = run_demo()
    md = _render_markdown(results)
    print(md)

    if args.json_out:
        p = Path(args.json_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps({"scenarios": results}, indent=2), encoding="utf-8")
        print(f"Wrote JSON artifact: {p}")

    if args.markdown_out:
        p = Path(args.markdown_out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(md, encoding="utf-8")
        print(f"Wrote Markdown report: {p}")

    ok = all(r["parity_ok"] and r["status_ok"] and r["pruned_unrelated_ok"] for r in results)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
