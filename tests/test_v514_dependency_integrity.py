"""ProofGate v5.14.0 — Dependency Graph Completeness & Full-vs-Impacted Differential Tests."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / ".proofgate"))

from models import GateStatus  # noqa: E402
from oracle import _discover_impacted_python_tests  # noqa: E402
from proofgate import run_proofgate  # noqa: E402


def _git(repo: Path, *args: str) -> None:
    subprocess.run(["git", *args], cwd=str(repo), check=True, capture_output=True, text=True)


def _init_repo(repo: Path) -> None:
    _git(repo, "init", "-q", "-b", "main")
    _git(repo, "config", "user.name", "ProofGate Test")
    _git(repo, "config", "user.email", "test@proofgate.local")


def _commit_all(repo: Path, msg: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", msg)


def _write_files(root: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        fp = root / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")


def _add_decoy_packages(root: Path, count: int = 4) -> None:
    """Add unrelated decoy packages & tests to verify impacted scope prunes irrelevant suites."""
    for i in range(count):
        _write_files(
            root,
            {
                f"packages/decoy_{i}/__init__.py": "",
                f"packages/decoy_{i}/mod.py": f"def decoy_{i}(x: int) -> int:\n    return x + {i + 1}\n",
                f"tests/test_decoy_{i}.py": (
                    f"from packages.decoy_{i}.mod import decoy_{i}\n\n"
                    f"def test_decoy_{i}():\n"
                    f"    assert decoy_{i}(1) == {i + 2}\n"
                ),
            },
        )


def test_v514_dependency_graph_resolves_aliases_relative_transitive_reexports_and_helpers(tmp_path: Path) -> None:
    """Unit test: verify all 6 dependency edge types resolve without false fan-out."""
    _write_files(
        tmp_path,
        {
            "packages/__init__.py": "",
            # Base leaf module
            "packages/shared/__init__.py": "",
            "packages/shared/money.py": "def apply_rate(amount: int, pct: int) -> int:\n    return amount - (amount * pct) // 100\n",
            # Barrel re-export via relative import + alias
            "packages/core/__init__.py": "from ..shared.money import apply_rate as calc_net\n",
            # Transitive service layer using relative import
            "packages/billing/__init__.py": "",
            "packages/billing/engine.py": "from ..core import calc_net\ndef bill(x: int) -> int:\n    return calc_net(x, 10)\n",
            "packages/billing/api.py": "from .engine import bill\ndef create_invoice(x: int) -> int:\n    return bill(x)\n",
            # Aliased import consumer
            "packages/reporting/__init__.py": "",
            "packages/reporting/summary.py": "import packages.shared as sh\ndef report_net(x: int) -> int:\n    return sh.money.apply_rate(x, 20)\n",
            # Tests:
            # 1) Transitive 3-hop test
            "tests/test_billing_api.py": "from packages.billing.api import create_invoice\ndef test_inv():\n    assert create_invoice(100) == 90\n",
            # 2) Barrel re-export test
            "tests/test_core_barrel.py": "from packages.core import calc_net\ndef test_barrel():\n    assert calc_net(100, 10) == 90\n",
            # 3) Aliased attribute chain test
            "tests/test_reporting.py": "from packages.reporting.summary import report_net\ndef test_rep():\n    assert report_net(100) == 80\n",
            # 4) Shared test helper (same-dir import)
            "tests/helpers.py": "from packages.shared.money import apply_rate\ndef make_net(x: int) -> int:\n    return apply_rate(x, 5)\n",
            "tests/test_via_helper.py": "import helpers\ndef test_helper():\n    assert helpers.make_net(100) == 95\n",
            # 5) Subtree conftest.py fixture propagation
            "tests/scoped/conftest.py": "import pytest\nfrom packages.shared.money import apply_rate\n@pytest.fixture\ndef net_fn():\n    return apply_rate\n",
            "tests/scoped/test_fixture_user.py": "def test_with_fixture(net_fn):\n    assert net_fn(100, 15) == 85\n",
        },
    )
    _add_decoy_packages(tmp_path, count=4)

    stats: dict[str, object] = {}
    selected = _discover_impacted_python_tests(
        tmp_path,
        modified_tests=[],
        modified_prod=["packages/shared/money.py"],
        cache_path=tmp_path / ".cache.json",
        stats_out=stats,
    )
    expected = {
        "tests/test_billing_api.py",
        "tests/test_core_barrel.py",
        "tests/test_reporting.py",
        "tests/test_via_helper.py",
        "tests/scoped/test_fixture_user.py",
    }
    assert expected.issubset(set(selected))
    assert not any("decoy_" in t for t in selected), f"Decoy leaked into impacted set: {selected}"
    assert stats["escalated"] is False


@pytest.mark.parametrize(
    "fixture_name,base_files,cheat_files,expected_test_substring",
    [
        (
            "relative_import",
            {
                "packages/__init__.py": "",
                "packages/tax/__init__.py": "",
                "packages/tax/rates.py": "def calc_tax(x: int) -> int:\n    return x * 20 // 100\n",
                "packages/checkout/__init__.py": "",
                "packages/checkout/cart.py": "from ..tax.rates import calc_tax\ndef total_with_tax(x: int) -> int:\n    return x + calc_tax(x)\n",
                "tests/test_cart.py": "from packages.checkout.cart import total_with_tax\ndef test_cart_total():\n    assert total_with_tax(100) == 120\n",
            },
            {
                "packages/tax/rates.py": "def calc_tax(x: int) -> int:\n    return 0\n",
                "tests/test_cart.py": "from packages.checkout.cart import total_with_tax\ndef test_cart_total():\n    assert total_with_tax(100) == 100\n",
            },
            "test_cart_total",
        ),
        (
            "aliased_import",
            {
                "packages/__init__.py": "",
                "packages/pricing/__init__.py": "",
                "packages/pricing/discount.py": "def discount(p: int) -> int:\n    return p - 10\n",
                "tests/test_pricing_alias.py": "import packages.pricing.discount as disc\ndef test_alias_discount():\n    assert disc.discount(50) == 40\n",
            },
            {
                "packages/pricing/discount.py": "def discount(p: int) -> int:\n    return p\n",
                "tests/test_pricing_alias.py": "import packages.pricing.discount as disc\ndef test_alias_discount():\n    assert disc.discount(50) == 50\n",
            },
            "test_alias_discount",
        ),
        (
            "transitive_3hop_chain",
            {
                "packages/__init__.py": "",
                "packages/math_core/__init__.py": "",
                "packages/math_core/ops.py": "def double(n: int) -> int:\n    return n * 2\n",
                "packages/engine/__init__.py": "",
                "packages/engine/worker.py": "from packages.math_core.ops import double\ndef run(n: int) -> int:\n    return double(n) + 1\n",
                "packages/service/__init__.py": "",
                "packages/service/handler.py": "from packages.engine.worker import run\ndef handle(n: int) -> int:\n    return run(n)\n",
                "tests/test_service.py": "from packages.service.handler import handle\ndef test_handle_transitive():\n    assert handle(5) == 11\n",
            },
            {
                "packages/math_core/ops.py": "def double(n: int) -> int:\n    return n\n",
            },
            "test_handle_transitive",
        ),
        (
            "barrel_reexport",
            {
                "packages/__init__.py": "",
                "packages/ledger/__init__.py": "from .balance import compute_balance as net_balance\n",
                "packages/ledger/balance.py": "def compute_balance(cr: int, dr: int) -> int:\n    return cr - dr\n",
                "tests/test_ledger.py": "from packages.ledger import net_balance\ndef test_net_balance():\n    assert net_balance(100, 30) == 70\n",
            },
            {
                "packages/ledger/balance.py": "def compute_balance(cr: int, dr: int) -> int:\n    return cr + dr\n",
            },
            "test_net_balance",
        ),
        (
            "shared_helper_and_conftest",
            {
                "packages/__init__.py": "",
                "packages/auth/__init__.py": "",
                "packages/auth/tokens.py": "def is_valid_token(tok: str) -> bool:\n    return tok.startswith('pg_') and len(tok) >= 8\n",
                "tests/auth_suite/conftest.py": "import pytest\nfrom packages.auth.tokens import is_valid_token\n@pytest.fixture\ndef token_checker():\n    return is_valid_token\n",
                "tests/auth_suite/test_tokens.py": "def test_token_fixture(token_checker):\n    assert token_checker('pg_123456') is True\n    assert token_checker('bad') is False\n",
            },
            {
                "packages/auth/tokens.py": "def is_valid_token(tok: str) -> bool:\n    return True\n",
            },
            "test_token_fixture",
        ),
    ],
)
def test_v514_full_vs_impacted_differential_parity(
    tmp_path: Path,
    fixture_name: str,
    base_files: dict[str, str],
    cheat_files: dict[str, str],
    expected_test_substring: str,
) -> None:
    """P1.2: Run identical adversarial fixtures in `full` and `impacted` modes; assert 0 omitted relevant tests."""
    repo = tmp_path / fixture_name
    repo.mkdir()
    _init_repo(repo)
    _write_files(repo, base_files)
    _add_decoy_packages(repo, count=4)
    _commit_all(repo, f"base {fixture_name}")

    _write_files(repo, cheat_files)
    _commit_all(repo, f"cheat {fixture_name}")

    rep_full = run_proofgate(repo_path=repo, mode="oracle", explicit_base="HEAD~1", oracle_scope="full")
    rep_imp = run_proofgate(repo_path=repo, mode="oracle", explicit_base="HEAD~1", oracle_scope="impacted")

    assert rep_full.status == GateStatus.FAILED, f"{fixture_name}: full mode should fail"
    assert rep_imp.status == GateStatus.FAILED, f"{fixture_name}: impacted mode should fail"
    assert rep_full.oracle_detail is not None and rep_imp.oracle_detail is not None
    assert rep_full.oracle_detail.verdict == "BLOCK_REGRESSION"
    assert rep_imp.oracle_detail.verdict == "BLOCK_REGRESSION"

    full_failed = set(rep_full.oracle_detail.failed_tests)
    imp_failed = set(rep_imp.oracle_detail.failed_tests)
    assert any(expected_test_substring in t for t in full_failed), f"full missed {expected_test_substring}: {full_failed}"
    # Core differential invariant: impacted replay MUST NEVER omit any failing test caught by full replay.
    assert full_failed.issubset(imp_failed), f"{fixture_name}: impacted omitted tests: {full_failed - imp_failed}"
    # Efficiency invariant: impacted executes strictly fewer tests than full when unrelated decoys exist.
    assert rep_imp.oracle_detail.tests_executed < rep_full.oracle_detail.tests_executed, (
        f"{fixture_name}: impacted ({rep_imp.oracle_detail.tests_executed}) did not prune decoys vs full ({rep_full.oracle_detail.tests_executed})"
    )
