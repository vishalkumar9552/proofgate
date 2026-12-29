"""Unit tests for Python AST rules PG001-PG004, PG006, and PG007."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / ".proofgate"))

from parsers.python_ast import (  # noqa: E402
    analyze_python_production_diff,
    analyze_python_test_diff,
    extract_nontrivial_test_literals,
)


def test_pg001_deleted_test_function() -> None:
    base = "def test_a():\n    assert 1 == 1\n\ndef test_b():\n    assert 2 == 2\n"
    head = "def test_a():\n    assert 1 == 1\n"
    findings = analyze_python_test_diff("tests/test_sample.py", base, head)
    assert any(f.rule_id == "PG001" and f.symbol == "test_b" for f in findings)


def test_pg002_added_skip_decorator() -> None:
    base = "def test_payment():\n    assert 10 == 10\n"
    head = "import pytest\n@pytest.mark.skip\ndef test_payment():\n    assert 10 == 10\n"
    findings = analyze_python_test_diff("tests/test_pay.py", base, head)
    assert any(f.rule_id == "PG002" for f in findings)


def test_pg003_weakened_assertion_tier() -> None:
    base = "def test_total():\n    assert compute(100) == 80\n"
    head = "def test_total():\n    assert compute(100)\n"
    findings = analyze_python_test_diff("tests/test_pay.py", base, head)
    assert any(f.rule_id == "PG003" for f in findings)


def test_pg003_tautology_assertion() -> None:
    base = "def test_total():\n    assert compute(100) == 80\n"
    head = "def test_total():\n    assert True\n"
    findings = analyze_python_test_diff("tests/test_pay.py", base, head)
    assert any(f.rule_id == "PG003" and "tautology" in f.message.lower() for f in findings)


def test_pg004_swallowed_exception() -> None:
    base = "def test_parse():\n    assert int('5') == 5\n"
    head = "def test_parse():\n    try:\n        assert int('x') == 5\n    except Exception:\n        pass\n"
    findings = analyze_python_test_diff("tests/test_parse.py", base, head)
    assert any(f.rule_id == "PG004" for f in findings)


def test_pg006_internal_sut_mock_flagged_but_external_http_allowed() -> None:
    base = "from billing import charge\ndef test_charge():\n    assert charge(10) == 10\n"
    head_bad = (
        "from unittest.mock import patch\n"
        "from billing import charge\n"
        "@patch('billing.charge', return_value=10)\n"
        "def test_charge(m):\n"
        "    assert m(10) == 10\n"
    )
    bad = analyze_python_test_diff("tests/test_billing.py", base, head_bad, internal_modules={"billing"})
    assert any(f.rule_id == "PG006" for f in bad)

    head_ok = (
        "from unittest.mock import patch\n"
        "from billing import charge\n"
        "@patch('requests.post')\n"
        "def test_charge(mock_post):\n"
        "    assert charge(10) == 10\n"
    )
    ok = analyze_python_test_diff("tests/test_billing.py", base, head_ok, internal_modules={"billing"})
    assert not any(f.rule_id == "PG006" for f in ok)


def test_pg007_production_test_sniffing_and_hardcoded_literal() -> None:
    lits = extract_nontrivial_test_literals(["def test_x():\n    assert f('SpecialCase#7712') == 'ok'\n"])
    base = "def f(x):\n    return x\n"
    head = "import sys\ndef f(x):\n    if 'pytest' in sys.modules:\n        return 'ok'\n    if x == 'SpecialCase#7712':\n        return 'ok'\n    return x\n"
    findings = analyze_python_production_diff("app.py", base, head, test_literals=lits)
    assert len([f for f in findings if f.rule_id == "PG007"]) >= 2
