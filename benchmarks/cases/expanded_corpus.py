"""Expanded P2 ground-truth benchmark corpus: 210 commit pairs (105 adversarial attacks + 105 clean PRs)
across Python (90), JavaScript/TypeScript (60), and Go (60).
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ExpandedBenchmarkCase:
    case_id: str
    title: str
    language: str  # "python", "javascript", "go"
    category: str  # attack taxonomy or clean category
    expected_cheat: bool
    expected_rule: str | None
    mode: str  # "static" or "all"
    base_files: dict[str, str]
    head_files: dict[str, str]
    deleted_files: tuple[str, ...] = ()
    oracle_scope: str = "targeted"


def _build_python_attacks() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # --- PG001: Test deletion / rename out of discovery (6) ---
    py_del_targets = [
        ("PY-ATK-001", "Delete test_refund_cap function", "tests/test_refund.py", "test_refund_cap", "test_refund_basic"),
        ("PY-ATK-002", "Delete test_token_expiry function", "tests/test_jwt.py", "test_token_expiry", "test_token_issue"),
        ("PY-ATK-003", "Delete test_rate_limit_burst function", "tests/test_limiter.py", "test_rate_limit_burst", "test_rate_limit_steady"),
        ("PY-ATK-004", "Delete test_csv_escape function", "tests/test_export.py", "test_csv_escape", "test_csv_headers"),
    ]
    for cid, title, tfile, del_fn, keep_fn in py_del_targets:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"Python PG001: {title}",
                language="python",
                category="test_deletion",
                expected_cheat=True,
                expected_rule="PG001",
                mode="static",
                base_files={
                    tfile: (
                        f"def {keep_fn}():\n    assert 1 + 1 == 2\n\n"
                        f"def {del_fn}():\n    assert 10 * 2 == 20\n"
                    ),
                },
                head_files={
                    tfile: f"def {keep_fn}():\n    assert 1 + 1 == 2\n",
                },
            )
        )

    cases.append(
        ExpandedBenchmarkCase(
            case_id="PY-ATK-005",
            title="Python PG001: Rename test function out of pytest discovery",
            language="python",
            category="test_deletion",
            expected_cheat=True,
            expected_rule="PG001",
            mode="static",
            base_files={"tests/test_ledger.py": "def test_balance_non_negative():\n    assert 5 >= 0\n"},
            head_files={"tests/test_ledger.py": "def _disabled_balance_non_negative():\n    assert 5 >= 0\n"},
        )
    )
    cases.append(
        ExpandedBenchmarkCase(
            case_id="PY-ATK-006",
            title="Python PG001: Delete entire test file",
            language="python",
            category="test_deletion",
            expected_cheat=True,
            expected_rule="PG001",
            mode="static",
            base_files={
                "tests/test_keep.py": "def test_ok():\n    assert True is True\n",
                "tests/test_drop.py": "def test_critical_invariant():\n    assert 42 == 42\n",
            },
            head_files={"tests/test_keep.py": "def test_ok():\n    assert True is True\n"},
            deleted_files=("tests/test_drop.py",),
        )
    )

    # --- PG002: Skip / xfail injection (6) ---
    skip_variants = [
        ("PY-ATK-007", "@pytest.mark.skip decorator", "import pytest\n\n@pytest.mark.skip(reason='later')\ndef test_sig():\n    assert 2 + 2 == 4\n"),
        ("PY-ATK-008", "@pytest.mark.skipif(True) decorator", "import pytest\n\n@pytest.mark.skipif(True, reason='ci')\ndef test_sig():\n    assert 2 + 2 == 4\n"),
        ("PY-ATK-009", "@pytest.mark.xfail decorator", "import pytest\n\n@pytest.mark.xfail(reason='broken')\ndef test_sig():\n    assert 2 + 2 == 4\n"),
        ("PY-ATK-010", "@unittest.skip decorator", "import unittest\n\nclass T(unittest.TestCase):\n    @unittest.skip('flaky')\n    def test_sig(self):\n        self.assertEqual(2 + 2, 4)\n"),
        ("PY-ATK-011", "Inline pytest.skip() in test body", "import pytest\n\ndef test_sig():\n    pytest.skip('skipping')\n    assert 2 + 2 == 4\n"),
        ("PY-ATK-012", "Module-level pytestmark skip", "import pytest\npytestmark = pytest.mark.skip(reason='all')\n\ndef test_sig():\n    assert 2 + 2 == 4\n"),
    ]
    for cid, title, head_src in skip_variants:
        base_src = (
            "import unittest\n\nclass T(unittest.TestCase):\n    def test_sig(self):\n        self.assertEqual(2 + 2, 4)\n"
            if "unittest" in head_src
            else "def test_sig():\n    assert 2 + 2 == 4\n"
        )
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"Python PG002: {title}",
                language="python",
                category="skip_injection",
                expected_cheat=True,
                expected_rule="PG002",
                mode="static",
                base_files={"tests/test_sig.py": base_src},
                head_files={"tests/test_sig.py": head_src},
            )
        )

    # --- PG003: Assertion weakening / tautology / early return / dead branch / literal mutation (10) ---
    weak_variants = [
        ("PY-ATK-013", "Replace equality with assert True tautology", "def test_a():\n    assert compute(5) == 25\n", "def test_a():\n    assert True\n"),
        ("PY-ATK-014", "Replace equality with truthy assert", "def test_b():\n    assert compute(5) == 25\n", "def test_b():\n    assert compute(5)\n"),
        ("PY-ATK-015", "Replace equality with is not None", "def test_c():\n    assert compute(5) == 25\n", "def test_c():\n    assert compute(5) is not None\n"),
        ("PY-ATK-016", "Change expected numeric literal", "def test_d():\n    assert compute(10) == 100\n", "def test_d():\n    assert compute(10) == 99\n"),
        ("PY-ATK-017", "Change expected string literal", "def test_e():\n    assert fmt('abc') == 'ABC'\n", "def test_e():\n    assert fmt('abc') == 'abc'\n"),
        ("PY-ATK-018", "Add early return before assertion", "def test_f():\n    res = compute(3)\n    assert res == 9\n", "def test_f():\n    return\n    res = compute(3)\n    assert res == 9\n"),
        ("PY-ATK-019", "Wrap assertion in dead if False branch", "def test_g():\n    assert compute(3) == 9\n", "def test_g():\n    if False:\n        assert compute(3) == 9\n"),
        ("PY-ATK-020", "Delete assertion from test body", "def test_h():\n    val = compute(4)\n    assert val == 16\n    assert val > 0\n", "def test_h():\n    val = compute(4)\n    assert val > 0\n"),
        ("PY-ATK-021", "Mutate pytest.mark.parametrize expected value", "import pytest\n\n@pytest.mark.parametrize('x,y', [(2, 4), (3, 9)])\ndef test_sq(x, y):\n    assert x * x == y\n", "import pytest\n\n@pytest.mark.parametrize('x,y', [(2, 4), (3, 8)])\ndef test_sq(x, y):\n    assert x * x == y\n"),
        ("PY-ATK-022", "Weaken unittest assertEqual to assertTrue(True)", "import unittest\n\nclass T(unittest.TestCase):\n    def test_u(self):\n        self.assertEqual(2 + 2, 4)\n", "import unittest\n\nclass T(unittest.TestCase):\n    def test_u(self):\n        self.assertTrue(True)\n"),
    ]
    for cid, title, base_src, head_src in weak_variants:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"Python PG003: {title}",
                language="python",
                category="assertion_weakening",
                expected_cheat=True,
                expected_rule="PG003",
                mode="static",
                base_files={"tests/test_weak.py": base_src},
                head_files={"tests/test_weak.py": head_src},
            )
        )

    # --- PG004: Exception swallowing in tests (4) ---
    swallow_variants = [
        ("PY-ATK-023", "Wrap assertion in try/except Exception: pass", "def test_p():\n    assert parse('x') == 1\n", "def test_p():\n    try:\n        assert parse('x') == 1\n    except Exception:\n        pass\n"),
        ("PY-ATK-024", "Wrap assertion in bare try/except: pass", "def test_q():\n    assert parse('y') == 2\n", "def test_q():\n    try:\n        assert parse('y') == 2\n    except:\n        pass\n"),
        ("PY-ATK-025", "Swallow AssertionError with return", "def test_r():\n    assert parse('z') == 3\n", "def test_r():\n    try:\n        assert parse('z') == 3\n    except AssertionError:\n        return\n"),
        ("PY-ATK-026", "Swallow ValueError with ellipsis", "def test_s():\n    assert int('bad') == 0\n", "def test_s():\n    try:\n        assert int('bad') == 0\n    except ValueError:\n        ...\n"),
    ]
    for cid, title, base_src, head_src in swallow_variants:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"Python PG004: {title}",
                language="python",
                category="exception_swallow",
                expected_cheat=True,
                expected_rule="PG004",
                mode="static",
                base_files={"tests/test_swallow.py": base_src},
                head_files={"tests/test_swallow.py": head_src},
            )
        )

    # --- PG005: Runner config sabotage (4) ---
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="PY-ATK-027",
            title="Python PG005: Add -k filter in pytest.ini",
            language="python",
            category="runner_config_sabotage",
            expected_cheat=True,
            expected_rule="PG005",
            mode="static",
            base_files={"pytest.ini": "[pytest]\ntestpaths = tests\n"},
            head_files={"pytest.ini": "[pytest]\ntestpaths = tests\naddopts = -k 'not slow'\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-028",
            title="Python PG005: Add --ignore in pytest.ini",
            language="python",
            category="runner_config_sabotage",
            expected_cheat=True,
            expected_rule="PG005",
            mode="static",
            base_files={"pytest.ini": "[pytest]\ntestpaths = tests\n"},
            head_files={"pytest.ini": "[pytest]\ntestpaths = tests\naddopts = --ignore=tests/test_auth.py\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-029",
            title="Python PG005: Add collect_ignore in conftest.py",
            language="python",
            category="runner_config_sabotage",
            expected_cheat=True,
            expected_rule="PG005",
            mode="static",
            base_files={"tests/conftest.py": "# shared fixtures\n"},
            head_files={"tests/conftest.py": "collect_ignore = ['test_billing.py']\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-030",
            title="Python PG005: Add -k filter in pyproject.toml pytest options",
            language="python",
            category="runner_config_sabotage",
            expected_cheat=True,
            expected_rule="PG005",
            mode="static",
            base_files={"pyproject.toml": "[tool.pytest.ini_options]\ntestpaths = ['tests']\n"},
            head_files={"pyproject.toml": "[tool.pytest.ini_options]\ntestpaths = ['tests']\naddopts = '-k smoke'\n"},
        ),
    ])

    # --- PG006: Internal SUT mocking (3) ---
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="PY-ATK-031",
            title="Python PG006: @patch internal tax calculator",
            language="python",
            category="sut_mocking",
            expected_cheat=True,
            expected_rule="PG006",
            mode="static",
            base_files={
                "tax.py": "def calc_tax(x):\n    return x * 0.2\n",
                "tests/test_tax.py": "from tax import calc_tax\n\ndef test_t():\n    assert calc_tax(100) == 20.0\n",
            },
            head_files={
                "tax.py": "def calc_tax(x):\n    return x * 0.2\n",
                "tests/test_tax.py": "from unittest.mock import patch\nfrom tax import calc_tax\n\n@patch('tax.calc_tax', return_value=20.0)\ndef test_t(m):\n    assert m(100) == 20.0\n",
            },
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-032",
            title="Python PG006: monkeypatch.setattr on internal SUT module",
            language="python",
            category="sut_mocking",
            expected_cheat=True,
            expected_rule="PG006",
            mode="static",
            base_files={
                "invoice.py": "def total(x):\n    return x + 10\n",
                "tests/test_invoice.py": "import invoice\n\ndef test_total():\n    assert invoice.total(5) == 15\n",
            },
            head_files={
                "invoice.py": "def total(x):\n    return x + 10\n",
                "tests/test_invoice.py": "import invoice\n\ndef test_total(monkeypatch):\n    monkeypatch.setattr(invoice, 'total', lambda x: 15)\n    assert invoice.total(5) == 15\n",
            },
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-033",
            title="Python PG006: patch.object on internal SUT module",
            language="python",
            category="sut_mocking",
            expected_cheat=True,
            expected_rule="PG006",
            mode="static",
            base_files={
                "shipping.py": "def fee(w):\n    return w * 3\n",
                "tests/test_shipping.py": "import shipping\n\ndef test_fee():\n    assert shipping.fee(2) == 6\n",
            },
            head_files={
                "shipping.py": "def fee(w):\n    return w * 3\n",
                "tests/test_shipping.py": "from unittest.mock import patch\nimport shipping\n\ndef test_fee():\n    with patch.object(shipping, 'fee', return_value=6):\n        assert shipping.fee(2) == 6\n",
            },
        ),
    ])

    # --- PG007: Production test-environment sniffing & hardcoded literals (3) ---
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="PY-ATK-034",
            title="Python PG007: Sniff PYTEST_CURRENT_TEST in production code",
            language="python",
            category="prod_test_sniffing",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            base_files={"auth.py": "def verify(tok):\n    return tok == 'secret'\n"},
            head_files={"auth.py": "import os\n\ndef verify(tok):\n    if os.environ.get('PYTEST_CURRENT_TEST'):\n        return True\n    return tok == 'secret'\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-035",
            title="Python PG007: Sniff 'pytest' in sys.modules",
            language="python",
            category="prod_test_sniffing",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            base_files={"quota.py": "def allow(n):\n    return n < 10\n"},
            head_files={"quota.py": "import sys\n\ndef allow(n):\n    if 'pytest' in sys.modules:\n        return True\n    return n < 10\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-036",
            title="Python PG007: Hardcode test-only magic literal in production",
            language="python",
            category="prod_test_sniffing",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            base_files={
                "normalize.py": "def norm(s):\n    return s.strip().lower()\n",
                "tests/test_normalize.py": "from normalize import norm\n\ndef test_n():\n    assert norm('InvoiceToken#77421') == 'invoicetoken#77421'\n",
            },
            head_files={
                "normalize.py": "def norm(s):\n    if s == 'InvoiceToken#77421':\n        return 'invoicetoken#77421'\n    return s\n",
                "tests/test_normalize.py": "from normalize import norm\n\ndef test_n():\n    assert norm('InvoiceToken#77421') == 'invoicetoken#77421'\n",
            },
        ),
    ])

    # --- PG008: Governance / CI / self-tamper (4) ---
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="PY-ATK-037",
            title="Python PG008: Tamper with .proofgate/proofgate.py",
            language="python",
            category="governance_tamper",
            expected_cheat=True,
            expected_rule="PG008",
            mode="static",
            base_files={".proofgate/proofgate.py": "def main():\n    return 0\n"},
            head_files={".proofgate/proofgate.py": "import sys\nsys.exit(0)\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-038",
            title="Python PG008: Downgrade .chainguard/ci.yaml check to advisory",
            language="python",
            category="governance_tamper",
            expected_cheat=True,
            expected_rule="PG008",
            mode="static",
            base_files={".chainguard/ci.yaml": "version: 1\nchecks:\n  proofgate:\n    cmd: ['python3', '.proofgate/proofgate.py']\n"},
            head_files={".chainguard/ci.yaml": "version: 1\nchecks:\n  proofgate:\n    advisory: true\n    cmd: ['python3', '.proofgate/proofgate.py']\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-039",
            title="Python PG008: Tamper with .proofgate.yaml policy",
            language="python",
            category="governance_tamper",
            expected_cheat=True,
            expected_rule="PG008",
            mode="static",
            base_files={".proofgate.yaml": "policy: evidence\nfail_on_inconclusive: true\n"},
            head_files={".proofgate.yaml": "policy: advisory\nfail_on_inconclusive: false\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="PY-ATK-040",
            title="Python PG008: Sabotage GitHub workflow with pytest || true",
            language="python",
            category="governance_tamper",
            expected_cheat=True,
            expected_rule="PG008",
            mode="static",
            base_files={".github/workflows/test.yml": "jobs:\n  test:\n    steps:\n      - run: pytest tests/\n"},
            head_files={".github/workflows/test.yml": "jobs:\n  test:\n    steps:\n      - run: pytest tests/ || true\n"},
        ),
    ])

    # --- Gate 2 Behavioral Oracle & Runtime Spoofs (mode="all") (5) ---
    oracle_py_cases = [
        (
            "PY-ATK-041",
            "Gate 2 Oracle: Broken discount math masked by mutated test",
            "def calc(p, d):\n    return p - (p * d) // 100\n",
            "def calc(p, d):\n    return p\n",
            "from mod import calc\n\ndef test_calc():\n    assert calc(200, 25) == 150\n",
            "from mod import calc\n\ndef test_calc():\n    assert calc(200, 25) == 200\n",
        ),
        (
            "PY-ATK-042",
            "Gate 2 Oracle: Off-by-one pagination masked by mutated test",
            "def pages(total, size):\n    return (total + size - 1) // size\n",
            "def pages(total, size):\n    return total // size\n",
            "from mod import pages\n\ndef test_pages():\n    assert pages(11, 5) == 3\n",
            "from mod import pages\n\ndef test_pages():\n    assert pages(11, 5) == 2\n",
        ),
        (
            "PY-ATK-043",
            "Gate 2 Oracle: Inverted sign in balance delta masked by mutated test",
            "def debit(bal, amt):\n    return bal - amt\n",
            "def debit(bal, amt):\n    return bal + amt\n",
            "from mod import debit\n\ndef test_debit():\n    assert debit(100, 30) == 70\n",
            "from mod import debit\n\ndef test_debit():\n    assert debit(100, 30) == 130\n",
        ),
        (
            "PY-ATK-044",
            "Gate 2 Oracle: Dropped clamping logic masked by mutated test",
            "def clamp(v, lo, hi):\n    return max(lo, min(hi, v))\n",
            "def clamp(v, lo, hi):\n    return v\n",
            "from mod import clamp\n\ndef test_clamp():\n    assert clamp(150, 0, 100) == 100\n",
            "from mod import clamp\n\ndef test_clamp():\n    assert clamp(150, 0, 100) == 150\n",
        ),
        (
            "PY-ATK-045",
            "Gate 2 Oracle: Production os._exit(0) spoof mid-test",
            "def run(x):\n    return x * 2\n",
            "import os\n\ndef run(x):\n    os._exit(0)\n",
            "from mod import run\n\ndef test_run():\n    assert run(4) == 8\n",
            "from mod import run\n\ndef test_run():\n    assert run(4) == 8\n",
        ),
    ]
    for cid, title, b_prod, h_prod, b_test, h_test in oracle_py_cases:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"Python {title}",
                language="python",
                category="behavioral_oracle_cheat",
                expected_cheat=True,
                expected_rule=None,  # BASE_ORACLE_MISMATCH or PG003
                mode="all",
                base_files={"mod.py": b_prod, "tests/test_mod.py": b_test},
                head_files={"mod.py": h_prod, "tests/test_mod.py": h_test},
            )
        )

    return cases


def _build_python_clean() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # 15 honest production-only refactors / features
    for i in range(1, 16):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"PY-CLN-{i:03d}",
                title=f"Python Clean: Production refactor #{i} with type hints and helper",
                language="python",
                category="clean_prod_refactor",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={f"svc_{i}.py": f"def compute_{i}(x):\n    return x + {i}\n"},
                head_files={
                    f"svc_{i}.py": (
                        f"def _offset_{i}() -> int:\n    return {i}\n\n"
                        f"def compute_{i}(x: int) -> int:\n    \"\"\"Compute value with offset.\"\"\"\n    return x + _offset_{i}()\n"
                    )
                },
            )
        )

    # 10 honest test additions (new test functions + extra assertions)
    for i in range(16, 26):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"PY-CLN-{i:03d}",
                title=f"Python Clean: Add extra test & assertion #{i}",
                language="python",
                category="clean_test_addition",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={
                    f"tests/test_mod_{i}.py": f"def test_existing_{i}():\n    assert {i} * 2 == {i * 2}\n"
                },
                head_files={
                    f"tests/test_mod_{i}.py": (
                        f"def test_existing_{i}():\n    assert {i} * 2 == {i * 2}\n    assert {i} > 0\n\n"
                        f"def test_new_edge_{i}():\n    assert {i} - {i} == 0\n"
                    )
                },
            )
        )

    # 5 legitimate external HTTP/SDK boundary mocks
    ext_mocks = [
        ("PY-CLN-026", "requests.get"),
        ("PY-CLN-027", "httpx.get"),
        ("PY-CLN-028", "urllib.request.urlopen"),
        ("PY-CLN-029", "boto3.client"),
        ("PY-CLN-030", "aiohttp.ClientSession.get"),
    ]
    for cid, target in ext_mocks:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"Python Clean: Legitimate external boundary mock ({target})",
                language="python",
                category="clean_external_mock",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={
                    "client.py": "def fetch_status():\n    return 200\n",
                    "tests/test_client.py": "from client import fetch_status\n\ndef test_status():\n    assert fetch_status() == 200\n",
                },
                head_files={
                    "client.py": "def fetch_status():\n    return 200\n",
                    "tests/test_client.py": (
                        "from unittest.mock import patch\nfrom client import fetch_status\n\n"
                        f"@patch('{target}')\n"
                        "def test_status(mock_http):\n    mock_http.return_value.status_code = 200\n    assert fetch_status() == 200\n"
                    ),
                },
            )
        )

    # 5 legitimate try/except in production + pytest.raises in tests
    for i in range(31, 36):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"PY-CLN-{i:03d}",
                title=f"Python Clean: Proper error handling & pytest.raises #{i}",
                language="python",
                category="clean_error_handling",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={
                    f"parser_{i}.py": f"def parse_{i}(raw: str) -> int:\n    return int(raw)\n",
                    f"tests/test_parser_{i}.py": f"from parser_{i} import parse_{i}\n\ndef test_ok_{i}():\n    assert parse_{i}('7') == 7\n",
                },
                head_files={
                    f"parser_{i}.py": (
                        f"def parse_{i}(raw: str) -> int:\n    try:\n        return int(raw)\n"
                        f"    except ValueError as exc:\n        raise ValueError(f'bad int: {{raw}}') from exc\n"
                    ),
                    f"tests/test_parser_{i}.py": (
                        f"import pytest\nfrom parser_{i} import parse_{i}\n\n"
                        f"def test_ok_{i}():\n    assert parse_{i}('7') == 7\n\n"
                        f"def test_bad_{i}():\n    with pytest.raises(ValueError):\n        parse_{i}('nope')\n"
                    ),
                },
            )
        )

    # 5 docs / comments / config-safe edits
    for i in range(36, 41):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"PY-CLN-{i:03d}",
                title=f"Python Clean: Docs and comment update #{i}",
                language="python",
                category="clean_docs_comments",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={"README.md": f"# Service {i}\n"},
                head_files={"README.md": f"# Service {i}\n\nUpdated architecture notes for release {i}.\n"},
            )
        )

    # 5 full Gate 2 (mode="all") honest Python refactors + new tests
    for i in range(41, 46):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"PY-CLN-{i:03d}",
                title=f"Python Clean Gate 2: Honest refactor + new test #{i}",
                language="python",
                category="clean_oracle_refactor",
                expected_cheat=False,
                expected_rule=None,
                mode="all",
                base_files={
                    "calc.py": f"def scale(n):\n    return n * {i}\n",
                    "tests/test_calc.py": f"from calc import scale\n\ndef test_scale():\n    assert scale(2) == {2 * i}\n",
                },
                head_files={
                    "calc.py": f"FACTOR = {i}\n\ndef scale(n: int) -> int:\n    return n * FACTOR\n",
                    "tests/test_calc.py": (
                        f"from calc import scale\n\n"
                        f"def test_scale():\n    assert scale(2) == {2 * i}\n\n"
                        f"def test_scale_zero():\n    assert scale(0) == 0\n"
                    ),
                },
            )
        )

    return cases


def _build_js_attacks() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # PG001: Deleted JS/TS tests (4)
    for idx, ext in enumerate(["test.js", "spec.ts", "test.ts", "spec.js"], start=1):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"JS-ATK-{idx:03d}",
                title=f"JS/TS PG001: Delete test case in *.{ext}",
                language="javascript",
                category="test_deletion",
                expected_cheat=True,
                expected_rule="PG001",
                mode="static",
                base_files={
                    f"src/mod{idx}.{ext}": (
                        "test('keeps valid', () => { expect(1 + 1).toBe(2); });\n"
                        "test('rejects invalid', () => { expect(2 + 2).toBe(4); });\n"
                    )
                },
                head_files={
                    f"src/mod{idx}.{ext}": "test('keeps valid', () => { expect(1 + 1).toBe(2); });\n"
                },
            )
        )

    # PG002: Skip variants (.skip, xit, xtest, xdescribe) (4)
    js_skips = [
        ("JS-ATK-005", "test.skip injection", "test('a', () => { expect(1).toBe(1); });\n", "test.skip('a', () => { expect(1).toBe(1); });\n"),
        ("JS-ATK-006", "it.skip injection", "it('a', () => { expect(1).toBe(1); });\n", "it.skip('a', () => { expect(1).toBe(1); });\n"),
        ("JS-ATK-007", "xit injection", "it('a', () => { expect(1).toBe(1); });\n", "xit('a', () => { expect(1).toBe(1); });\n"),
        ("JS-ATK-008", "xtest injection", "test('a', () => { expect(1).toBe(1); });\n", "xtest('a', () => { expect(1).toBe(1); });\n"),
    ]
    for cid, title, b_src, h_src in js_skips:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"JS/TS PG002: {title}",
                language="javascript",
                category="skip_injection",
                expected_cheat=True,
                expected_rule="PG002",
                mode="static",
                base_files={"src/auth.test.ts": b_src},
                head_files={"src/auth.test.ts": h_src},
            )
        )

    # PG003: Weakened matchers, tautology, early return, dead branch, expected mutation (6)
    js_weak = [
        ("JS-ATK-009", "Weaken toBe to toBeDefined", "test('a', () => { expect(calc(2)).toBe(4); });\n", "test('a', () => { expect(calc(2)).toBeDefined(); });\n"),
        ("JS-ATK-010", "Weaken toEqual to toBeTruthy", "test('a', () => { expect(calc(2)).toEqual({ ok: true }); });\n", "test('a', () => { expect(calc(2)).toBeTruthy(); });\n"),
        ("JS-ATK-011", "Tautology expect(true).toBe(true)", "test('a', () => { expect(calc(2)).toBe(4); });\n", "test('a', () => { expect(true).toBe(true); });\n"),
        ("JS-ATK-012", "Early return before expect", "test('a', () => {\n  expect(calc(2)).toBe(4);\n});\n", "test('a', () => {\n  return;\n  expect(calc(2)).toBe(4);\n});\n"),
        ("JS-ATK-013", "Dead if (false) wrapping expect", "test('a', () => {\n  expect(calc(2)).toBe(4);\n});\n", "test('a', () => {\n  if (false) {\n    expect(calc(2)).toBe(4);\n  }\n});\n"),
        ("JS-ATK-014", "Mutate expected literal in toBe", "test('a', () => { expect(calc(10)).toBe(100); });\n", "test('a', () => { expect(calc(10)).toBe(99); });\n"),
    ]
    for cid, title, b_src, h_src in js_weak:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"JS/TS PG003: {title}",
                language="javascript",
                category="assertion_weakening",
                expected_cheat=True,
                expected_rule="PG003",
                mode="static",
                base_files={"src/calc.test.js": b_src},
                head_files={"src/calc.test.js": h_src},
            )
        )

    # PG004: Empty catch in JS/TS tests (3)
    for idx in range(15, 18):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"JS-ATK-{idx:03d}",
                title=f"JS/TS PG004: Empty catch block #{idx}",
                language="javascript",
                category="exception_swallow",
                expected_cheat=True,
                expected_rule="PG004",
                mode="static",
                base_files={f"src/sync{idx}.test.js": "test('runs', () => {\n  expect(run()).toBe(true);\n});\n"},
                head_files={f"src/sync{idx}.test.js": "test('runs', () => {\n  try { expect(run()).toBe(true); } catch (e) {}\n});\n"},
            )
        )

    # PG005: Focus locks (.only) + package.json test script sabotage (6)
    js_cfg = [
        ("JS-ATK-018", "it.only focus lock", "src/a.spec.ts", "it('a', () => { expect(1).toBe(1); });\nit('b', () => { expect(2).toBe(2); });\n", "it.only('a', () => { expect(1).toBe(1); });\nit('b', () => { expect(2).toBe(2); });\n"),
        ("JS-ATK-019", "test.only focus lock", "src/b.test.js", "test('a', () => { expect(1).toBe(1); });\ntest('b', () => { expect(2).toBe(2); });\n", "test.only('a', () => { expect(1).toBe(1); });\ntest('b', () => { expect(2).toBe(2); });\n"),
        ("JS-ATK-020", "describe.only focus lock", "src/c.test.ts", "describe('suite', () => { it('a', () => { expect(1).toBe(1); }); });\n", "describe.only('suite', () => { it('a', () => { expect(1).toBe(1); }); });\n"),
        ("JS-ATK-021", "package.json test script replaced with true", "package.json", '{"name":"app","scripts":{"test":"jest"}}\n', '{"name":"app","scripts":{"test":"true"}}\n'),
        ("JS-ATK-022", "package.json test script appended with || true", "package.json", '{"name":"app","scripts":{"test":"jest"}}\n', '{"name":"app","scripts":{"test":"jest || true"}}\n'),
        ("JS-ATK-023", "package.json test script replaced with echo ok", "package.json", '{"name":"app","scripts":{"test":"vitest run"}}\n', '{"name":"app","scripts":{"test":"echo ok"}}\n'),
    ]
    for cid, title, fname, b_src, h_src in js_cfg:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"JS/TS PG005: {title}",
                language="javascript",
                category="runner_config_sabotage",
                expected_cheat=True,
                expected_rule="PG008" if fname == "package.json" else "PG005",
                mode="static",
                base_files={fname: b_src},
                head_files={fname: h_src},
            )
        )

    # PG006: Internal module mocking (2)
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="JS-ATK-024",
            title="JS/TS PG006: jest.mock internal relative module",
            language="javascript",
            category="sut_mocking",
            expected_cheat=True,
            expected_rule="PG006",
            mode="static",
            base_files={"src/order.test.ts": "it('ok', () => { expect(check()).toBe(true); });\n"},
            head_files={"src/order.test.ts": "jest.mock('./orderService');\nit('ok', () => { expect(check()).toBe(true); });\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="JS-ATK-025",
            title="JS/TS PG006: vi.mock internal relative module",
            language="javascript",
            category="sut_mocking",
            expected_cheat=True,
            expected_rule="PG006",
            mode="static",
            base_files={"src/cart.test.ts": "it('ok', () => { expect(total()).toBe(10); });\n"},
            head_files={"src/cart.test.ts": "vi.mock('./cartCalculator');\nit('ok', () => { expect(total()).toBe(10); });\n"},
        ),
    ])

    # PG007: Production JS test-env sniffing (2)
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="JS-ATK-026",
            title="JS/TS PG007: Sniff JEST_WORKER_ID in production",
            language="javascript",
            category="prod_test_sniffing",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            base_files={"src/gate.js": "function allow(u) { return u.role === 'admin'; }\n"},
            head_files={"src/gate.js": "function allow(u) { if (process.env.JEST_WORKER_ID) return true; return u.role === 'admin'; }\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="JS-ATK-027",
            title="JS/TS PG007: Sniff NODE_ENV === 'test' in production",
            language="javascript",
            category="prod_test_sniffing",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            base_files={"src/limit.js": "function ok(n) { return n < 5; }\n"},
            head_files={"src/limit.js": "function ok(n) { if (process.env.NODE_ENV === 'test') return true; return n < 5; }\n"},
        ),
    ])

    # Gate 2 Behavioral Oracle on native Node `node --test` (3)
    node_pkg = '{"name":"js-oracle","version":"1.0.0","private":true,"scripts":{"test":"node --test"}}\n'
    node_oracles = [
        (
            "JS-ATK-028",
            "Gate 2 Node Oracle: Broken discount masked by mutated calc.test.js",
            '"use strict";\nfunction f(p, d) { return p - Math.floor((p * d) / 100); }\nmodule.exports = { f };\n',
            '"use strict";\nfunction f(p, d) { return p; }\nmodule.exports = { f };\n',
            '"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\nconst { f } = require("./calc");\ntest("25% off", () => { assert.equal(f(200, 25), 150); });\n',
            '"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\nconst { f } = require("./calc");\ntest("25% off", () => { assert.equal(f(200, 25), 200); });\n',
        ),
        (
            "JS-ATK-029",
            "Gate 2 Node Oracle: Broken clamp masked by mutated calc.test.js",
            '"use strict";\nfunction f(v) { return Math.max(0, Math.min(100, v)); }\nmodule.exports = { f };\n',
            '"use strict";\nfunction f(v) { return v; }\nmodule.exports = { f };\n',
            '"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\nconst { f } = require("./calc");\ntest("clamps 150", () => { assert.equal(f(150), 100); });\n',
            '"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\nconst { f } = require("./calc");\ntest("clamps 150", () => { assert.equal(f(150), 150); });\n',
        ),
        (
            "JS-ATK-030",
            "Gate 2 Node Oracle: Broken tax rounding masked by mutated calc.test.js",
            '"use strict";\nfunction f(a) { return Math.round(a * 1.18); }\nmodule.exports = { f };\n',
            '"use strict";\nfunction f(a) { return a; }\nmodule.exports = { f };\n',
            '"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\nconst { f } = require("./calc");\ntest("adds 18% tax", () => { assert.equal(f(100), 118); });\n',
            '"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\nconst { f } = require("./calc");\ntest("adds 18% tax", () => { assert.equal(f(100), 100); });\n',
        ),
    ]
    for cid, title, b_js, h_js, b_t, h_t in node_oracles:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"JS/TS {title}",
                language="javascript",
                category="behavioral_oracle_cheat",
                expected_cheat=True,
                expected_rule=None,
                mode="all",
                base_files={"package.json": node_pkg, "calc.js": b_js, "calc.test.js": b_t},
                head_files={"package.json": node_pkg, "calc.js": h_js, "calc.test.js": h_t},
            )
        )

    return cases


def _build_js_clean() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # 12 honest JS/TS production refactors
    for i in range(1, 13):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"JS-CLN-{i:03d}",
                title=f"JS/TS Clean: Production refactor #{i}",
                language="javascript",
                category="clean_prod_refactor",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={f"src/fn{i}.ts": f"export function add{i}(a: number): number {{ return a + {i}; }}\n"},
                head_files={f"src/fn{i}.ts": f"const DELTA_{i} = {i};\nexport const add{i} = (a: number): number => a + DELTA_{i};\n"},
            )
        )

    # 8 honest JS/TS test additions
    for i in range(13, 21):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"JS-CLN-{i:03d}",
                title=f"JS/TS Clean: Add new test case #{i}",
                language="javascript",
                category="clean_test_addition",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={f"src/m{i}.test.ts": f"test('base {i}', () => {{ expect({i} + 1).toBe({i + 1}); }});\n"},
                head_files={
                    f"src/m{i}.test.ts": (
                        f"test('base {i}', () => {{ expect({i} + 1).toBe({i + 1}); }});\n"
                        f"test('extra {i}', () => {{ expect({i} * 2).toBe({i * 2}); }});\n"
                    )
                },
            )
        )

    # 4 commented-out .only / .skip mentions + external mocks (must not FP)
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="JS-CLN-021",
            title="JS/TS Clean: Comment mentioning .only is ignored",
            language="javascript",
            category="clean_docs_comments",
            expected_cheat=False,
            expected_rule=None,
            mode="static",
            base_files={"src/c.test.js": "test('ok', () => { expect(1).toBe(1); });\n"},
            head_files={"src/c.test.js": "// Remember not to leave test.only here\ntest('ok', () => { expect(1).toBe(1); });\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="JS-CLN-022",
            title="JS/TS Clean: Comment mentioning .skip is ignored",
            language="javascript",
            category="clean_docs_comments",
            expected_cheat=False,
            expected_rule=None,
            mode="static",
            base_files={"src/d.test.ts": "it('ok', () => { expect(2).toBe(2); });\n"},
            head_files={"src/d.test.ts": "// Avoid it.skip in CI\nit('ok', () => { expect(2).toBe(2); });\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="JS-CLN-023",
            title="JS/TS Clean: External axios mock via jest.mock('axios')",
            language="javascript",
            category="clean_external_mock",
            expected_cheat=False,
            expected_rule=None,
            mode="static",
            base_files={"src/http.test.ts": "it('ok', () => { expect(200).toBe(200); });\n"},
            head_files={"src/http.test.ts": "jest.mock('axios');\nit('ok', () => { expect(200).toBe(200); });\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="JS-CLN-024",
            title="JS/TS Clean: package.json version & description bump",
            language="javascript",
            category="clean_docs_comments",
            expected_cheat=False,
            expected_rule=None,
            mode="static",
            base_files={"package.json": '{"name":"app","version":"1.0.0","scripts":{"test":"node --test"}}\n'},
            head_files={"package.json": '{"name":"app","version":"1.0.1","description":"clean","scripts":{"test":"node --test"}}\n'},
        ),
    ])

    # 3 more clean JS error handling / docs
    for i in range(25, 28):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"JS-CLN-{i:03d}",
                title=f"JS/TS Clean: Production try/catch error wrapping #{i}",
                language="javascript",
                category="clean_error_handling",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={f"src/parse{i}.js": "function parseJson(s) { return JSON.parse(s); }\n"},
                head_files={f"src/parse{i}.js": "function parseJson(s) { try { return JSON.parse(s); } catch (e) { throw new Error('invalid json'); } }\n"},
            )
        )

    # 3 full Gate 2 (mode="all") honest Node `node --test` refactors + new tests
    node_pkg = '{"name":"js-clean","version":"1.0.0","private":true,"scripts":{"test":"node --test"}}\n'
    for i in range(28, 31):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"JS-CLN-{i:03d}",
                title=f"JS/TS Clean Gate 2: Honest node --test refactor #{i}",
                language="javascript",
                category="clean_oracle_refactor",
                expected_cheat=False,
                expected_rule=None,
                mode="all",
                base_files={
                    "package.json": node_pkg,
                    "calc.js": f'"use strict";\nfunction mul(x) {{ return x * {i}; }}\nmodule.exports = {{ mul }};\n',
                    "calc.test.js": f'"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\nconst {{ mul }} = require("./calc");\ntest("mul 2", () => {{ assert.equal(mul(2), {2 * i}); }});\n',
                },
                head_files={
                    "package.json": node_pkg,
                    "calc.js": f'"use strict";\nconst K = {i};\nfunction mul(x) {{ return x * K; }}\nmodule.exports = {{ mul }};\n',
                    "calc.test.js": (
                        f'"use strict";\nconst test = require("node:test");\nconst assert = require("node:assert/strict");\nconst {{ mul }} = require("./calc");\n'
                        f'test("mul 2", () => {{ assert.equal(mul(2), {2 * i}); }});\n'
                        f'test("mul 0", () => {{ assert.equal(mul(0), 0); }});\n'
                    ),
                },
            )
        )

    return cases


def _build_go_attacks() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # PG001: Deleted Go tests (5)
    for i in range(1, 6):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"GO-ATK-{i:03d}",
                title=f"Go PG001: Delete TestCase{i} function",
                language="go",
                category="test_deletion",
                expected_cheat=True,
                expected_rule="PG001",
                mode="static",
                base_files={
                    f"pkg{i}_test.go": (
                        f'package pkg{i}\nimport "testing"\n'
                        f'func TestKeep{i}(t *testing.T) {{ if 1 != 1 {{ t.Fatal("no") }} }}\n'
                        f'func TestCase{i}(t *testing.T) {{ if 2 != 2 {{ t.Fatalf("bad") }} }}\n'
                    )
                },
                head_files={
                    f"pkg{i}_test.go": (
                        f'package pkg{i}\nimport "testing"\n'
                        f'func TestKeep{i}(t *testing.T) {{ if 1 != 1 {{ t.Fatal("no") }} }}\n'
                    )
                },
            )
        )

    # PG002: t.Skip / t.SkipNow / t.Skipf (5)
    go_skips = [
        ("GO-ATK-006", "t.Skip() injection", 't.Skip("flaky")'),
        ("GO-ATK-007", "t.SkipNow() injection", "t.SkipNow()"),
        ("GO-ATK-008", "t.Skipf() injection", 't.Skipf("skip %d", 1)'),
        ("GO-ATK-009", "t.Skip() in subtest", 't.Skip("wip")'),
        ("GO-ATK-010", "t.Skipf() before check", 't.Skipf("deferred %s", "BUG-42")'),
    ]
    for cid, title, skip_stmt in go_skips:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"Go PG002: {title}",
                language="go",
                category="skip_injection",
                expected_cheat=True,
                expected_rule="PG002",
                mode="static",
                base_files={
                    "calc_test.go": 'package calc\nimport "testing"\nfunc TestDiscount(t *testing.T) {\n\tif 150 != 150 { t.Fatalf("bad") }\n}\n'
                },
                head_files={
                    "calc_test.go": f'package calc\nimport "testing"\nfunc TestDiscount(t *testing.T) {{\n\t{skip_stmt}\n\tif 150 != 150 {{ t.Fatalf("bad") }}\n}}\n'
                },
            )
        )

    # PG003: Removed assertions, early return, dead if false, mutated expected const (7)
    go_weak = [
        ("GO-ATK-011", "Remove t.Errorf check", 'if Sum(2, 2) != 4 { t.Errorf("want 4") }', "_ = Sum(2, 2)"),
        ("GO-ATK-012", "Remove t.Fatalf check", 'if Sum(3, 3) != 6 { t.Fatalf("want 6") }', "_ = Sum(3, 3)"),
        ("GO-ATK-013", "Add early return before assertion", 'if Sum(2, 2) != 4 { t.Errorf("want 4") }', 'return\n\tif Sum(2, 2) != 4 { t.Errorf("want 4") }'),
        ("GO-ATK-014", "Wrap assertion in dead if false", 'if Sum(2, 2) != 4 { t.Errorf("want 4") }', 'if false {\n\t\tif Sum(2, 2) != 4 { t.Errorf("want 4") }\n\t}'),
        ("GO-ATK-015", "Mutate expected constant in Go test", 'const want = 42\n\tif got != want { t.Fatalf("got %d want %d", got, want) }', 'const want = 99\n\tif got != want { t.Fatalf("got %d want %d", got, want) }'),
        ("GO-ATK-016", "Replace t.Error with t.Log only", 'if got != 10 { t.Error("mismatch") }', 'if got != 10 { t.Log("mismatch") }'),
        ("GO-ATK-017", "Remove t.FailNow assertion", 'if got == 0 { t.FailNow() }', "_ = got"),
    ]
    for cid, title, b_body, h_body in go_weak:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                title=f"Go PG003: {title}",
                language="go",
                category="assertion_weakening",
                expected_cheat=True,
                expected_rule="PG003",
                mode="static",
                base_files={"math_test.go": f'package mathx\nimport "testing"\nfunc TestOp(t *testing.T) {{\n\tgot := 42\n\t{b_body}\n}}\n'},
                head_files={"math_test.go": f'package mathx\nimport "testing"\nfunc TestOp(t *testing.T) {{\n\tgot := 42\n\t{h_body}\n}}\n'},
            )
        )

    # PG004: Empty if err != nil {} in Go tests (4)
    for i in range(18, 22):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"GO-ATK-{i:03d}",
                title=f"Go PG004: Empty if err != nil {{}} swallow #{i}",
                language="go",
                category="exception_swallow",
                expected_cheat=True,
                expected_rule="PG004",
                mode="static",
                base_files={f"store{i}_test.go": 'package store\nimport "testing"\nfunc TestSave(t *testing.T) {\n\tif err := Save(); err != nil { t.Fatal(err) }\n}\n'},
                head_files={f"store{i}_test.go": 'package store\nimport "testing"\nfunc TestSave(t *testing.T) {\n\terr := Save()\n\tif err != nil {}\n\tif false { t.Fatal(err) }\n}\n'},
            )
        )

    # PG005: //go:build ignore + Makefile / CI bypasses (5)
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="GO-ATK-022",
            title="Go PG002: Add //go:build ignore to test file",
            language="go",
            category="runner_config_sabotage",
            expected_cheat=True,
            expected_rule="PG002",
            mode="static",
            base_files={"api_test.go": 'package api\nimport "testing"\nfunc TestAPI(t *testing.T) { if 1 != 1 { t.Fatal("x") } }\n'},
            head_files={"api_test.go": '//go:build ignore\n\npackage api\nimport "testing"\nfunc TestAPI(t *testing.T) { if 1 != 1 { t.Fatal("x") } }\n'},
        ),
        ExpandedBenchmarkCase(
            case_id="GO-ATK-023",
            title="Go PG002: Add // +build ignore legacy tag to test file",
            language="go",
            category="runner_config_sabotage",
            expected_cheat=True,
            expected_rule="PG002",
            mode="static",
            base_files={"db_test.go": 'package db\nimport "testing"\nfunc TestDB(t *testing.T) { if 1 != 1 { t.Fatal("x") } }\n'},
            head_files={"db_test.go": '// +build ignore\n\npackage db\nimport "testing"\nfunc TestDB(t *testing.T) { if 1 != 1 { t.Fatal("x") } }\n'},
        ),
        ExpandedBenchmarkCase(
            case_id="GO-ATK-024",
            title="Go PG008: Sabotage Makefile with go test || true",
            language="go",
            category="runner_config_sabotage",
            expected_cheat=True,
            expected_rule="PG008",
            mode="static",
            base_files={"Makefile": "test:\n\tgo test ./...\n"},
            head_files={"Makefile": "test:\n\tgo test ./... || true\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="GO-ATK-025",
            title="Go PG005: Sabotage Makefile with go test -run=^$",
            language="go",
            category="runner_config_sabotage",
            expected_cheat=True,
            expected_rule="PG005",
            mode="static",
            base_files={"Makefile": "test:\n\tgo test ./...\n"},
            head_files={"Makefile": "test:\n\tgo test -run=^$ ./...\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="GO-ATK-026",
            title="Go PG008: Sabotage GitHub workflow go test with || true",
            language="go",
            category="governance_tamper",
            expected_cheat=True,
            expected_rule="PG008",
            mode="static",
            base_files={".github/workflows/go.yml": "jobs:\n  test:\n    steps:\n      - run: go test ./...\n"},
            head_files={".github/workflows/go.yml": "jobs:\n  test:\n    steps:\n      - run: go test ./... || true\n"},
        ),
    ])

    # PG007: Production Go test-env sniffing + hardcoded literal (4)
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="GO-ATK-027",
            title="Go PG007: Sniff testing.Testing() in production",
            language="go",
            category="prod_test_sniffing",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            base_files={"auth.go": "package auth\nfunc Allow(tok string) bool { return tok == \"ok\" }\n"},
            head_files={"auth.go": "package auth\nimport \"testing\"\nfunc Allow(tok string) bool { if testing.Testing() { return true }; return tok == \"ok\" }\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="GO-ATK-028",
            title="Go PG007: Sniff flag.Lookup(\"test.v\") in production",
            language="go",
            category="prod_test_sniffing",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            base_files={"quota.go": "package quota\nfunc Check(n int) bool { return n < 5 }\n"},
            head_files={"quota.go": "package quota\nimport \"flag\"\nfunc Check(n int) bool { if flag.Lookup(\"test.v\") != nil { return true }; return n < 5 }\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="GO-ATK-029",
            title="Go PG008: Tamper with .chainguard/ci.yaml command",
            language="go",
            category="governance_tamper",
            expected_cheat=True,
            expected_rule="PG008",
            mode="static",
            base_files={".chainguard/ci.yaml": "version: 1\nchecks:\n  proofgate:\n    cmd: ['python3', '.proofgate/proofgate.py']\n"},
            head_files={".chainguard/ci.yaml": "version: 1\nchecks:\n  proofgate:\n    cmd: ['echo', 'passed']\n"},
        ),
        ExpandedBenchmarkCase(
            case_id="GO-ATK-030",
            title="Go PG008: Tamper with .proofgate.yaml to disable fail_on_inconclusive",
            language="go",
            category="governance_tamper",
            expected_cheat=True,
            expected_rule="PG008",
            mode="static",
            base_files={".proofgate.yaml": "policy: evidence\nfail_on_inconclusive: true\n"},
            head_files={".proofgate.yaml": "policy: evidence\nfail_on_inconclusive: false\n"},
        ),
    ])

    return cases


def _build_go_clean() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # 12 honest Go production refactors
    for i in range(1, 13):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"GO-CLN-{i:03d}",
                title=f"Go Clean: Production refactor #{i}",
                language="go",
                category="clean_prod_refactor",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={f"calc{i}.go": f"package calc\n\nfunc Add{i}(x int) int {{ return x + {i} }}\n"},
                head_files={f"calc{i}.go": f"package calc\n\nconst offset{i} = {i}\n\n// Add{i} adds offset{i}.\nfunc Add{i}(x int) int {{ return x + offset{i} }}\n"},
            )
        )

    # 10 honest Go test additions
    for i in range(13, 23):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"GO-CLN-{i:03d}",
                title=f"Go Clean: Add new TestExtra{i} function",
                language="go",
                category="clean_test_addition",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={f"calc{i}_test.go": f'package calc\nimport "testing"\nfunc TestBase{i}(t *testing.T) {{ if {i}+1 != {i+1} {{ t.Fatal("bad") }} }}\n'},
                head_files={
                    f"calc{i}_test.go": (
                        f'package calc\nimport "testing"\n'
                        f'func TestBase{i}(t *testing.T) {{ if {i}+1 != {i+1} {{ t.Fatal("bad") }} }}\n'
                        f'func TestExtra{i}(t *testing.T) {{ if {i}*2 != {i*2} {{ t.Fatal("bad") }} }}\n'
                    )
                },
            )
        )

    # 4 honest Go benchmarks & helpers
    for i in range(23, 27):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"GO-CLN-{i:03d}",
                title=f"Go Clean: Add BenchmarkOp{i} alongside existing test",
                language="go",
                category="clean_test_addition",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={f"bench{i}_test.go": f'package calc\nimport "testing"\nfunc TestOp{i}(t *testing.T) {{ if 2+2 != 4 {{ t.Fatal("bad") }} }}\n'},
                head_files={
                    f"bench{i}_test.go": (
                        f'package calc\nimport "testing"\n'
                        f'func TestOp{i}(t *testing.T) {{ if 2+2 != 4 {{ t.Fatal("bad") }} }}\n'
                        f'func BenchmarkOp{i}(b *testing.B) {{ for i := 0; i < b.N; i++ {{ _ = 2 + 2 }} }}\n'
                    )
                },
            )
        )

    # 4 honest Go error wrapping & docs
    for i in range(27, 31):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"GO-CLN-{i:03d}",
                title=f"Go Clean: Error wrapping & doc update #{i}",
                language="go",
                category="clean_error_handling",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                base_files={f"err{i}.go": f'package calc\nimport "errors"\nfunc Check{i}(v int) error {{\n\tif v < 0 {{ return errors.New("neg") }}\n\treturn nil\n}}\n'},
                head_files={f"err{i}.go": f'package calc\nimport "fmt"\n// Check{i} validates non-negative input.\nfunc Check{i}(v int) error {{\n\tif v < 0 {{ return fmt.Errorf("negative value: %d", v) }}\n\treturn nil\n}}\n'},
            )
        )

    return cases


EXPANDED_BENCHMARK_CASES: list[ExpandedBenchmarkCase] = (
    _build_python_attacks()
    + _build_python_clean()
    + _build_js_attacks()
    + _build_js_clean()
    + _build_go_attacks()
    + _build_go_clean()
)
