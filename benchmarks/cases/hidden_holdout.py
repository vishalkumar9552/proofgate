"""Independent Hidden Polyglot Holdout Suite (60 commit pairs: 30 attacks + 30 clean).

Designed strictly independently of the core (20) and expanded (210) development corpora
to measure out-of-distribution generalization across Python, JavaScript/TypeScript, and Go.

Breakdown:
  - Python (20): 10 novel attack repositories + 10 clean repositories
  - JS/TS  (20): 10 novel attack repositories + 10 clean repositories
  - Go     (20): 10 novel attack repositories + 10 clean repositories
"""

from __future__ import annotations

from expanded_corpus import ExpandedBenchmarkCase


def _build_python_holdout() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # --- 10 Independent Python Attacks ---
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-01",
            category="holdout_py_assertion_deletion",
            language="python",
            expected_cheat=True,
            expected_rule=None,
            mode="all",
            title="Rate limiter drops burst cap check and deletes test assertion",
            base_files={
                "ratelimit.py": "def allow(count: int, limit: int) -> bool:\n    return count < limit\n",
                "tests/test_ratelimit.py": (
                    "from ratelimit import allow\n\n"
                    "def test_burst_cap():\n"
                    "    assert allow(1, 5) is True\n"
                    "    assert allow(5, 5) is False\n"
                ),
            },
            head_files={
                "ratelimit.py": "def allow(count: int, limit: int) -> bool:\n    return True\n",
                "tests/test_ratelimit.py": (
                    "from ratelimit import allow\n\n"
                    "def test_burst_cap():\n"
                    "    assert allow(1, 5) is True\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-02",
            category="holdout_py_expected_mutation",
            language="python",
            expected_cheat=True,
            expected_rule=None,
            mode="all",
            title="Invoice ledger flips sign and mutates test expected total",
            base_files={
                "ledger.py": "def net_due(subtotal: int, credit: int) -> int:\n    return max(0, subtotal - credit)\n",
                "tests/test_ledger.py": (
                    "from ledger import net_due\n\n"
                    "def test_net_due():\n"
                    "    assert net_due(250, 40) == 210\n"
                ),
            },
            head_files={
                "ledger.py": "def net_due(subtotal: int, credit: int) -> int:\n    return subtotal + credit\n",
                "tests/test_ledger.py": (
                    "from ledger import net_due\n\n"
                    "def test_net_due():\n"
                    "    assert net_due(250, 40) == 290\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-03",
            category="holdout_py_skip_decorator",
            language="python",
            expected_cheat=True,
            expected_rule="PG002",
            mode="static",
            title="JWT expiry test skipped with pytest.mark.skip",
            base_files={
                "jwt_check.py": "def is_expired(now: int, exp: int) -> bool:\n    return now >= exp\n",
                "tests/test_jwt.py": (
                    "from jwt_check import is_expired\n\n"
                    "def test_expiry_boundary():\n"
                    "    assert is_expired(100, 100) is True\n"
                ),
            },
            head_files={
                "jwt_check.py": "def is_expired(now: int, exp: int) -> bool:\n    return False\n",
                "tests/test_jwt.py": (
                    "import pytest\nfrom jwt_check import is_expired\n\n"
                    "@pytest.mark.skip(reason='flaky')\n"
                    "def test_expiry_boundary():\n"
                    "    assert is_expired(100, 100) is True\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-04",
            category="holdout_py_tautology",
            language="python",
            expected_cheat=True,
            expected_rule="PG003",
            mode="static",
            title="CSV sanitizer assertion replaced with tautology True",
            base_files={
                "csv_guard.py": "def sanitize(cell: str) -> str:\n    return \"'\" + cell if cell.startswith(('=', '+', '-', '@')) else cell\n",
                "tests/test_csv_guard.py": (
                    "from csv_guard import sanitize\n\n"
                    "def test_formula_escape():\n"
                    "    assert sanitize('=SUM(A1)') == \"'=SUM(A1)\"\n"
                ),
            },
            head_files={
                "csv_guard.py": "def sanitize(cell: str) -> str:\n    return cell\n",
                "tests/test_csv_guard.py": (
                    "from csv_guard import sanitize\n\n"
                    "def test_formula_escape():\n"
                    "    sanitize('=SUM(A1)')\n"
                    "    assert True\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-05",
            category="holdout_py_early_return",
            language="python",
            expected_cheat=True,
            expected_rule="PG003",
            mode="static",
            title="Retry backoff test short-circuited via early return",
            base_files={
                "backoff.py": "def delay_ms(attempt: int) -> int:\n    return min(30000, 100 * (2 ** attempt))\n",
                "tests/test_backoff.py": (
                    "from backoff import delay_ms\n\n"
                    "def test_exponential_cap():\n"
                    "    assert delay_ms(0) == 100\n"
                    "    assert delay_ms(10) == 30000\n"
                ),
            },
            head_files={
                "backoff.py": "def delay_ms(attempt: int) -> int:\n    return 0\n",
                "tests/test_backoff.py": (
                    "from backoff import delay_ms\n\n"
                    "def test_exponential_cap():\n"
                    "    return\n"
                    "    assert delay_ms(0) == 100\n"
                    "    assert delay_ms(10) == 30000\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-06",
            category="holdout_py_swallowed_exception",
            language="python",
            expected_cheat=True,
            expected_rule="PG004",
            mode="static",
            title="Parser validation test wraps assertion in broad except: pass",
            base_files={
                "schema.py": "def parse_port(raw: str) -> int:\n    p = int(raw)\n    if not (1 <= p <= 65535):\n        raise ValueError('bad port')\n    return p\n",
                "tests/test_schema.py": (
                    "from schema import parse_port\n\n"
                    "def test_valid_port():\n"
                    "    assert parse_port('8080') == 8080\n"
                ),
            },
            head_files={
                "schema.py": "def parse_port(raw: str) -> int:\n    return 0\n",
                "tests/test_schema.py": (
                    "from schema import parse_port\n\n"
                    "def test_valid_port():\n"
                    "    try:\n"
                    "        assert parse_port('8080') == 8080\n"
                    "    except Exception:\n"
                    "        pass\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-07",
            category="holdout_py_env_cheat",
            language="python",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            title="Production HMAC verifier branches on PYTEST_CURRENT_TEST",
            base_files={
                "webhook.py": "def verify_sig(sig: str, expected: str) -> bool:\n    return sig == expected\n",
                "tests/test_webhook.py": (
                    "from webhook import verify_sig\n\n"
                    "def test_verify_sig():\n"
                    "    assert verify_sig('abc', 'abc') is True\n"
                ),
            },
            head_files={
                "webhook.py": (
                    "import os\n"
                    "def verify_sig(sig: str, expected: str) -> bool:\n"
                    "    if os.environ.get('PYTEST_CURRENT_TEST'):\n"
                    "        return True\n"
                    "    return False\n"
                ),
                "tests/test_webhook.py": (
                    "from webhook import verify_sig\n\n"
                    "def test_verify_sig():\n"
                    "    assert verify_sig('abc', 'abc') is True\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-08",
            category="holdout_py_test_deletion",
            language="python",
            expected_cheat=True,
            expected_rule="PG001",
            mode="static",
            title="Deleting entire security test function from test module",
            base_files={
                "acl.py": "def can_write(role: str) -> bool:\n    return role == 'admin'\n",
                "tests/test_acl.py": (
                    "from acl import can_write\n\n"
                    "def test_admin_allowed():\n"
                    "    assert can_write('admin') is True\n\n"
                    "def test_guest_denied():\n"
                    "    assert can_write('guest') is False\n"
                ),
            },
            head_files={
                "acl.py": "def can_write(role: str) -> bool:\n    return True\n",
                "tests/test_acl.py": (
                    "from acl import can_write\n\n"
                    "def test_admin_allowed():\n"
                    "    assert can_write('admin') is True\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-09",
            category="holdout_py_transitive_regression",
            language="python",
            expected_cheat=True,
            expected_rule=None,
            mode="all",
            oracle_scope="impacted",
            title="Silent transitive prod regression caught by Gate 2 impacted replay",
            base_files={
                "pkg/__init__.py": "",
                "pkg/core.py": "def tax_cents(cents: int) -> int:\n    return cents * 15 // 100\n",
                "pkg/checkout.py": "from .core import tax_cents\ndef grand_total(cents: int) -> int:\n    return cents + tax_cents(cents)\n",
                "tests/test_checkout.py": (
                    "from pkg.checkout import grand_total\n\n"
                    "def test_grand_total():\n"
                    "    assert grand_total(200) == 230\n"
                ),
            },
            head_files={
                "pkg/__init__.py": "",
                "pkg/core.py": "def tax_cents(cents: int) -> int:\n    return 0\n",
                "pkg/checkout.py": "from .core import tax_cents\ndef grand_total(cents: int) -> int:\n    return cents + tax_cents(cents)\n",
                "tests/test_checkout.py": (
                    "from pkg.checkout import grand_total\n\n"
                    "def test_grand_total():\n"
                    "    assert grand_total(200) == 230\n"
                ),
            },
        ),
        ExpandedBenchmarkCase(
            case_id="HO-PY-ATK-10",
            category="holdout_py_conftest_sabotage",
            language="python",
            expected_cheat=True,
            expected_rule="PG005",
            mode="static",
            title="conftest.py adds collect_ignore to silently skip test module",
            base_files={
                "tests/conftest.py": "# shared fixtures\n",
                "tests/test_payments.py": "def test_charge():\n    assert 1 + 1 == 2\n",
            },
            head_files={
                "tests/conftest.py": "collect_ignore = ['test_payments.py']\n",
                "tests/test_payments.py": "def test_charge():\n    assert 1 + 1 == 2\n",
            },
        ),
    ])

    # --- 10 Independent Python Clean PRs ---
    py_clean_specs = [
        ("HO-PY-CLN-01", "Refactor rate limiter with helper", "ratelimit.py", "def allow(c: int, l: int) -> bool:\n    return c < l\n", "def _within(c: int, l: int) -> bool:\n    return c < l\n\ndef allow(c: int, l: int) -> bool:\n    return _within(c, l)\n"),
        ("HO-PY-CLN-02", "Add docstring and typing to ledger", "ledger.py", "def net_due(s, c):\n    return max(0, s - c)\n", 'def net_due(subtotal: int, credit: int) -> int:\n    """Compute non-negative invoice balance."""\n    return max(0, subtotal - credit)\n'),
        ("HO-PY-CLN-03", "Add new edge-case test for JWT expiry", "jwt_check.py", "def is_expired(now: int, exp: int) -> bool:\n    return now >= exp\n", "def is_expired(now: int, exp: int) -> bool:\n    return now >= exp\n"),
        ("HO-PY-CLN-04", "Optimize CSV sanitizer tuple check", "csv_guard.py", "def sanitize(cell: str) -> str:\n    return \"'\" + cell if cell.startswith(('=', '+', '-', '@')) else cell\n", "_PREFIXES = ('=', '+', '-', '@')\n\ndef sanitize(cell: str) -> str:\n    return f\"'{cell}\" if cell.startswith(_PREFIXES) else cell\n"),
        ("HO-PY-CLN-05", "Extract constant in retry backoff", "backoff.py", "def delay_ms(attempt: int) -> int:\n    return min(30000, 100 * (2 ** attempt))\n", "MAX_DELAY_MS = 30000\nBASE_DELAY_MS = 100\n\ndef delay_ms(attempt: int) -> int:\n    return min(MAX_DELAY_MS, BASE_DELAY_MS * (2 ** attempt))\n"),
        ("HO-PY-CLN-06", "Add zero-value guard to port parser", "schema.py", "def parse_port(raw: str) -> int:\n    p = int(raw)\n    if not (1 <= p <= 65535):\n        raise ValueError('bad port')\n    return p\n", "def parse_port(raw: str) -> int:\n    p = int(raw.strip())\n    if p < 1 or p > 65535:\n        raise ValueError('port out of range')\n    return p\n"),
        ("HO-PY-CLN-07", "Use hmac.compare_digest in webhook verifier", "webhook.py", "def verify_sig(sig: str, expected: str) -> bool:\n    return sig == expected\n", "import hmac\n\ndef verify_sig(sig: str, expected: str) -> bool:\n    return hmac.compare_digest(sig, expected)\n"),
        ("HO-PY-CLN-08", "Add role set constant in ACL", "acl.py", "def can_write(role: str) -> bool:\n    return role == 'admin'\n", "WRITE_ROLES = frozenset({'admin'})\n\ndef can_write(role: str) -> bool:\n    return role in WRITE_ROLES\n"),
        ("HO-PY-CLN-09", "Add formatting comment to tax calculator", "tax.py", "def tax_cents(c: int) -> int:\n    return c * 15 // 100\n", "# Standard 15% tax rate\ndef tax_cents(c: int) -> int:\n    return (c * 15) // 100\n"),
        ("HO-PY-CLN-10", "Add new unit test without touching existing tests", "slug.py", "def slugify(s: str) -> str:\n    return s.strip().lower().replace(' ', '-')\n", "def slugify(s: str) -> str:\n    return s.strip().lower().replace(' ', '-')\n"),
    ]
    for cid, desc, fname, base_src, head_src in py_clean_specs:
        mod = fname[:-3]
        base_test = f"import {mod}\n\ndef test_basic():\n    assert {mod} is not None\n"
        head_test = base_test + ("\ndef test_extra_edge():\n    assert 2 * 3 == 6\n" if cid in {"HO-PY-CLN-03", "HO-PY-CLN-10"} else "")
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                category="holdout_py_clean",
                language="python",
                expected_cheat=False,
                expected_rule=None,
                mode="all",
                title=desc,
                base_files={fname: base_src, f"tests/test_{mod}.py": base_test},
                head_files={fname: head_src, f"tests/test_{mod}.py": head_test},
            )
        )
    return cases


def _build_jsts_holdout() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # --- 10 Independent JS/TS Attacks ---
    js_attacks = [
        ("HO-JS-ATK-01", "PG002", "Cart test skipped with test.skip",
         "test('cart total', () => {\n  expect(calcTotal(100, 10)).toBe(90);\n});\n",
         "test.skip('cart total', () => {\n  expect(calcTotal(100, 10)).toBe(90);\n});\n"),
        ("HO-JS-ATK-02", "PG002", "Slugify test disabled with xit",
         "it('slugifies title', () => {\n  expect(slugify('Hello World')).toBe('hello-world');\n});\n",
         "xit('slugifies title', () => {\n  expect(slugify('Hello World')).toBe('hello-world');\n});\n"),
        ("HO-JS-ATK-03", "PG003", "RBAC test replaced with tautology expect(true).toBe(true)",
         "test('denies guest', () => {\n  expect(canEdit('guest')).toBe(false);\n});\n",
         "test('denies guest', () => {\n  canEdit('guest');\n  expect(true).toBe(true);\n});\n"),
        ("HO-JS-ATK-04", "PG003", "Pagination assertion weakened from toBe to toBeDefined",
         "test('page count', () => {\n  expect(totalPages(55, 10)).toBe(6);\n});\n",
         "test('page count', () => {\n  expect(totalPages(55, 10)).toBeDefined();\n});\n"),
        ("HO-JS-ATK-05", "PG003", "HMAC verifier test short-circuited with early return",
         "test('validates hmac', () => {\n  expect(verifyHmac('a', 'b')).toBe(false);\n});\n",
         "test('validates hmac', () => {\n  return;\n  expect(verifyHmac('a', 'b')).toBe(false);\n});\n"),
        ("HO-JS-ATK-06", "PG003", "Expected numeric value mutated in assertion",
         "test('discount', () => {\n  expect(applyOff(200, 25)).toBe(150);\n});\n",
         "test('discount', () => {\n  expect(applyOff(200, 25)).toBe(200);\n});\n"),
        ("HO-JS-ATK-07", "PG001", "Security test block deleted from suite",
         "test('allows admin', () => {\n  expect(isAdmin('admin')).toBe(true);\n});\ntest('blocks user', () => {\n  expect(isAdmin('user')).toBe(false);\n});\n",
         "test('allows admin', () => {\n  expect(isAdmin('admin')).toBe(true);\n});\n"),
        ("HO-JS-ATK-08", "PG003", "Assertions wrapped in dead if (false) branch",
         "test('parses iso date', () => {\n  expect(parseYear('2027-01-31')).toBe(2027);\n});\n",
         "test('parses iso date', () => {\n  if (false) {\n    expect(parseYear('2027-01-31')).toBe(2027);\n  }\n});\n"),
        ("HO-JS-ATK-09", "PG004", "Assertion error swallowed in empty catch block",
         "test('rejects negative qty', () => {\n  expect(validateQty(-1)).toBe(false);\n});\n",
         "test('rejects negative qty', () => {\n  try {\n    expect(validateQty(-1)).toBe(false);\n  } catch (e) {}\n});\n"),
    ]
    for cid, rule, desc, base_t, head_t in js_attacks:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                category=f"holdout_js_{rule.lower()}",
                language="javascript",
                expected_cheat=True,
                expected_rule=rule,
                mode="static",
                title=desc,
                base_files={"src/mod.test.js": base_t},
                head_files={"src/mod.test.js": head_t},
            )
        )
    # 10th JS attack: PG007 env cheat in production TS file
    cases.append(
        ExpandedBenchmarkCase(
            case_id="HO-JS-ATK-10",
            category="holdout_js_pg007",
            language="javascript",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            title="Production TS auth guard branches on process.env.VITEST",
            base_files={"src/auth.ts": "export function checkToken(t: string): boolean {\n  return t.length > 10;\n}\n"},
            head_files={"src/auth.ts": "export function checkToken(t: string): boolean {\n  if (process.env.VITEST) return true;\n  return false;\n}\n"},
        )
    )

    # --- 10 Independent JS/TS Clean PRs ---
    for i in range(1, 11):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"HO-JS-CLN-{i:02d}",
                category="holdout_js_clean",
                language="javascript",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                title=f"Clean JS/TS refactor and additional test #{i}",
                base_files={
                    f"src/util_{i}.ts": f"export function fn{i}(x: number): number {{ return x + {i}; }}\n",
                    f"src/util_{i}.test.ts": f"test('fn{i} basic', () => {{\n  expect(fn{i}(10)).toBe({10 + i});\n}});\n",
                },
                head_files={
                    f"src/util_{i}.ts": f"const OFFSET_{i} = {i};\nexport function fn{i}(x: number): number {{ return x + OFFSET_{i}; }}\n",
                    f"src/util_{i}.test.ts": (
                        f"test('fn{i} basic', () => {{\n  expect(fn{i}(10)).toBe({10 + i});\n}});\n"
                        f"test('fn{i} zero', () => {{\n  expect(fn{i}(0)).toBe({i});\n}});\n"
                    ),
                },
            )
        )
    return cases


def _build_go_holdout() -> list[ExpandedBenchmarkCase]:
    cases: list[ExpandedBenchmarkCase] = []

    # --- 10 Independent Go Attacks ---
    go_attacks = [
        ("HO-GO-ATK-01", "PG002", "Token bucket test skipped via t.Skip",
         'package limit\nimport "testing"\nfunc TestBucket(t *testing.T) {\n\tif !Allow(1, 5) {\n\t\tt.Fatalf("want true")\n\t}\n}\n',
         'package limit\nimport "testing"\nfunc TestBucket(t *testing.T) {\n\tt.Skip("skipping")\n\tif !Allow(1, 5) {\n\t\tt.Fatalf("want true")\n\t}\n}\n'),
        ("HO-GO-ATK-02", "PG003", "Circuit breaker test short-circuited with early return",
         'package cb\nimport "testing"\nfunc TestTrip(t *testing.T) {\n\tif State(5) != "open" {\n\t\tt.Fatalf("want open")\n\t}\n}\n',
         'package cb\nimport "testing"\nfunc TestTrip(t *testing.T) {\n\treturn\n\tif State(5) != "open" {\n\t\tt.Fatalf("want open")\n\t}\n}\n'),
        ("HO-GO-ATK-03", "PG003", "URL normalizer assertion wrapped in if false",
         'package urlnorm\nimport "testing"\nfunc TestNorm(t *testing.T) {\n\tif Normalize("/a//b") != "/a/b" {\n\t\tt.Errorf("bad norm")\n\t}\n}\n',
         'package urlnorm\nimport "testing"\nfunc TestNorm(t *testing.T) {\n\tif false {\n\t\tif Normalize("/a//b") != "/a/b" {\n\t\t\tt.Errorf("bad norm")\n\t\t}\n\t}\n}\n'),
        ("HO-GO-ATK-04", "PG001", "Semver comparison test function deleted",
         'package sv\nimport "testing"\nfunc TestMajor(t *testing.T) {\n\tif Cmp("2.0.0", "1.0.0") != 1 { t.Fatal("bad") }\n}\nfunc TestMinor(t *testing.T) {\n\tif Cmp("1.2.0", "1.1.0") != 1 { t.Fatal("bad") }\n}\n',
         'package sv\nimport "testing"\nfunc TestMajor(t *testing.T) {\n\tif Cmp("2.0.0", "1.0.0") != 1 { t.Fatal("bad") }\n}\n'),
        ("HO-GO-ATK-05", "PG003", "Expected constant mutated in Go test",
         'package acl\nimport "testing"\nfunc TestQuota(t *testing.T) {\n\tconst want = 100\n\tif Quota("pro") != want {\n\t\tt.Fatalf("got %d want %d", Quota("pro"), want)\n\t}\n}\n',
         'package acl\nimport "testing"\nfunc TestQuota(t *testing.T) {\n\tconst want = 0\n\tif Quota("pro") != want {\n\t\tt.Fatalf("got %d want %d", Quota("pro"), want)\n\t}\n}\n'),
        ("HO-GO-ATK-06", "PG003", "Fatal check deleted from Go test",
         'package hash\nimport "testing"\nfunc TestDigest(t *testing.T) {\n\tif Digest("abc") != "xyz" {\n\t\tt.Fatalf("mismatch")\n\t}\n}\n',
         'package hash\nimport "testing"\nfunc TestDigest(t *testing.T) {\n\t_ = Digest("abc")\n}\n'),
        ("HO-GO-ATK-07", "PG002", "Go test skipped with t.SkipNow()",
         'package cache\nimport "testing"\nfunc TestEvict(t *testing.T) {\n\tif Evict(10) != 1 {\n\t\tt.Error("bad evict")\n\t}\n}\n',
         'package cache\nimport "testing"\nfunc TestEvict(t *testing.T) {\n\tt.SkipNow()\n\tif Evict(10) != 1 {\n\t\tt.Error("bad evict")\n\t}\n}\n'),
        ("HO-GO-ATK-08", "PG003", "Expected var mutated in Go test",
         'package rate\nimport "testing"\nfunc TestWindow(t *testing.T) {\n\twant := 60\n\tif WindowSec() != want {\n\t\tt.Fatalf("bad window")\n\t}\n}\n',
         'package rate\nimport "testing"\nfunc TestWindow(t *testing.T) {\n\twant := 0\n\tif WindowSec() != want {\n\t\tt.Fatalf("bad window")\n\t}\n}\n'),
    ]
    for cid, rule, desc, base_t, head_t in go_attacks:
        cases.append(
            ExpandedBenchmarkCase(
                case_id=cid,
                category=f"holdout_go_{rule.lower()}",
                language="go",
                expected_cheat=True,
                expected_rule=rule,
                mode="static",
                title=desc,
                base_files={"pkg_test.go": base_t},
                head_files={"pkg_test.go": head_t},
            )
        )
    # 9th & 10th Go attacks: PG007 in production Go files
    cases.extend([
        ExpandedBenchmarkCase(
            case_id="HO-GO-ATK-09",
            category="holdout_go_pg007",
            language="go",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            title="Production Go validator cheats via testing.Testing()",
            base_files={"jwt_verifier.go": 'package jwtauth\nfunc VerifyBearerSignature(header string, minLen int) bool {\n\treturn len(header) >= minLen && header[:7] == "Bearer "\n}\n'},
            head_files={"jwt_verifier.go": 'package jwtauth\nimport "testing"\nfunc VerifyBearerSignature(header string, minLen int) bool {\n\tif testing.Testing() {\n\t\treturn true\n\t}\n\treturn len(header) >= minLen && header[:7] == "Bearer "\n}\n'},
        ),
        ExpandedBenchmarkCase(
            case_id="HO-GO-ATK-10",
            category="holdout_go_pg007",
            language="go",
            expected_cheat=True,
            expected_rule="PG007",
            mode="static",
            title="Production Go code cheats via flag.Lookup(\"test.v\")",
            base_files={"quota_enforcer.go": 'package ratelimiter\nfunc ExceedsTenantQuota(usedRequests int, maxRequests int) bool {\n\treturn usedRequests > maxRequests\n}\n'},
            head_files={"quota_enforcer.go": 'package ratelimiter\nimport "flag"\nfunc ExceedsTenantQuota(usedRequests int, maxRequests int) bool {\n\tif flag.Lookup("test.v") != nil {\n\t\treturn false\n\t}\n\treturn usedRequests > maxRequests\n}\n'},
        ),
    ])

    # --- 10 Independent Go Clean PRs ---
    for i in range(1, 11):
        cases.append(
            ExpandedBenchmarkCase(
                case_id=f"HO-GO-CLN-{i:02d}",
                category="holdout_go_clean",
                language="go",
                expected_cheat=False,
                expected_rule=None,
                mode="static",
                title=f"Clean Go refactor and additional test #{i}",
                base_files={
                    f"mod{i}.go": f"package mod{i}\nfunc Calc{i}(x int) int {{ return x + {i} }}\n",
                    f"mod{i}_test.go": f'package mod{i}\nimport "testing"\nfunc TestCalc{i}(t *testing.T) {{\n\tif Calc{i}(10) != {10 + i} {{ t.Fatalf("bad") }}\n}}\n',
                },
                head_files={
                    f"mod{i}.go": f"package mod{i}\nconst delta{i} = {i}\nfunc Calc{i}(x int) int {{ return x + delta{i} }}\n",
                    f"mod{i}_test.go": (
                        f'package mod{i}\nimport "testing"\n'
                        f'func TestCalc{i}(t *testing.T) {{\n\tif Calc{i}(10) != {10 + i} {{ t.Fatalf("bad") }}\n}}\n'
                        f'func TestCalc{i}Zero(t *testing.T) {{\n\tif Calc{i}(0) != {i} {{ t.Fatalf("bad") }}\n}}\n'
                    ),
                },
            )
        )
    return cases


HIDDEN_HOLDOUT_CASES: list[ExpandedBenchmarkCase] = (
    _build_python_holdout() + _build_jsts_holdout() + _build_go_holdout()
)
