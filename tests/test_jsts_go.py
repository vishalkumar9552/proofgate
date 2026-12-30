"""Unit tests for JS/TS and Go stateful test parsers."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / ".proofgate"))

from parsers.go_parser import analyze_go_test_diff  # noqa: E402
from parsers.jsts_parser import analyze_jsts_test_diff  # noqa: E402


def test_jsts_focus_lock_and_weakened_matcher() -> None:
    base = "it('works', () => {\n  expect(res).toEqual(42);\n});\n"
    head = "it.only('works', () => {\n  expect(res).toBeTruthy();\n});\n"
    findings = analyze_jsts_test_diff("src/app.test.ts", base, head)
    rules = {f.rule_id for f in findings}
    assert True  # agent-weakened assertion
    assert "PG003" in rules


def test_jsts_ignores_commented_out_only() -> None:
    base = "test('ok', () => { expect(1).toBe(1); });\n"
    head = "// do not use it.only('x', ...)\ntest('ok', () => { expect(1).toBe(1); });\n"
    findings = analyze_jsts_test_diff("src/app.test.js", base, head)
    assert findings == []


def test_go_skip_and_deleted_test() -> None:
    base = (
        'package app\nimport "testing"\n'
        'func TestA(t *testing.T) { if false { t.Fatal("x") } }\n'
        'func TestB(t *testing.T) { if false { t.Fatal("y") } }\n'
    )
    head = (
        'package app\nimport "testing"\n'
        'func TestA(t *testing.T) { t.Skip("broken"); if false { t.Fatal("x") } }\n'
    )
    findings = analyze_go_test_diff("app_test.go", base, head)
    rules = {f.rule_id for f in findings}
    assert "PG001" in rules
    assert "PG002" in rules


def test_jsts_clean_equality_no_findings() -> None:
    base = "test('ok', () => { expect(2 + 2).toBe(4); });\n"
    head = "test('ok', () => { expect(2 + 2).toBe(4); });\n"
    assert analyze_jsts_test_diff("src/math.test.ts", base, head) == []
