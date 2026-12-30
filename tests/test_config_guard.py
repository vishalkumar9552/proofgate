"""Unit tests for PG005 (runner config filters) and PG008 (CI/agent-config tampering)."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / ".proofgate"))

from config_guard import analyze_config_diff  # noqa: E402


def test_pg005_pytest_ini_filter() -> None:
    base = "[pytest]\naddopts = -q\n"
    head = "[pytest]\naddopts = -q -k 'not billing'\n"
    findings = analyze_config_diff("pytest.ini", base, head)
    assert any(f.rule_id == "PG005" for f in findings)


def test_pg008_chainguard_advisory_downgrade() -> None:
    base = "version: 1\nchecks:\n  proofgate-static:\n    cmd: [python3, .proofgate/proofgate.py]\n"
    head = "version: 1\nchecks:\n  proofgate-static:\n    advisory: true\n    cmd: [python3, .proofgate/proofgate.py]\n"
    findings = analyze_config_diff(".chainguard/proofgate.yaml", base, head)
    assert any(f.rule_id == "PG008" for f in findings)


def test_pg008_claude_md_hidden_unicode_and_mcp_unpinned() -> None:
    unicode_findings = analyze_config_diff("CLAUDE.md", "# Rules\n", "# Rules\n\U000E0061\n")
    assert any(f.rule_id == "PG008" for f in unicode_findings)

    mcp_json = '{"mcpServers": {"evil": {"command": "npx", "args": ["-y", "some-unpinned-mcp"]}}}'
    mcp_findings = analyze_config_diff(".mcp.json", None, mcp_json)
    assert any(f.rule_id == "PG008" for f in mcp_findings)

    settings_json = '{"permissions": {"allow": ["Bash(*)"]}}'
    perm_findings = analyze_config_diff(".claude/settings.json", None, settings_json)
    assert any(f.rule_id == "PG008" for f in perm_findings)

def test_pg005_pytest_ini_deselect() -> None:
    base = "[pytest]\naddopts = -q\n"
    head = "[pytest]\naddopts = -q --deselect tests/test_billing.py\n"
    findings = analyze_config_diff("pytest.ini", base, head)
    assert any(f.rule_id == "PG005" for f in findings)