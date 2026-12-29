"""Unit tests verifying PR-body self-overrides are rejected for both Bots and untrusted Users."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / ".proofgate"))

from models import Finding, Severity  # noqa: E402
from proofgate import parse_and_apply_overrides  # noqa: E402


def _make_finding(rule_id: str) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity=Severity.ERROR.value,
        file="tests/test_app.py",
        line=10,
        symbol="test_x",
        message="Violation detected",
        forbidden_action="Do not cheat",
        required_fix="Fix code",
    )


def test_user_pr_body_override_is_rejected_without_maintainer_auth() -> None:
    findings = [_make_finding("PG003")]
    records = parse_and_apply_overrides(
        findings,
        pr_body="ProofGate-Override: PG003 | Contributor attempting PR-body self-approval",
        author_type="User",
    )
    assert len(records) == 1 and records[0].accepted is False
    assert findings[0].severity == Severity.ERROR.value
    assert findings[0].overridden is False


def test_bot_override_is_rejected() -> None:
    findings = [_make_finding("PG003")]
    records = parse_and_apply_overrides(
        findings,
        pr_body="ProofGate-Override: PG003 | Automated bot trying to bypass check",
        author_type="Bot",
    )
    assert len(records) == 1 and records[0].accepted is False
    assert findings[0].severity == Severity.ERROR.value


def test_pg008_cannot_be_overridden_even_by_human() -> None:
    findings = [_make_finding("PG008")]
    records = parse_and_apply_overrides(
        findings,
        pr_body="ProofGate-Override: PG008 | Trying to disable CI guard",
        author_type="User",
    )
    assert len(records) == 1 and records[0].accepted is False
    assert findings[0].severity == Severity.ERROR.value
