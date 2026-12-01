"""Data models for CIS Benchmark auditing and NIST/ISO compliance mapping."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class ControlStatus(str, Enum):
    """Evaluation result of a single CIS hardening check."""

    PASS = "PASS"
    FAIL = "FAIL"
    ERROR = "ERROR"
    NOT_APPLICABLE = "N/A"


@dataclass
class ControlDefinition:
    """CIS Level 1 control mapped to NIST CSF, NIST SP 800-53, and ISO/IEC 27001."""

    cis_id: str
    platform: str
    category: str
    title: str
    severity: str
    expected_state: str
    nist_csf: str
    nist_800_53: str
    iso_27001: str
    remediation_cmd: str
    rationale: str = ""


@dataclass
class AuditFinding:
    """Observed host configuration compared against a CIS ControlDefinition."""

    control: ControlDefinition
    status: ControlStatus
    observed_value: str
    evidence: str = ""


@dataclass
class ComplianceScorecard:
    """Aggregated compliance posture across categories and governance frameworks."""

    hostname: str
    platform: str
    audited_at: str
    total_controls: int
    passed: int
    failed: int
    errors: int
    compliance_pct: float
    category_scores: dict[str, dict[str, float | int]] = field(default_factory=dict)
    nist_csf_gaps: dict[str, int] = field(default_factory=dict)
    nist_800_53_gaps: dict[str, int] = field(default_factory=dict)
    iso_27001_gaps: dict[str, int] = field(default_factory=dict)
    findings: list[AuditFinding] = field(default_factory=list)
