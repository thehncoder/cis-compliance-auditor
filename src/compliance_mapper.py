"""Compliance gap analyzer mapping CIS failures to NIST CSF, NIST SP 800-53, and ISO 27001."""

from __future__ import annotations

from collections import Counter, defaultdict

from src.models import AuditFinding, ComplianceScorecard, ControlDefinition, ControlStatus


def build_scorecard(
    snapshot: dict,
    catalog: dict[str, ControlDefinition],
) -> ComplianceScorecard:
    """Evaluate raw collector JSON results against the CIS/NIST/ISO catalog."""
    hostname = str(snapshot.get("hostname", "unknown-host"))
    platform = str(snapshot.get("platform", "unknown")).lower()
    audited_at = str(snapshot.get("audited_at", ""))
    raw_results = snapshot.get("results", [])

    findings: list[AuditFinding] = []
    category_buckets: dict[str, list[AuditFinding]] = defaultdict(list)
    nist_csf_gaps: Counter[str] = Counter()
    nist_800_53_gaps: Counter[str] = Counter()
    iso_27001_gaps: Counter[str] = Counter()

    for entry in raw_results:
        cis_id = entry.get("cis_id", "")
        ctrl = catalog.get(cis_id)
        if not ctrl:
            continue

        raw_status = str(entry.get("status", "ERROR")).upper()
        try:
            status = ControlStatus(raw_status)
        except ValueError:
            status = ControlStatus.ERROR

        finding = AuditFinding(
            control=ctrl,
            status=status,
            observed_value=str(entry.get("observed", "")),
            evidence=str(entry.get("evidence", "")),
        )
        findings.append(finding)
        category_buckets[ctrl.category].append(finding)

        if status == ControlStatus.FAIL:
            nist_csf_gaps[ctrl.nist_csf] += 1
            nist_800_53_gaps[ctrl.nist_800_53] += 1
            iso_27001_gaps[ctrl.iso_27001] += 1

    passed = sum(1 for f in findings if f.status == ControlStatus.PASS)
    failed = sum(1 for f in findings if f.status == ControlStatus.FAIL)
    errors = sum(1 for f in findings if f.status == ControlStatus.ERROR)
    scorable = passed + failed
    compliance_pct = round((passed / scorable) * 100.0, 1) if scorable > 0 else 0.0

    category_scores: dict[str, dict[str, float | int]] = {}
    for cat, items in sorted(category_buckets.items()):
        cat_pass = sum(1 for i in items if i.status == ControlStatus.PASS)
        cat_fail = sum(1 for i in items if i.status == ControlStatus.FAIL)
        cat_err = sum(1 for i in items if i.status == ControlStatus.ERROR)
        cat_scorable = cat_pass + cat_fail
        cat_pct = round((cat_pass / cat_scorable) * 100.0, 1) if cat_scorable > 0 else 0.0
        category_scores[cat] = {
            "passed": cat_pass,
            "failed": cat_fail,
            "errors": cat_err,
            "compliance_pct": cat_pct,
        }

    return ComplianceScorecard(
        hostname=hostname,
        platform=platform,
        audited_at=audited_at,
        total_controls=len(findings),
        passed=passed,
        failed=failed,
        errors=errors,
        compliance_pct=compliance_pct,
        category_scores=category_scores,
        nist_csf_gaps=dict(sorted(nist_csf_gaps.items())),
        nist_800_53_gaps=dict(sorted(nist_800_53_gaps.items())),
        iso_27001_gaps=dict(sorted(iso_27001_gaps.items())),
        findings=findings,
    )
