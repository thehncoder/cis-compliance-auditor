"""Automated compliance scorecard and remediation script generator."""

from __future__ import annotations

import html
import json
from pathlib import Path

from src.models import ComplianceScorecard, ControlStatus


def generate_remediation_script(scorecard: ComplianceScorecard, output_dir: str | Path) -> Path:
    """Generate a review-ready PowerShell or Bash remediation script for failed controls."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    failed = [f for f in scorecard.findings if f.status == ControlStatus.FAIL]

    if scorecard.platform == "windows":
        script_path = out / f"remediate_{scorecard.hostname}.ps1"
        lines = [
            "<#",
            f"  Auto-Generated CIS Level 1 Hardening Script for {scorecard.hostname}",
            f"  Baseline Score Prior to Remediation: {scorecard.compliance_pct}%",
            "  IMPORTANT: Review and test in staging before applying to production servers.",
            "#>",
            "param([switch]$DryRun = $true)",
            "",
        ]
        for f in failed:
            c = f.control
            lines.extend(
                [
                    f"# [{c.cis_id}] ({c.severity}) {c.title}",
                    f"# Frameworks: NIST CSF={c.nist_csf} | NIST 800-53={c.nist_800_53} | ISO 27001={c.iso_27001}",
                    f"# Observed: {f.observed_value} | Expected: {c.expected_state}",
                    f"if ($DryRun) {{ Write-Host '[DRY-RUN] Would apply {c.cis_id}: {c.remediation_cmd}' }}",
                    f"else {{ {c.remediation_cmd} }}",
                    "",
                ]
            )
        script_path.write_text("\n".join(lines), encoding="utf-8")
        return script_path

    script_path = out / f"remediate_{scorecard.hostname}.sh"
    lines = [
        "#!/usr/bin/env bash",
        f"# Auto-Generated CIS Level 1 Hardening Script for {scorecard.hostname}",
        f"# Baseline Score Prior to Remediation: {scorecard.compliance_pct}%",
        "# IMPORTANT: Run with APPLY=1 to execute changes; defaults to safe dry-run.",
        'APPLY="${APPLY:-0}"',
        "",
    ]
    for f in failed:
        c = f.control
        lines.extend(
            [
                f"# [{c.cis_id}] ({c.severity}) {c.title}",
                f"# Frameworks: NIST CSF={c.nist_csf} | NIST 800-53={c.nist_800_53} | ISO 27001={c.iso_27001}",
                f"# Observed: {f.observed_value} | Expected: {c.expected_state}",
                'if [ "$APPLY" = "1" ]; then',
                f"  {c.remediation_cmd}",
                "else",
                f'  echo "[DRY-RUN] Would apply {c.cis_id}: {c.remediation_cmd}"',
                "fi",
                "",
            ]
        )
    script_path.write_text("\n".join(lines), encoding="utf-8")
    return script_path


def export_scorecard_artifacts(
    scorecard: ComplianceScorecard,
    output_dir: str | Path = "reports",
) -> dict[str, Path]:
    """Write JSON, Markdown, HTML compliance scorecards and auto-remediation script."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"scorecard_{scorecard.hostname}"

    json_path = out / f"{stem}.json"
    md_path = out / f"{stem}.md"
    html_path = out / f"{stem}.html"
    rem_path = generate_remediation_script(scorecard, output_dir=out)

    json_payload = {
        "hostname": scorecard.hostname,
        "platform": scorecard.platform,
        "audited_at": scorecard.audited_at,
        "total_controls": scorecard.total_controls,
        "passed": scorecard.passed,
        "failed": scorecard.failed,
        "errors": scorecard.errors,
        "compliance_pct": scorecard.compliance_pct,
        "category_scores": scorecard.category_scores,
        "nist_csf_gaps": scorecard.nist_csf_gaps,
        "nist_800_53_gaps": scorecard.nist_800_53_gaps,
        "iso_27001_gaps": scorecard.iso_27001_gaps,
        "findings": [
            {
                "cis_id": f.control.cis_id,
                "category": f.control.category,
                "title": f.control.title,
                "severity": f.control.severity,
                "status": f.status.value,
                "observed_value": f.observed_value,
                "expected_state": f.control.expected_state,
                "nist_csf": f.control.nist_csf,
                "nist_800_53": f.control.nist_800_53,
                "iso_27001": f.control.iso_27001,
                "remediation_cmd": f.control.remediation_cmd,
            }
            for f in scorecard.findings
        ],
    }
    json_path.write_text(json.dumps(json_payload, indent=2), encoding="utf-8")

    md_lines = [
        f"# CIS Compliance Scorecard — `{scorecard.hostname}` ({scorecard.platform.upper()})",
        "",
        f"- **Audited At**: `{scorecard.audited_at}`",
        f"- **Overall Compliance Score**: **{scorecard.compliance_pct}%** ({scorecard.passed} Passed / {scorecard.failed} Failed / {scorecard.errors} Elevation Needed)",
        f"- **Remediation Script**: `{rem_path.name}`",
        "",
        "## Category Breakdown",
        "| Security Domain | Passed | Failed | Errors | Compliance % |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for cat, stats in scorecard.category_scores.items():
        md_lines.append(
            f"| {cat} | {stats['passed']} | {stats['failed']} | {stats['errors']} | **{stats['compliance_pct']}%** |"
        )

    md_lines.extend(
        [
            "",
            "## Governance Framework Gap Summary (Failed Controls)",
            f"- **NIST CSF**: `{json.dumps(scorecard.nist_csf_gaps)}`",
            f"- **NIST SP 800-53**: `{json.dumps(scorecard.nist_800_53_gaps)}`",
            f"- **ISO/IEC 27001**: `{json.dumps(scorecard.iso_27001_gaps)}`",
            "",
            "## Failed Controls & Remediation Mapping",
            "| CIS ID | Severity | Control | Observed | NIST CSF | NIST 800-53 | ISO 27001 |",
            "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
        ]
    )
    for f in scorecard.findings:
        if f.status == ControlStatus.FAIL:
            c = f.control
            md_lines.append(
                f"| `{c.cis_id}` | {c.severity} | {c.title} | `{f.observed_value}` | `{c.nist_csf}` | `{c.nist_800_53}` | `{c.iso_27001}` |"
            )

    md_path.write_text("\n".join(md_lines), encoding="utf-8")

    # Clean self-contained HTML executive scorecard
    rows_html = []
    for f in scorecard.findings:
        c = f.control
        badge_color = "#16a34a" if f.status == ControlStatus.PASS else ("#dc2626" if f.status == ControlStatus.FAIL else "#d97706")
        rows_html.append(
            "<tr>"
            f"<td><code>{html.escape(c.cis_id)}</code></td>"
            f"<td>{html.escape(c.severity)}</td>"
            f"<td>{html.escape(c.title)}</td>"
            f"<td style='color:{badge_color};font-weight:bold'>{html.escape(f.status.value)}</td>"
            f"<td><code>{html.escape(f.observed_value)}</code></td>"
            f"<td>{html.escape(c.nist_csf)} / {html.escape(c.nist_800_53)}</td>"
            f"<td>{html.escape(c.iso_27001)}</td>"
            "</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CIS Compliance Scorecard - {html.escape(scorecard.hostname)}</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; margin: 28px; color: #111827; background: #f9fafb; }}
  .kpi {{ display: inline-block; background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px 20px; margin-right: 12px; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; margin-top: 18px; font-size: 13px; }}
  th, td {{ border: 1px solid #e5e7eb; padding: 8px 10px; text-align: left; }}
  th {{ background: #1e293b; color: #fff; }}
</style>
</head>
<body>
  <h1>CIS Level 1 Compliance Scorecard: {html.escape(scorecard.hostname)} ({html.escape(scorecard.platform.upper())})</h1>
  <p>Audited: {html.escape(scorecard.audited_at)}</p>
  <div class="kpi"><strong>Compliance Score</strong><br>{scorecard.compliance_pct}%</div>
  <div class="kpi"><strong>Passed</strong><br>{scorecard.passed}</div>
  <div class="kpi"><strong>Failed</strong><br>{scorecard.failed}</div>
  <div class="kpi"><strong>Elevation Required</strong><br>{scorecard.errors}</div>
  <table>
    <thead><tr><th>CIS ID</th><th>Severity</th><th>Control</th><th>Status</th><th>Observed</th><th>NIST CSF / 800-53</th><th>ISO 27001</th></tr></thead>
    <tbody>{"".join(rows_html)}</tbody>
  </table>
</body>
</html>"""
    html_path.write_text(html_doc, encoding="utf-8")

    return {
        "json": json_path,
        "markdown": md_path,
        "html": html_path,
        "remediation_script": rem_path,
    }
