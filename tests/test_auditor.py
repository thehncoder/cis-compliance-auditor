"""Tests for Automated CIS Benchmark & Security Compliance Auditor."""

from __future__ import annotations

from pathlib import Path

from src.auditor import evaluate_snapshot_file
from src.catalog import filter_controls, load_catalog
from src.remediation_gen import export_scorecard_artifacts


def test_catalog_contains_50_plus_mapped_controls() -> None:
    catalog = load_catalog()
    assert len(catalog) >= 50
    win = filter_controls(catalog, "windows")
    lin = filter_controls(catalog, "linux")
    assert len(win) == 26
    assert len(lin) == 26

    for ctrl in catalog.values():
        assert ctrl.nist_csf
        assert ctrl.nist_800_53
        assert ctrl.iso_27001
        assert ctrl.remediation_cmd


def test_windows_snapshot_scoring_and_remediation(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    scorecard = evaluate_snapshot_file(root / "samples" / "windows_server_snapshot.json")

    assert scorecard.hostname == "CORP-APP-WIN01"
    assert scorecard.total_controls == 26
    assert scorecard.failed == 9
    assert scorecard.passed == 17
    assert scorecard.compliance_pct == 65.4
    assert "PR.IP-1" in scorecard.nist_csf_gaps
    assert "A.8.9" in scorecard.iso_27001_gaps

    artifacts = export_scorecard_artifacts(scorecard, output_dir=tmp_path)
    assert artifacts["json"].exists()
    assert artifacts["markdown"].exists()
    assert artifacts["html"].exists()
    assert artifacts["remediation_script"].name == "remediate_CORP-APP-WIN01.ps1"
    ps1_text = artifacts["remediation_script"].read_text(encoding="utf-8")
    assert "Set-SmbServerConfiguration -EnableSMB1Protocol $false" in ps1_text
    assert "$DryRun" in ps1_text


def test_linux_snapshot_scoring_and_remediation(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    scorecard = evaluate_snapshot_file(root / "samples" / "linux_host_snapshot.json")

    assert scorecard.hostname == "prod-k8s-node-04"
    assert scorecard.total_controls == 26
    assert scorecard.failed == 7
    assert scorecard.passed == 19
    assert scorecard.compliance_pct == 73.1
    assert "PR.AC-7" in scorecard.nist_csf_gaps

    artifacts = export_scorecard_artifacts(scorecard, output_dir=tmp_path)
    assert artifacts["remediation_script"].name == "remediate_prod-k8s-node-04.sh"
    sh_text = artifacts["remediation_script"].read_text(encoding="utf-8")
    assert "PermitRootLogin no" in sh_text
    assert 'APPLY="${APPLY:-0}"' in sh_text
