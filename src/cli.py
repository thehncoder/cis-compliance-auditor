"""CLI entrypoint for Automated CIS Benchmark & Security Compliance Auditor."""

from __future__ import annotations

import argparse
from pathlib import Path
from tabulate import tabulate

from src.auditor import evaluate_snapshot_file, run_local_audit
from src.catalog import filter_controls, load_catalog
from src.remediation_gen import export_scorecard_artifacts


def _print_scorecard_summary(scorecard, artifacts: dict[str, Path]) -> None:
    print(f"\n=== CIS Level 1 Compliance Scorecard: {scorecard.hostname} ({scorecard.platform.upper()}) ===")
    print(
        f"Score: {scorecard.compliance_pct}% | Passed: {scorecard.passed} | "
        f"Failed: {scorecard.failed} | Elevation Needed: {scorecard.errors}"
    )

    rows = [
        [cat, stats["passed"], stats["failed"], stats["errors"], f"{stats['compliance_pct']}%"]
        for cat, stats in scorecard.category_scores.items()
    ]
    print(tabulate(rows, headers=["Domain", "Pass", "Fail", "Error", "Compliance"], tablefmt="github"))
    print("\nFramework Gaps (Failed Controls):")
    print(f"  NIST CSF     : {scorecard.nist_csf_gaps}")
    print(f"  NIST 800-53  : {scorecard.nist_800_53_gaps}")
    print(f"  ISO/IEC 27001: {scorecard.iso_27001_gaps}")
    print("\nGenerated Artifacts:")
    for key, path in artifacts.items():
        print(f"  - {key}: {path}")


def cmd_audit_local(args: argparse.Namespace) -> None:
    """Audit the current local Windows/Linux workstation or server."""
    scorecard = run_local_audit()
    artifacts = export_scorecard_artifacts(scorecard, output_dir=args.output_dir)
    _print_scorecard_summary(scorecard, artifacts)


def cmd_analyze_snapshot(args: argparse.Namespace) -> None:
    """Evaluate an offline host snapshot JSON against the CIS/NIST/ISO catalog."""
    scorecard = evaluate_snapshot_file(args.snapshot)
    artifacts = export_scorecard_artifacts(scorecard, output_dir=args.output_dir)
    _print_scorecard_summary(scorecard, artifacts)


def cmd_demo(args: argparse.Namespace) -> None:
    """Run compliance gap analysis against included Windows Server and Linux host snapshots."""
    root = Path(__file__).resolve().parent.parent
    samples = [
        root / "samples" / "windows_server_snapshot.json",
        root / "samples" / "linux_host_snapshot.json",
    ]
    for sample in samples:
        scorecard = evaluate_snapshot_file(sample)
        artifacts = export_scorecard_artifacts(scorecard, output_dir=args.output_dir)
        _print_scorecard_summary(scorecard, artifacts)


def cmd_catalog(args: argparse.Namespace) -> None:
    """Display the CIS control catalog with NIST and ISO 27001 mappings."""
    controls = filter_controls(load_catalog(), platform=args.platform)
    rows = [
        [c.cis_id, c.platform, c.severity, c.category, c.nist_csf, c.nist_800_53, c.iso_27001, c.title[:55]]
        for c in controls
    ]
    print(
        tabulate(
            rows,
            headers=["CIS ID", "OS", "Severity", "Category", "NIST CSF", "NIST 800-53", "ISO 27001", "Title"],
            tablefmt="github",
        )
    )
    print(f"\nTotal Controls Loaded: {len(controls)}")


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Automated CIS Benchmark & Security Compliance Auditor (NIST CSF / SP 800-53 / ISO 27001)"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_local = sub.add_parser("audit-local", help="Run live read-only CIS audit on local host")
    p_local.add_argument("--output-dir", default="reports", help="Directory for scorecards & remediation scripts")
    p_local.set_defaults(func=cmd_audit_local)

    p_snap = sub.add_parser("analyze-snapshot", help="Analyze collected host JSON snapshot")
    p_snap.add_argument("snapshot", help="Path to host audit JSON snapshot")
    p_snap.add_argument("--output-dir", default="reports", help="Directory for scorecards & remediation scripts")
    p_snap.set_defaults(func=cmd_analyze_snapshot)

    p_demo = sub.add_parser("demo", help="Evaluate included enterprise Windows & Linux sample snapshots")
    p_demo.add_argument("--output-dir", default="reports", help="Directory for scorecards & remediation scripts")
    p_demo.set_defaults(func=cmd_demo)

    p_cat = sub.add_parser("catalog", help="List 50+ CIS Level 1 controls mapped to NIST & ISO 27001")
    p_cat.add_argument("--platform", choices=["windows", "linux"], default=None, help="Filter by OS")
    p_cat.set_defaults(func=cmd_catalog)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
