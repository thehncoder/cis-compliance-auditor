"""Cross-platform CIS Benchmark audit runner and snapshot evaluator."""

from __future__ import annotations

import json
import platform
import subprocess
from pathlib import Path

from src.catalog import DEFAULT_CATALOG_PATH, load_catalog
from src.compliance_mapper import build_scorecard
from src.models import ComplianceScorecard

_AUDITORS_DIR = Path(__file__).resolve().parent.parent / "auditors"


def collect_local_snapshot() -> dict:
    """Execute the native OS read-only CIS audit collector and return parsed JSON."""
    sys_name = platform.system().lower()
    if sys_name == "windows":
        script = _AUDITORS_DIR / "windows_cis_audit.ps1"
        cmd = [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
        ]
    elif sys_name == "linux":
        script = _AUDITORS_DIR / "linux_cis_audit.sh"
        cmd = ["bash", str(script)]
    else:
        raise RuntimeError(f"Unsupported local OS for live collection: {platform.system()}")

    proc = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=45)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise RuntimeError(f"Collector failed ({proc.returncode}): {proc.stderr.strip()}")

    raw_output = proc.stdout.lstrip("\ufeff").strip()
    return json.loads(raw_output)


def evaluate_snapshot_file(
    snapshot_path: str | Path,
    catalog_path: str | Path = DEFAULT_CATALOG_PATH,
) -> ComplianceScorecard:
    """Load a collected host JSON snapshot and build a compliance scorecard."""
    snapshot = json.loads(Path(snapshot_path).read_text(encoding="utf-8-sig"))
    catalog = load_catalog(catalog_path)
    return build_scorecard(snapshot, catalog)


def run_local_audit(catalog_path: str | Path = DEFAULT_CATALOG_PATH) -> ComplianceScorecard:
    """Run live CIS Level 1 compliance audit against the local host."""
    snapshot = collect_local_snapshot()
    catalog = load_catalog(catalog_path)
    return build_scorecard(snapshot, catalog)
