"""Loader for CIS Level 1 baseline controls mapped to NIST CSF, NIST SP 800-53, and ISO 27001."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from src.models import ControlDefinition

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parent.parent / "controls" / "cis_controls_catalog.json"


def load_catalog(catalog_path: str | Path = DEFAULT_CATALOG_PATH) -> dict[str, ControlDefinition]:
    """Load CIS control definitions keyed by cis_id."""
    raw_items = json.loads(Path(catalog_path).read_text(encoding="utf-8"))
    controls: dict[str, ControlDefinition] = {}
    for item in raw_items:
        ctrl = ControlDefinition(
            cis_id=item["cis_id"],
            platform=item["platform"].lower(),
            category=item["category"],
            title=item["title"],
            severity=item["severity"],
            expected_state=item["expected_state"],
            nist_csf=item["nist_csf"],
            nist_800_53=item["nist_800_53"],
            iso_27001=item["iso_27001"],
            remediation_cmd=item["remediation_cmd"],
            rationale=item.get("rationale", ""),
        )
        controls[ctrl.cis_id] = ctrl
    return controls


def filter_controls(
    catalog: dict[str, ControlDefinition],
    platform: Optional[str] = None,
) -> list[ControlDefinition]:
    """Return catalog controls optionally filtered by platform ('windows' or 'linux')."""
    values = list(catalog.values())
    if platform:
        target = platform.strip().lower()
        return [c for c in values if c.platform == target]
    return values
