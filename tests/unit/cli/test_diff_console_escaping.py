# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The diff console report prints values from the compared artifacts as text.

CVE ids, severities, component names, versions and recommendations come from
the artifacts. An escape sequence or Rich tag in one could overwrite the risk
banner or hide a new CVE.
"""

from techfacts.cli.diff import _display_console_report
from techfacts.models.diff_report import (
    ComponentDiff,
    DiffReport,
    DiffSummary,
    DiffType,
    RiskLevel,
    VulnerabilityDiff,
)

_ESC = chr(0x1B)
_RLO = chr(0x202E)
_PAYLOAD = f"{_ESC}[2J{_RLO}[conceal]"


def _poisoned_report() -> DiffReport:
    return DiffReport(
        baseline_artifact="old.json",
        updated_artifact="new.json",
        baseline_version="1.0",
        updated_version="2.0",
        summary=DiffSummary(
            total_components_baseline=2,
            total_components_updated=2,
            added_count=1,
            removed_count=1,
            updated_count=1,
            new_vulnerabilities=1,
        ),
        added_components=[
            ComponentDiff(name=f"added{_PAYLOAD}", diff_type=DiffType.ADDED, new_version="1")
        ],
        removed_components=[
            ComponentDiff(name=f"removed{_PAYLOAD}", diff_type=DiffType.REMOVED, old_version="1")
        ],
        updated_components=[
            ComponentDiff(
                name=f"updated{_PAYLOAD}",
                diff_type=DiffType.UPDATED,
                old_version=f"1{_PAYLOAD}",
                new_version="2",
            )
        ],
        vulnerability_changes=[
            VulnerabilityDiff(
                cve_id=f"CVE-2024-0001{_PAYLOAD}",
                component_name=f"comp{_PAYLOAD}",
                diff_type=DiffType.ADDED,
                severity=f"HIGH{_PAYLOAD}",
            )
        ],
        risk_level=RiskLevel.HIGH,
        risk_rationale=f"rationale{_PAYLOAD}",
        recommendations=[f"recommendation{_PAYLOAD}"],
    )


def test_console_report_prints_artifact_values_as_text(capsys):
    _display_console_report(_poisoned_report(), verbose=True)

    out = capsys.readouterr().out
    assert _ESC not in out
    assert _RLO not in out
    for text in ("added", "removed", "updated", "CVE-2024-0001", "rationale", "recommendation"):
        assert f"{text}" in out
    assert out.count("[conceal]") >= 7
