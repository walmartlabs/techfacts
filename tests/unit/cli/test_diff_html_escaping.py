# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The tf-diff HTML report and the SVG badge escape the values they print.

Component names, versions, CVE ids and the artifact names in a diff come
from the two artifacts being compared, so a hostile artifact must not be
able to put markup into the report.
"""

from techfacts.cli.diff import _generate_html_report
from techfacts.exporters.badge import BadgeGenerator
from techfacts.models.diff_report import (
    ComponentDiff,
    DiffReport,
    DiffSummary,
    DiffType,
    RiskLevel,
    VulnerabilityDiff,
)

PAYLOAD = "<script>alert(1)</script><img src=x onerror=alert(2)>"


def _poisoned_report() -> DiffReport:
    return DiffReport(
        baseline_artifact=f"old{PAYLOAD}.json",
        updated_artifact=f"new{PAYLOAD}.json",
        baseline_version=f"1.0{PAYLOAD}",
        updated_version=f"2.0{PAYLOAD}",
        summary=DiffSummary(
            total_components_baseline=2,
            total_components_updated=2,
            added_count=1,
            removed_count=1,
            updated_count=1,
            new_vulnerabilities=1,
        ),
        added_components=[
            ComponentDiff(
                name=f"added{PAYLOAD}", diff_type=DiffType.ADDED, new_version=f"1{PAYLOAD}"
            )
        ],
        removed_components=[
            ComponentDiff(
                name=f"removed{PAYLOAD}", diff_type=DiffType.REMOVED, old_version=f"1{PAYLOAD}"
            )
        ],
        updated_components=[
            ComponentDiff(
                name=f"updated{PAYLOAD}",
                diff_type=DiffType.UPDATED,
                old_version=f"1{PAYLOAD}",
                new_version=f"2{PAYLOAD}",
            )
        ],
        vulnerability_changes=[
            VulnerabilityDiff(
                cve_id=f"CVE-2024-0001{PAYLOAD}",
                component_name=f"comp{PAYLOAD}",
                diff_type=DiffType.ADDED,
                severity=f"HIGH{PAYLOAD}",
            )
        ],
        risk_level=RiskLevel.HIGH,
        risk_rationale=f"rationale{PAYLOAD}",
        recommendations=[f"recommendation{PAYLOAD}"],
    )


def test_diff_report_escapes_artifact_values():
    html = _generate_html_report(_poisoned_report())

    assert "<script>" not in html
    assert "<img" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    for text in ("added", "removed", "updated", "CVE-2024-0001", "comp", "rationale"):
        assert f"{text}&lt;script&gt;" in html
    assert "recommendation&lt;script&gt;" in html


def test_diff_report_keeps_its_own_markup():
    html = _generate_html_report(_poisoned_report())

    assert "<table>" in html
    assert "<li>recommendation&lt;script&gt;" in html
    assert "<code>CVE-2024-0001&lt;script&gt;" in html


def test_svg_badge_escapes_label_and_value():
    generator = BadgeGenerator.__new__(BadgeGenerator)

    svg = generator._create_svg_badge(f"TF{PAYLOAD}", f"95%{PAYLOAD}", "#44cc11")

    assert "<script>" not in svg
    assert "<img" not in svg
    assert "TF&lt;script&gt;" in svg
    assert "95%&lt;script&gt;" in svg
