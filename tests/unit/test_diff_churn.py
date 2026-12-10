# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-diff reports the share of components that changed between two artifacts."""

import re

import pytest

from techfacts.analysis.sbom_diff import SBOMDiff
from techfacts.cli.diff import _display_console_report
from techfacts.models.artifact import Component, ComponentType, TechFactsArtifact
from techfacts.models.diff_report import DiffReport, DiffSummary, RiskLevel
from techfacts.version import SCHEMA_URL


def _artifact(*names: str) -> TechFactsArtifact:
    return TechFactsArtifact(
        schema_=SCHEMA_URL,
        product_identity={"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
        vendor_governance={"sdlc_attestation": True},
        components=[
            Component(
                name=name,
                type=ComponentType.APPLICATION,
                inheritance=["TF_CORE_V1"],
                security_profiles={},
            )
            for name in names
        ],
        meta={"assurance_level": "SELF_ATTESTED", "baseline_standards": ["TF_CORE_V1"]},
    )


def _percent(rationale: str) -> int:
    match = re.search(r"(\d+)% of components", rationale)
    assert match, rationale
    return int(match.group(1))


def test_two_different_single_component_artifacts_change_every_component():
    report = SBOMDiff().compare_artifacts(_artifact("app-1.0"), _artifact("other-1.0"))

    assert report.risk_level == RiskLevel.HIGH
    assert _percent(report.risk_rationale) == 100


@pytest.mark.parametrize(
    ("baseline", "updated", "percent"),
    [
        # Two removed and two added out of the six components in either version
        (["a", "b", "c", "d"], ["a", "b", "e", "f"], 66),
        # Three added to ten: three of the thirteen components changed
        ([f"c{i}" for i in range(10)], [f"c{i}" for i in range(13)], 23),
        # Two added to ten: two of the twelve
        ([f"c{i}" for i in range(10)], [f"c{i}" for i in range(12)], 16),
    ],
)
def test_the_share_counts_each_component_in_either_version_once(baseline, updated, percent):
    report = SBOMDiff().compare_artifacts(_artifact(*baseline), _artifact(*updated))

    assert _percent(report.risk_rationale) == percent


def test_the_component_total_shows_a_drop_as_a_negative_change(capsys):
    report = DiffReport(
        baseline_artifact="old.json",
        updated_artifact="new.json",
        baseline_version="1.0",
        updated_version="2.0",
        summary=DiffSummary(
            total_components_baseline=3, total_components_updated=2, removed_count=1
        ),
        risk_level=RiskLevel.MEDIUM,
        risk_rationale="One component removed",
    )

    _display_console_report(report, verbose=False)

    row = next(line for line in capsys.readouterr().out.splitlines() if "Total Components" in line)
    cells = [cell.strip() for cell in re.split(r"[│┃|]", row) if cell.strip()]
    assert cells == ["Total Components", "3", "2", "-1"]
