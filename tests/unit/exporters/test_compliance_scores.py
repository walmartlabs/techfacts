# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Badge and summary card compliance scores come from components[].baseline_compliance."""

import json

import pytest

from techfacts.exporters.badge import BadgeGenerator
from techfacts.exporters.summary_card import SummaryCardGenerator

_COMPONENT = {
    "name": "Gateway OS",
    "type": "OPERATING_SYSTEM",
    "inheritance": ["TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"],
    "baseline_compliance": {"TF_CORE_V1": 80.0, "TF_CRYPTO_ASSURANCE_V1": 60.0},
    # A deviation against TF-CORE controls; scores must not be re-derived from it
    "deviations": [{"control_id": "TF-CORE-003"}],
}


@pytest.fixture
def artifact_path(tmp_path):
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps({"components": [_COMPONENT]}), encoding="utf-8")
    return path


@pytest.fixture
def unscored_artifact_path(tmp_path):
    component = {key: value for key, value in _COMPONENT.items() if key != "baseline_compliance"}
    path = tmp_path / "unscored.json"
    path.write_text(json.dumps({"components": [component]}), encoding="utf-8")
    return path


def test_badge_overall_score_averages_baseline_compliance(artifact_path):
    assert BadgeGenerator(artifact_path)._get_overall_compliance_score() == pytest.approx(70.0)


def test_badge_baseline_score_reads_that_baseline(artifact_path):
    badge = BadgeGenerator(artifact_path)
    assert badge._get_baseline_compliance_score("TF_CORE_V1") == pytest.approx(80.0)
    assert badge._get_baseline_compliance_score("TF_CRYPTO_ASSURANCE_V1") == pytest.approx(60.0)


def test_badge_reports_zero_without_scores(unscored_artifact_path):
    badge = BadgeGenerator(unscored_artifact_path)
    assert badge._get_overall_compliance_score() == 0.0
    assert badge._get_baseline_compliance_score("TF_CORE_V1") == 0.0


def test_summary_card_reports_zero_without_scores(unscored_artifact_path):
    card = SummaryCardGenerator(unscored_artifact_path)
    assert card._calculate_compliance_score() == 0.0
