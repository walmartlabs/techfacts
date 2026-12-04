# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""A checker that raises (ERROR) must leave a deviation, not an implied pass.

Silence is compliance: a control without a deviation reads as passed. The
engine records a checker exception as CheckResult.ERROR, so an ERROR needs a
deviation, and the label must count it against the product. Exception text
can hold local paths, so the artifact and the label name the exception type
only.
"""

import contextlib
import io
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.workflows.generate import collect_deviations, generate_artifact
from techfacts.models.artifact import DeviationStatus, RiskLevel
from techfacts.reporting.label_generator import (
    _build_detailed_findings,
    _build_validation_results_rows,
    generate_executive_dashboard,
)
from techfacts.validation import SystemInventory
from techfacts.validation.checkers.crypto_assurance import CertificateExpirationChecker
from techfacts.validation.engine import (
    CheckResult,
    ControlChecker,
    ValidationEngine,
)
from techfacts.validation.interactive import InteractiveDeviationCollector

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SECRET = "/Users/vendor-build/secret/cbom.json"
_SUMMARY = (
    "The automated check did not run (FileNotFoundError), so compliance with this "
    "control is unverified. Review required."
)


class _Raises(ControlChecker):
    def check(self, inventory):
        raise FileNotFoundError(f"No such file: {_SECRET}")


@pytest.fixture()
def core_result():
    """TF_CORE_V1 with a checker for TF-CORE-007 that raises (other controls are MANUAL)."""
    baseline = BaselineRegistry().get_baseline("TF_CORE_V1")
    engine = ValidationEngine(baseline)
    engine.register_checker("TF-CORE-007", _Raises(baseline.get_control("TF-CORE-007")))
    inventory = SystemInventory(sbom_ref="s.json", sbom_format="cyclonedx", bom_types=["SBOM"])
    return engine.validate(inventory)


def _error(result):
    return next(r for r in result.check_results if r.control_id == "TF-CORE-007")


def test_error_needs_a_deviation(core_result):
    error = _error(core_result)

    assert error.status == CheckResult.ERROR
    assert error.requires_deviation
    assert error in core_result.get_deviations()


def test_error_summary_names_the_type_not_the_text(core_result):
    assert _error(core_result).error_summary == _SUMMARY


def test_non_interactive_deviation_for_an_error(core_result):
    baseline = BaselineRegistry().get_baseline("TF_CORE_V1")
    with contextlib.redirect_stdout(io.StringIO()):
        deviations = {d.id: d for d in collect_deviations(core_result, baseline, False)}

    deviation = deviations["TF-CORE-007"]
    assert deviation.status == DeviationStatus.UNVERIFIED
    assert deviation.risk_level == RiskLevel.UNASSESSED
    assert deviation.justification == _SUMMARY
    assert _SECRET not in deviation.model_dump_json()


def test_interactive_default_deviation_for_an_error(core_result):
    deviation = InteractiveDeviationCollector(core_result)._create_default_deviation(
        _error(core_result)
    )

    assert deviation.status == DeviationStatus.UNVERIFIED
    assert deviation.risk_level == RiskLevel.UNASSESSED
    assert deviation.justification == _SUMMARY
    assert _SECRET not in deviation.model_dump_json()


@patch("techfacts.validation.interactive.console")
@patch("techfacts.validation.interactive.Prompt.ask")
@patch("techfacts.validation.interactive.Confirm.ask")
def test_interactive_prompt_for_an_error(mock_confirm, mock_prompt, _console, core_result):
    mock_confirm.return_value = True
    mock_prompt.side_effect = ["1", "Verified by hand against the device configuration", ""]

    deviation = InteractiveDeviationCollector(core_result)._prompt_for_deviation(
        _error(core_result)
    )

    assert deviation.status == DeviationStatus.UNVERIFIED
    # The reviewer chose option 1
    assert deviation.risk_level == RiskLevel.INFO
    assert _SECRET not in deviation.model_dump_json()


def test_label_findings_show_an_error_as_failed(core_result):
    html = _build_detailed_findings({"TF_CORE_V1": {"result": core_result}}, None)

    assert 'class="finding fail"' in html
    assert "TF-CORE-007" in html
    assert _SUMMARY in html
    assert _SECRET not in html


def test_label_results_count_an_error_as_failed(core_result):
    html = _build_validation_results_rows({"TF_CORE_V1": {"result": core_result}})

    assert "1 failed" in html
    assert _SUMMARY in html
    assert _SECRET not in html


def test_artifact_and_executive_view_from_a_check_that_raises(tmp_path):
    """TF-CRYPTO-003 raises: the artifact lists it and the executive view is not low risk."""
    template = json.loads(
        (_REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json").read_text()
    )
    # The executive view needs a VEX: without one it fails on vulnerability_summary None
    boms = tuple(
        str(_REPO_ROOT / "examples" / "bom" / f"acme-edgeguard-x9-{kind}.json")
        for kind in ("cbom", "vex")
    )

    def _raise(self, inventory):
        raise FileNotFoundError(f"No such file: {_SECRET}")

    with (
        patch.object(CertificateExpirationChecker, "check", _raise),
        contextlib.redirect_stdout(io.StringIO()),
    ):
        artifact, baseline_results = generate_artifact(
            vendor_template=template,
            bom_files=boms,
            sbom=None,
            vex=None,
            baselines=("TF_CRYPTO_ASSURANCE_V1",),
            interactive=False,
            sbom_summary=False,
        )

    result = baseline_results["TF_CRYPTO_ASSURANCE_V1"]["result"]
    assert (result.errors, result.failed) == (1, 0)
    deviations = {d.id: d for d in artifact.components[0].deviations}
    assert deviations["TF_CRYPTO_ASSURANCE_V1-TF-CRYPTO-003"].justification == _SUMMARY
    assert _SECRET not in artifact.model_dump_json()

    html = generate_executive_dashboard(
        artifact, baseline_results, str(tmp_path / "exec.html")
    ).read_text()
    assert ">LOW RISK</span> profile" not in html
    assert _SECRET not in html
