# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for executive dashboard generation."""

import contextlib
import io
import json
from collections import Counter
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.commands.generate_cmd import generate
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.reporting.label_generator import generate_executive_dashboard
from techfacts.validation.engine import CheckResult, ControlCheckResult, ValidationResult

_REPO_ROOT = Path(__file__).resolve().parents[3]

PASS, FAIL, MANUAL, ERROR = (
    CheckResult.PASS,
    CheckResult.FAIL,
    CheckResult.MANUAL,
    CheckResult.ERROR,
)


def _gold_standard(*bom_kinds: str):
    """Artifact and baseline results for the gold-standard template with the named BOMs."""
    template_path = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"
    boms = tuple(
        str(_REPO_ROOT / "examples" / "bom" / f"acme-edgeguard-x9-{kind}.json")
        for kind in bom_kinds
    )
    with contextlib.redirect_stdout(io.StringIO()):
        return generate_artifact(
            vendor_template=json.loads(template_path.read_text()),
            bom_files=boms,
            sbom=None,
            vex=None,
            baselines=("TF_CRYPTO_ASSURANCE_V1",),
            interactive=False,
            sbom_summary=False,
        )


def _results(baseline_id: str, *statuses: CheckResult) -> dict:
    """Baseline results for the first controls of a shipped baseline, in order."""
    baseline = BaselineRegistry(BaselineRegistry.get_bundled_registry_path()).get_baseline(
        baseline_id
    )
    control_ids = list(baseline.controls)
    assert len(statuses) <= len(control_ids)
    checks = [
        ControlCheckResult(control_id=control_id, status=status, message=f"{status.value} check")
        for control_id, status in zip(control_ids, statuses, strict=False)
    ]
    count = Counter(statuses)
    result = ValidationResult(
        baseline_id=baseline_id,
        target_info={},
        total_controls=len(checks),
        passed=count[PASS],
        failed=count[FAIL],
        manual=count[MANUAL],
        errors=count[ERROR],
        check_results=checks,
    )
    return {baseline_id: {"baseline": baseline, "result": result, "deviations": []}}


@pytest.fixture(scope="module")
def artifact():
    return _gold_standard("cbom")[0]


def _dashboard(artifact, results, tmp_path) -> str:
    return generate_executive_dashboard(artifact, results, str(tmp_path / "e.html")).read_text()


class TestVulnerabilityPosture:
    """The executive summary states the VEX count, or says the vendor supplied no VEX."""

    def test_without_a_vex_the_summary_makes_no_count(self, tmp_path):
        artifact, results = _gold_standard("cbom")

        html = generate_executive_dashboard(artifact, results, str(tmp_path / "e.html")).read_text()

        assert "The vendor supplied no VEX document" in html
        assert "known vulnerabilities were identified" not in html

    def test_with_a_vex_the_summary_counts_vulnerabilities(self, tmp_path):
        artifact, results = _gold_standard("cbom", "vex")
        observability = artifact.components[0].security_profiles.observability
        total = observability.vulnerability_summary.total_vulnerabilities

        html = generate_executive_dashboard(artifact, results, str(tmp_path / "e.html")).read_text()

        assert f"{total} known vulnerabilities were identified" in html


class TestRiskLevel:
    """The traffic light: LOW only when every control passed, HIGH for many failures."""

    def test_every_control_passing_is_low_risk(self, artifact, tmp_path):
        html = _dashboard(artifact, _results("TF_CORE_V1", PASS, PASS, PASS, PASS, PASS), tmp_path)

        assert "LOW RISK" in html

    def test_one_failure_in_five_is_medium_risk(self, artifact, tmp_path):
        html = _dashboard(artifact, _results("TF_CORE_V1", PASS, PASS, PASS, PASS, FAIL), tmp_path)

        assert "MEDIUM RISK" in html

    def test_four_failures_in_five_is_high_risk(self, artifact, tmp_path):
        html = _dashboard(artifact, _results("TF_CORE_V1", PASS, FAIL, FAIL, FAIL, FAIL), tmp_path)

        assert "HIGH RISK" in html

    def test_an_unverified_control_keeps_it_from_low_risk(self, artifact, tmp_path):
        html = _dashboard(
            artifact, _results("TF_CORE_V1", PASS, PASS, PASS, PASS, MANUAL), tmp_path
        )

        assert "MEDIUM RISK" in html
        assert "LOW RISK" not in html


class TestControlFailures:
    def test_failed_controls_are_listed_by_baseline_title(self, artifact, tmp_path):
        html = _dashboard(artifact, _results("TF_CORE_V1", PASS, FAIL), tmp_path)

        assert "TF-CORE-009" in html
        assert "Vulnerability Disclosure Policy" in html

    def test_an_error_is_listed_as_a_failure(self, artifact, tmp_path):
        """A checker that raised verified nothing; the dashboard must not imply a pass."""
        html = _dashboard(artifact, _results("TF_CORE_V1", PASS, ERROR), tmp_path)

        assert "TF-CORE-009" in html
        assert "LOW RISK" not in html

    def test_results_from_two_baselines_are_combined(self, artifact, tmp_path):
        lifecycle = _results("TF_LIFECYCLE_V1", FAIL)
        failed_id = lifecycle["TF_LIFECYCLE_V1"]["result"].check_results[0].control_id
        results = {**_results("TF_CORE_V1", PASS, PASS, PASS, PASS, PASS), **lifecycle}

        html = _dashboard(artifact, results, tmp_path)

        assert failed_id in html
        assert "LOW RISK" not in html


def test_product_identity_is_shown(artifact, tmp_path):
    html = _dashboard(artifact, _results("TF_CORE_V1", PASS), tmp_path)

    assert artifact.product_identity.vendor in html
    assert artifact.product_identity.product_name in html


def test_artifact_without_components_is_refused(artifact, tmp_path):
    empty = artifact.model_copy(update={"components": []})

    with pytest.raises(ValueError, match="at least one component"):
        generate_executive_dashboard(empty, _results("TF_CORE_V1", PASS), str(tmp_path / "e.html"))


def test_executive_view_flag_is_listed_in_help():
    result = CliRunner().invoke(generate, ["--help"])

    assert result.exit_code == 0
    assert "--executive-view" in result.output


def test_executive_view_writes_the_dashboard(tmp_path, monkeypatch):
    """tf-generate --export-label with --executive-view writes the one-page dashboard."""
    # The template references BOMs as ../bom/...; run from the repo root like the CI templates.
    monkeypatch.chdir(_REPO_ROOT)
    label = tmp_path / "label.html"

    result = CliRunner().invoke(
        generate,
        [
            "--input",
            str(_REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"),
            "--baseline",
            "TF_CORE_V1",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(tmp_path / "artifact.json"),
            "--export-label",
            str(label),
            "--executive-view",
        ],
    )

    assert result.exit_code == 0, result.output
    html = label.read_text(encoding="utf-8")
    assert "traffic-circle" in html
    assert any(level in html for level in ("LOW RISK", "MEDIUM RISK", "HIGH RISK"))
