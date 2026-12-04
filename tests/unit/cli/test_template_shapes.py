# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-generate rejects or ignores template sections that hold the wrong type of value."""

import json
import warnings
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate, load_vendor_template
from techfacts.cli.workflows.artifact_builder import apply_disclosures_to_results
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.exceptions import TemplateError
from techfacts.validation.engine import CheckResult, ControlCheckResult

_SBOM = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
)
_IDENTITY = {
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "vendor_governance": {"sdlc_attestation": True},
}


def _write(tmp_path, template):
    path = tmp_path / "template.json"
    path.write_text(json.dumps(template), encoding="utf-8")
    return path


@pytest.mark.parametrize("value", [None, "n/a", ["Acme"]], ids=["null", "text", "list"])
@pytest.mark.parametrize("section", ["product_identity", "vendor_governance"])
def test_required_section_that_is_not_an_object_is_rejected(tmp_path, section, value):
    """tf-generate used to fail later with a TypeError."""
    path = _write(tmp_path, {**_IDENTITY, section: value})
    with pytest.raises(TemplateError, match=f"must be objects of fields: {section}$"):
        load_vendor_template(str(path))


@pytest.mark.parametrize(
    "template", [["product_identity", "vendor_governance"], "product_identity vendor_governance"]
)
def test_template_that_is_not_an_object_is_rejected(tmp_path, template):
    with pytest.raises(TemplateError, match="must be a JSON object"):
        load_vendor_template(str(_write(tmp_path, template)))


def test_template_error_is_still_a_value_error(tmp_path):
    """Callers that caught ValueError before TemplateError existed still catch it."""
    with pytest.raises(ValueError, match="missing required fields: vendor_governance"):
        load_vendor_template(str(_write(tmp_path, {"product_identity": {}})))


def test_template_with_object_sections_loads(tmp_path):
    assert load_vendor_template(str(_write(tmp_path, _IDENTITY))) == _IDENTITY


def test_tf_generate_reports_a_template_error_without_a_traceback(tmp_path):
    path = _write(tmp_path, {**_IDENTITY, "product_identity": "n/a"})

    result = CliRunner().invoke(
        generate, ["--input", str(path), "--sbom", str(_SBOM), "--no-interactive", "--no-sign"]
    )

    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    output = " ".join(result.output.split())
    assert "Error: Vendor template sections must be objects of fields: product_identity" in output
    assert "Unexpected error" not in output


@pytest.mark.parametrize("value", ["n/a", {"field": "mfa_supported"}], ids=["text", "object"])
def test_disclosures_that_are_not_a_list_are_ignored(value):
    """A text value used to crash Step 3b with "string indices must be integers"."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        artifact, _ = generate_artifact(
            vendor_template={**_IDENTITY, "disclosures": value},
            bom_files=(),
            sbom=str(_SBOM),
            vex=None,
            baselines=("tf_core_v1",),
            interactive=False,
            sbom_summary=False,
        )
    assert artifact.components


def test_disclosure_row_without_a_field_matches_no_control():
    failed = ControlCheckResult(control_id="TF-IAM-002", status=CheckResult.FAIL, message="m")

    results = apply_disclosures_to_results([failed], [{"reason": "Planned for 2.0"}])

    assert results == [failed]
