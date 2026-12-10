# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-generate reports template and BOM input problems in one line, without a traceback."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate
from techfacts.exceptions import BomError, TemplateError
from techfacts.models.artifact import ProductIdentity, product_display_name

_SBOM = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
)
_IDENTITY = {
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "vendor_governance": {"sdlc_attestation": True},
}


def _run(tmp_path, template, *args, name="template.json"):
    path = tmp_path / name
    path.write_text(template if isinstance(template, str) else json.dumps(template))
    output = tmp_path / "out.json"
    result = CliRunner().invoke(
        generate,
        ["--input", str(path), "--no-interactive", "--no-sign", "--output", str(output), *args],
    )
    return result, output


def _assert_one_line_error(result, *expected):
    assert result.exit_code == 1, result.output
    assert "Traceback" not in result.output
    assert "Unexpected error" not in result.output
    assert not isinstance(result.exception, Exception) or isinstance(
        result.exception, SystemExit
    ), result.exception
    output = " ".join(result.output.split())  # Rich wraps long lines
    for text in expected:
        assert text in output


def test_a_missing_bom_file_is_named(tmp_path):
    template = {
        **_IDENTITY,
        "lifecycle": {"bom_references": {"sbom": {"path": "boms/missing-sbom.json"}}},
    }

    result, output = _run(tmp_path, template)

    _assert_one_line_error(
        result,
        "BOM file not found: boms/missing-sbom.json",
        "No BOM file to read: the template's bom_references name boms/missing-sbom.json",
    )
    assert not output.exists()


def test_a_template_without_bom_references_says_how_to_add_them(tmp_path):
    result, _ = _run(tmp_path, _IDENTITY)

    _assert_one_line_error(result, "No BOM file to read: add bom_references")


def test_a_bad_vendor_governance_value_names_the_field(tmp_path):
    template = {**_IDENTITY, "vendor_governance": {"sdlc_attestation": "Yes or No"}}

    result, _ = _run(tmp_path, template, "--sbom", str(_SBOM))

    _assert_one_line_error(
        result,
        "Template section vendor_governance:",
        "sdlc_attestation: Input should be a valid boolean",
    )


def test_a_product_identity_without_a_version_names_the_field(tmp_path):
    template = {**_IDENTITY, "product_identity": {"vendor": "Acme", "product_name": "Gateway"}}

    result, _ = _run(tmp_path, template, "--sbom", str(_SBOM))

    _assert_one_line_error(result, "Template section product_identity:", "version: Field required")


@pytest.mark.parametrize(
    ("text", "name"), [("{not json", "template.json"), ("no sections here", "template.md")]
)
def test_a_template_that_cannot_be_parsed_is_one_error(tmp_path, text, name):
    result, _ = _run(tmp_path, text, "--sbom", str(_SBOM), name=name)

    _assert_one_line_error(result, f"Cannot read template {name}:")


@pytest.mark.parametrize(
    "content",
    [b'{"bomFormat": "CycloneDX", "components": [', b'{"bomFormat": "\xc3\x28"}', b"[]"],
    ids=["cut-short", "not-text", "not-an-object"],
)
def test_a_bom_file_that_is_not_a_json_object_is_named(tmp_path, content):
    """A hand-edited or half-downloaded BOM stops tf-generate with one line naming the file."""
    (tmp_path / "broken-sbom.json").write_bytes(content)
    template = {
        **_IDENTITY,
        "lifecycle": {"bom_references": {"sbom": {"path": "broken-sbom.json"}}},
    }

    result, output = _run(tmp_path, template, "--baseline", "TF_CORE_V1")

    _assert_one_line_error(result, "Error: Cannot read broken-sbom.json as a JSON object")
    assert not output.exists()


def test_the_input_errors_are_still_value_errors():
    """The wizard and other callers caught ValueError before these classes existed."""
    assert issubclass(BomError, ValueError)
    assert issubclass(TemplateError, ValueError)


@pytest.mark.parametrize(
    "template", [None, _IDENTITY], ids=["product-questions", "later-questions"]
)
def test_a_question_with_standard_input_closed_is_one_line(tmp_path, template):
    """tf-generate asks questions unless --no-interactive; a CI job has no one to answer them.

    Without a template it first asks for the product. With one, it asks
    about deviations and the component.
    """
    args = ["--sbom", str(_SBOM), "--baseline", "TF_CORE_V1", "--no-sign"]
    if template:
        path = tmp_path / "template.json"
        path.write_text(json.dumps(template))
        args += ["--input", str(path)]
    output = tmp_path / "out.json"

    result = CliRunner().invoke(generate, [*args, "--output", str(output)])

    _assert_one_line_error(
        result,
        "Error: tf-generate asked a question but standard input is closed.",
        "Run it with --no-interactive and --input <vendor template>.",
    )
    assert not output.exists()


def test_next_steps_after_no_sign_say_to_sign_first(tmp_path):
    result, output = _run(tmp_path, _IDENTITY, "--sbom", str(_SBOM))

    assert result.exit_code == 0, result.output
    assert output.exists()
    steps = result.output.split("Next Steps:")[1]
    assert "2. Sign it: tf-sign" in " ".join(steps.split())
    assert "3. Validate and check the signature" in steps


@pytest.mark.parametrize(
    ("version", "shown"),
    [
        ("2.9.4", "Acme Gateway v2.9.4"),
        ("V2.9.4", "Acme Gateway v2.9.4"),
        ("v1.0", "Acme Gateway v1.0"),
        ("Rev C", "Acme Gateway Rev C"),
        ("vision", "Acme Gateway vision"),
    ],
)
def test_the_product_name_shows_one_v_before_the_version(version, shown):
    assert product_display_name("Acme", "Gateway", version) == shown
    identity = ProductIdentity(vendor="Acme", product_name="Gateway", version=version)
    assert identity.display_name() == shown
