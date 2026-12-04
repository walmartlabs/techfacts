# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The published artifact JSON Schema matches the model it comes from."""

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator

from techfacts.exceptions import SchemaError
from techfacts.models.artifact import TechFactsArtifact
from techfacts.schema import SchemaValidator, artifact_json_schema
from techfacts.schema.artifact_schema import PUBLISHED_PATH, main, render
from techfacts.version import FORMAT_VERSION, REPO_URL, SCHEMA_URL

ROOT = Path(__file__).resolve().parents[2]

_ARTIFACT = {
    "$schema": SCHEMA_URL,
    "meta": {"assurance_level": "SELF_ATTESTED", "baseline_standards": ["TF_CORE_V1"]},
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "vendor_governance": {"sdlc_attestation": True},
    "components": [
        {
            "name": "Gateway OS",
            "type": "OPERATING_SYSTEM",
            "inheritance": ["TF_CORE_V1"],
            "security_profiles": {},
        }
    ],
}


def test_published_schema_matches_the_model():
    published = ROOT / PUBLISHED_PATH

    assert published.read_text(encoding="utf-8") == render(), (
        f"{PUBLISHED_PATH} differs from TechFactsArtifact. Regenerate it with: "
        f"python -m techfacts.schema {PUBLISHED_PATH}"
    )


def test_schema_reference_matches_the_model():
    from techfacts.tools.generate_schema_docs import MARKDOWN_PATH, SchemaDocGenerator

    published = ROOT / MARKDOWN_PATH

    assert (
        published.read_text(encoding="utf-8") == SchemaDocGenerator().generate_markdown_schema()
    ), (
        f"{MARKDOWN_PATH} differs from the models. Regenerate it with: "
        "python -m techfacts.tools.generate_schema_docs --format markdown"
    )


def test_schema_reference_documents_every_schema_object():
    from techfacts.tools.generate_schema_docs import SchemaDocGenerator

    generator = SchemaDocGenerator()
    documented = {cls.__name__ for cls in (*generator.models, *generator.enums)}

    assert documented == {"TechFactsArtifact", *artifact_json_schema()["$defs"]}


def test_published_schema_sits_where_schema_url_points():
    assert PUBLISHED_PATH.as_posix() == f"docs/schemas/v{FORMAT_VERSION}/artifact.json"
    assert SCHEMA_URL == f"{REPO_URL}/blob/main/{PUBLISHED_PATH.as_posix()}"


def test_schema_is_a_draft_2020_12_schema_named_by_schema_url():
    schema = artifact_json_schema()

    Draft202012Validator.check_schema(schema)
    assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"
    assert schema["$id"] == SCHEMA_URL
    # The artifact files use the JSON names, not the Python field names
    assert "$schema" in schema["properties"] and "schema_" not in schema["properties"]


def test_main_writes_the_published_text(tmp_path):
    out = tmp_path / "artifact.json"

    assert main([str(out)]) == 0
    assert out.read_text(encoding="utf-8") == render()


def test_schema_accepts_an_artifact_the_model_accepts():
    TechFactsArtifact.model_validate(_ARTIFACT)

    SchemaValidator().validate(copy.deepcopy(_ARTIFACT))
    assert SchemaValidator.quick_validate(copy.deepcopy(_ARTIFACT))


@pytest.mark.parametrize(
    ("change", "path"),
    [
        (lambda a: a.pop("meta"), "root"),
        (lambda a: a["components"][0].update(inheritance="TF_CORE_V1"), "components.0.inheritance"),
        (lambda a: a["meta"].update(assurance_level="TRUST_ME"), "meta.assurance_level"),
    ],
    ids=["missing-meta", "inheritance-as-text", "unknown-assurance-level"],
)
def test_schema_rejects_what_the_model_rejects(change, path):
    artifact = copy.deepcopy(_ARTIFACT)
    change(artifact)

    with pytest.raises(ValueError):
        TechFactsArtifact.model_validate(artifact)
    with pytest.raises(SchemaError, match=rf"\[{path}\]"):
        SchemaValidator().validate(artifact)
    assert not SchemaValidator.quick_validate(artifact)


def test_validate_file_reports_bad_json(tmp_path):
    path = tmp_path / "artifact.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(SchemaError, match="Invalid JSON"):
        SchemaValidator().validate_file(path)

    path.write_text(json.dumps(_ARTIFACT), encoding="utf-8")
    SchemaValidator().validate_file(path)
