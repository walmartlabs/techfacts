# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The example artifacts plain tf-init writes into .techfacts/templates/.

They show what an artifact holds, so each one must be an artifact in the
current format: the published schema accepts it, and the model keeps every
field it holds. The files tf-init wrote before 1.0 used a layout the model
drops, such as a "network" profile with ingress_rules.
"""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from pydantic import BaseModel

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.init import _create_templates, main
from techfacts.models import artifact as artifact_models
from techfacts.models.artifact import TechFactsArtifact, is_any_address
from techfacts.schema import SchemaValidator

_EXAMPLES = ["minimal-artifact.json", "full-example-artifact.json"]
_MISSING = object()


def _lost(written, loaded, path=""):
    """The paths of the values in written that loaded lacks or holds differently."""
    if isinstance(written, dict):
        if not isinstance(loaded, dict):
            return [path or "root"]
        return [
            lost
            for key, value in written.items()
            for lost in _lost(value, loaded.get(key, _MISSING), f"{path}.{key}")
        ]
    if isinstance(written, list) and written:
        if not isinstance(loaded, list) or len(loaded) != len(written):
            return [path]
        return [
            lost
            for index, value in enumerate(written)
            for lost in _lost(value, loaded[index], f"{path}[{index}]")
        ]
    return [] if written == loaded else [path]


@pytest.fixture(scope="module")
def examples(tmp_path_factory) -> dict[str, dict]:
    folder = tmp_path_factory.mktemp("templates")
    _create_templates(folder)
    return {name: json.loads((folder / name).read_text(encoding="utf-8")) for name in _EXAMPLES}


@pytest.mark.parametrize("name", _EXAMPLES)
def test_the_model_keeps_every_field_of_the_example(examples, name):
    written = examples[name]

    loaded = TechFactsArtifact.model_validate(written).model_dump(
        mode="json", by_alias=True, exclude_none=True
    )

    assert _lost(written, loaded) == []


@pytest.mark.parametrize("name", _EXAMPLES)
def test_the_published_schema_accepts_the_example(examples, name):
    SchemaValidator().validate(examples[name])


@pytest.mark.parametrize("name", _EXAMPLES)
def test_no_example_opens_an_inbound_port_to_any_address(examples, name):
    for component in examples[name]["components"]:
        connectivity = component["security_profiles"].get("connectivity", {})
        for rule in connectivity.get("network_requirements", []):
            if rule["direction"] in ("inbound", "both"):
                assert not is_any_address(rule.get("remote_endpoint")), rule


def test_each_example_deviation_quotes_its_control(examples):
    """A deviation names a control of a baseline the artifact lists, with that control's text."""
    registry = BaselineRegistry()
    full = examples["full-example-artifact.json"]
    deviations = [d for c in full["components"] for d in c.get("deviations", [])]

    assert deviations
    for deviation in deviations:
        baseline_id, control_id = deviation["id"].split("-", 1)
        assert baseline_id in full["meta"]["baseline_standards"]
        control = registry.get_baseline(baseline_id).get_control(control_id)
        assert deviation["requirement"] == control.description


_MODELS_WITH_EXAMPLES = sorted(
    (
        model
        for model in vars(artifact_models).values()
        if isinstance(model, type)
        and issubclass(model, BaseModel)
        and isinstance(model.model_config.get("json_schema_extra"), dict)
        and isinstance(model.model_config["json_schema_extra"].get("example"), dict)
    ),
    key=lambda model: model.__name__,
)


@pytest.mark.parametrize("model", _MODELS_WITH_EXAMPLES, ids=lambda model: model.__name__)
def test_each_model_schema_example_keeps_every_field(model):
    """The published schema shows these examples: each must use the layout the model reads."""
    example = model.model_config["json_schema_extra"]["example"]

    loaded = model.model_validate(example).model_dump(mode="json", by_alias=True, exclude_none=True)

    assert _lost(example, loaded) == []


def test_the_artifact_schema_has_an_example():
    assert TechFactsArtifact in _MODELS_WITH_EXAMPLES


class TestWorkspaceFolders:
    """.techfacts/templates/ holds the example artifacts: tf-init makes it only to write them."""

    @pytest.fixture(autouse=True)
    def _workspace(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)

    @pytest.mark.parametrize("arguments", [["--minimal"], ["--no-create-template"]])
    def test_no_example_artifacts_no_templates_folder(self, tmp_path, arguments):
        result = CliRunner().invoke(main, arguments, input="n\n")

        assert result.exit_code == 0, result.output
        assert not (tmp_path / ".techfacts" / "templates").exists()
        assert "templates" not in result.output

    def test_plain_tf_init_calls_them_example_artifacts(self, tmp_path):
        result = CliRunner().invoke(main, [], input="n\n")

        assert result.exit_code == 0, result.output
        assert sorted(p.name for p in (tmp_path / ".techfacts" / "templates").iterdir()) == sorted(
            _EXAMPLES
        )
        assert "Example artifacts:" in result.output
        assert "Customize templates" not in result.output
        assert "tf-init --minimal" in result.output  # Where the vendor template comes from


def test_a_second_plain_run_keeps_the_examples(tmp_path):
    first = tmp_path / "first"
    _create_templates(first)
    edited = first / "minimal-artifact.json"
    edited.write_text("{}\n", encoding="utf-8")

    _create_templates(first)

    assert edited.read_text(encoding="utf-8") == "{}\n"
    assert Path(first / "full-example-artifact.json").is_file()
