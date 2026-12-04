# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Generation and every output read only names the artifact schema defines.

The label, executive dashboard, decision gate, network rules, CycloneDX
attestation, CLI summary and tf-diff read the artifact models. The badge and
summary card read the artifact JSON. A read of a name the schema lacks finds
nothing, and the output drops the vendor's answer or shows a default in its
place. This test generates an artifact from each example template, runs every
output on it, and fails on any such read.

Model reads: pydantic calls ``__getattr__`` only when normal attribute lookup
fails, so a recording ``__getattr__`` on each artifact model sees exactly the
reads of names the model does not define.

JSON reads: the badge and summary card get the artifact JSON wrapped in dicts
that record each key read, and the test checks each key against the artifact
JSON Schema at the path where the code read it.
"""

import contextlib
import inspect
import io
import json
import sys
import types
import warnings
from collections import defaultdict
from pathlib import Path

import pytest
from pydantic import BaseModel

import techfacts.models.artifact as artifact_models
from techfacts.analysis.sbom_diff import SBOMDiff
from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.commands.generate_cmd import (
    display_summary,
    extract_bom_paths_from_template,
    load_vendor_template,
)
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.exporters import badge as badge_module
from techfacts.exporters import summary_card as summary_card_module
from techfacts.exporters.badge import BadgeGenerator
from techfacts.exporters.cyclonedx_exporter import CycloneDXExporter
from techfacts.exporters.summary_card import SummaryCardGenerator
from techfacts.models.artifact import TechFactsArtifact
from techfacts.reporting.decision_gate import extract_decision_gate
from techfacts.reporting.label_generator import generate_executive_dashboard, generate_html_label
from techfacts.reporting.network_export import extract_network_rules

_TEMPLATES_DIR = Path(__file__).resolve().parents[2] / "examples" / "templates"
# minimal-template.md holds TODO placeholders, not product answers
_TEMPLATES = sorted(
    path
    for path in _TEMPLATES_DIR.iterdir()
    if path.suffix in (".json", ".md") and path.name != "minimal-template.md"
)

_MODELS = [
    cls
    for _, cls in inspect.getmembers(artifact_models, inspect.isclass)
    if issubclass(cls, BaseModel) and cls.__module__ == artifact_models.__name__
]

_SCHEMA = TechFactsArtifact.model_json_schema(by_alias=True, mode="serialization")


def _caller(depth: int) -> str:
    frame = sys._getframe(depth + 1)
    return f"{Path(frame.f_code.co_filename).name}:{frame.f_lineno}"


def _record_model_reads(monkeypatch) -> dict:
    """Record each read of a name an artifact model does not define."""
    reads: dict[tuple[str, str], set[str]] = defaultdict(set)
    for cls in _MODELS:
        original = cls.__dict__.get("__getattr__", BaseModel.__getattr__)

        def recording_getattr(self, name, _original=original):
            if not name.startswith("_"):
                reads[(type(self).__name__, name)].add(_caller(1))
            return _original(self, name)

        monkeypatch.setattr(cls, "__getattr__", recording_getattr)
    return reads


class _RecordingDict(dict):
    """A dict of the artifact JSON that records each key read at its JSON path."""

    def __init__(self, data, path, reads):
        super().__init__(data)
        self._path = path
        self._reads = reads

    def _note(self, key):
        self._reads[(self._path, key)].add(_caller(2))

    def get(self, key, default=None):
        self._note(key)
        return super().get(key, default)

    def __getitem__(self, key):
        self._note(key)
        return super().__getitem__(key)

    def __contains__(self, key):
        self._note(key)
        return super().__contains__(key)


def _wrap(value, path, reads):
    if isinstance(value, dict):
        return _RecordingDict(
            {key: _wrap(item, (*path, key), reads) for key, item in value.items()}, path, reads
        )
    if isinstance(value, list):
        return [_wrap(item, (*path, "[]"), reads) for item in value]
    return value


def _record_json_reads(monkeypatch) -> dict:
    """Hand the badge and summary card recording dicts when they load the artifact."""
    reads: dict[tuple[tuple[str, ...], str], set[str]] = defaultdict(set)
    recording_json = types.SimpleNamespace(
        **{name: getattr(json, name) for name in dir(json) if not name.startswith("_")}
    )
    recording_json.load = lambda file: _wrap(json.load(file), (), reads)
    for module in (badge_module, summary_card_module):
        monkeypatch.setattr(module, "json", recording_json)
    return reads


def _expand(node: dict) -> list[dict]:
    """The concrete schemas a node stands for: follows $ref, anyOf, oneOf and allOf."""
    if "$ref" in node:
        return _expand(_SCHEMA["$defs"][node["$ref"].rsplit("/", 1)[-1]])
    branches = [sub for key in ("anyOf", "oneOf", "allOf") for sub in node.get(key, [])]
    if branches:
        return [concrete for sub in branches for concrete in _expand(sub)]
    return [node]


def _is_open(node: dict) -> bool:
    """Any value fits here: the schema is Any, or a dict that takes any value."""
    if not node:
        return True
    return (
        node.get("type") == "object"
        and "properties" not in node
        and node.get("additionalProperties", True) in (True, {})
    )


def _child(node: dict, segment: str) -> dict | None:
    if segment == "[]":
        return node.get("items", {}) if node.get("type") == "array" else None
    if segment in node.get("properties", {}):
        return node["properties"][segment]
    additional = node.get("additionalProperties")
    if additional is True:
        return {}
    return additional if isinstance(additional, dict) else None


def _schema_allows(path: tuple[str, ...], key: str) -> bool:
    """Whether the artifact JSON Schema allows ``key`` in the object at ``path``."""
    nodes = [_SCHEMA]
    for segment in (*path, key):
        nodes = [concrete for node in nodes for concrete in _expand(node)]
        if any(_is_open(node) for node in nodes):
            return True
        nodes = [child for node in nodes if (child := _child(node, segment)) is not None]
        if not nodes:
            return False
    return True


def _generate(template_path: Path):
    with contextlib.redirect_stdout(io.StringIO()), warnings.catch_warnings():
        warnings.simplefilter("ignore")
        template = load_vendor_template(str(template_path))
        references = extract_bom_paths_from_template(template, str(template_path))
        registry = BaselineRegistry(BaselineRegistry.get_bundled_registry_path())
        baselines = tuple(
            baseline_id
            for baseline_id in registry.list_baselines()
            if "DEPRECATED" not in baseline_id and "DISABLED" not in baseline_id
        )
        return generate_artifact(
            vendor_template=template,
            bom_files=tuple(references["bom_files"]),
            sbom=references["sbom"],
            vex=references["vex"],
            baselines=baselines,
            interactive=False,
        )


def _run_outputs(artifact, results, out: Path) -> None:
    """Run every output tf-generate, tf-export and tf-diff produce."""
    artifact_path = out / "artifact.json"
    artifact_path.write_text(
        json.dumps(artifact.model_dump(mode="json", by_alias=True, exclude_none=True)),
        encoding="utf-8",
    )
    product = f"{artifact.product_identity.vendor} {artifact.product_identity.product_name}"

    with contextlib.redirect_stdout(io.StringIO()), warnings.catch_warnings():
        warnings.simplefilter("ignore")
        generate_html_label(artifact, results, str(out / "label.html"))
        generate_executive_dashboard(artifact, results, str(out / "dashboard.html"))
        display_summary(artifact, results, str(artifact_path))
        CycloneDXExporter().export_attestation(
            artifact=artifact,
            baseline_results={baseline_id: data["result"] for baseline_id, data in results.items()},
            output_format="json",
        )
        SBOMDiff().compare_artifacts(artifact, artifact)
        for component in artifact.components:
            extract_decision_gate(artifact, component)
            connectivity = component.security_profiles.connectivity
            extract_network_rules(
                connectivity.network_requirements if connectivity else [], product
            )

        SummaryCardGenerator(artifact_path).generate_html_card()
        badge = BadgeGenerator(artifact_path)
        badge.generate_compliance_badge()
        for baseline_id in artifact.meta.baseline_standards:
            badge.generate_compliance_badge(baseline_id=baseline_id)
        badge.generate_vulnerability_badge()
        badge.generate_certificate_badge()


@pytest.mark.parametrize("template_path", _TEMPLATES, ids=lambda path: path.name)
def test_generation_and_outputs_read_only_schema_names(template_path, tmp_path, monkeypatch):
    model_reads = _record_model_reads(monkeypatch)
    json_reads = _record_json_reads(monkeypatch)

    artifact, results = _generate(template_path)
    _run_outputs(artifact, results, tmp_path)

    unknown = [
        f"{model}.{name} <- {', '.join(sorted(where))}"
        for (model, name), where in sorted(model_reads.items())
    ] + [
        f"${''.join('[]' if part == '[]' else f'.{part}' for part in path)} . {key}"
        f" <- {', '.join(sorted(where))}"
        for (path, key), where in sorted(json_reads.items())
        if not _schema_allows(path, key)
    ]
    assert not unknown, "Reads of names the artifact schema lacks:\n" + "\n".join(unknown)


def test_the_schema_check_rejects_an_unknown_key():
    """The JSON check fails a key the schema lacks and passes one it defines."""
    path = ("components", "[]", "security_profiles", "observability", "vulnerability_summary")

    assert _schema_allows(path, "critical_count")
    assert not _schema_allows(path, "critical")
    assert not _schema_allows(("components", "[]"), "vulnerabilities")
    # sbom_data is a free-form dict, so any key below it is allowed
    assert _schema_allows(
        ("components", "[]", "security_profiles", "lifecycle", "sbom_data", "components", "[]"),
        "name",
    )
