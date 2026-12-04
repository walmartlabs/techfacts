# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The checkers find a template's profiles where the artifact builder finds them.

A vendor template lists its security profiles under ``security_profiles``, or
at the top level when it has no such object (``template_profiles``). The
artifact holds the profiles from that one place. A checker that read a
profile from anywhere else would credit a claim the artifact leaves out.
"""

import contextlib
import copy
import io
import json
from pathlib import Path

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.commands.generate_cmd import extract_bom_paths_from_template
from techfacts.cli.workflows.generate import generate_artifact

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TEMPLATES = _REPO_ROOT / "examples" / "templates"
_GOLD = _TEMPLATES / "gold-standard-full-coverage.json"
_BASELINES = tuple(
    baseline_id
    for baseline_id in BaselineRegistry(
        BaselineRegistry.get_bundled_registry_path()
    ).list_baselines()
    if "DEPRECATED" not in baseline_id and "DISABLED" not in baseline_id
)
_PROFILES = (
    "connectivity",
    "security",
    "physical",
    "observability",
    "lifecycle",
    "cloud",
    "ai_transparency",
    "compliance",
    "network_infrastructure",
)


def _outcome(template: dict, template_path: Path) -> tuple[dict, dict]:
    """Return the check results and the artifact tf-generate builds from ``template``."""
    refs = extract_bom_paths_from_template(template, str(template_path))
    with contextlib.redirect_stdout(io.StringIO()):
        artifact, results = generate_artifact(
            vendor_template=template,
            bom_files=tuple(refs["bom_files"]),
            sbom=refs["sbom"],
            vex=refs["vex"],
            baselines=_BASELINES,
            interactive=False,
            sbom_summary=False,
        )
    checks = {
        baseline_id: [
            (r.control_id, r.status, r.message, r.details) for r in data["result"].check_results
        ]
        for baseline_id, data in results.items()
    }
    # Leave out the generation times and the random artifact ID
    exclude = {"meta": True, "iec62443_sl_capability": {"assessed_at": True}}
    return checks, artifact.model_dump(mode="json", exclude=exclude)


def _assert_same_outcome(actual: tuple[dict, dict], expected: tuple[dict, dict]) -> None:
    actual_checks, actual_artifact = actual
    expected_checks, expected_artifact = expected
    for baseline_id, checks in expected_checks.items():
        assert actual_checks[baseline_id] == checks, baseline_id
    assert actual_artifact == expected_artifact


def _top_level_layout(template: dict) -> dict:
    """Return ``template`` with its profiles moved out of security_profiles."""
    flat = {key: value for key, value in template.items() if key != "security_profiles"}
    flat.update(template["security_profiles"])
    return flat


def test_baselines_cover_every_template_checker():
    """The layout tests below run every baseline that reads the template."""
    assert {
        "TF_CORE_V1",
        "TF_IDENTITY_ACCESS_V1",
        "TF_IEC62443_SL_V1",
        "TF_LIFECYCLE_V1",
        "TF_NETWORK_INFRASTRUCTURE_V1",
        "TF_NETWORK_INTENT_V1",
    } <= set(_BASELINES)


@pytest.mark.parametrize("path", sorted(_TEMPLATES.glob("*.json")), ids=lambda path: path.name)
def test_top_level_layout_gives_the_same_checks_and_artifact(path, monkeypatch):
    monkeypatch.chdir(_REPO_ROOT)  # BOM paths must resolve inside the working directory
    template = json.loads(path.read_text())

    _assert_same_outcome(_outcome(_top_level_layout(template), path), _outcome(template, path))


@pytest.mark.parametrize("name", _PROFILES)
def test_nested_layout_ignores_a_top_level_profile(name, monkeypatch):
    """Moving a profile out of security_profiles has the effect of deleting it."""
    monkeypatch.chdir(_REPO_ROOT)
    deleted = json.loads(_GOLD.read_text())
    section = deleted["security_profiles"].pop(name)
    if name == "lifecycle":
        # bom_references only tell the loader where the BOMs are: keep them in
        # place so that both templates load the same BOMs
        deleted["security_profiles"]["lifecycle"] = {
            "bom_references": section.pop("bom_references")
        }
    moved = {**copy.deepcopy(deleted), name: section}

    _assert_same_outcome(_outcome(moved, _GOLD), _outcome(deleted, _GOLD))
