# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""BOM breakdown section of the HTML label.

The breakdown must come from BOM content, not from file names. A caller that
holds uploaded BOMs under arbitrary names (the wizard) has to get the same
label as the CLI, which reads files named <product>-<type>.json.
"""

import contextlib
import io
import json
import logging
import shutil
from pathlib import Path

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.reporting.bom_breakdown import (
    _build_bom_breakdown_section,
    build_bom_breakdown_from_documents,
    load_bom_documents,
)
from techfacts.reporting.label_generator import generate_html_label

_REPO_ROOT = Path(__file__).resolve().parents[3]
_BOM_DIR = _REPO_ROOT / "examples" / "bom"
_TEMPLATE = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"
_PREFIX = "acme-edgeguard-x9"
_PANEL_TITLES = {
    "sbom": "Software Bill of Materials (SBOM)",
    "vex": "Vulnerability Exploitability eXchange (VEX)",
    "cbom": "Cryptographic Bill of Materials (CBOM)",
    "hbom": "Hardware Bill of Materials (HBOM)",
    "mbom": "Manufacturing Bill of Materials (MBOM)",
    "obom": "Operations Bill of Materials (OBOM)",
    "saasbom": "Software-as-a-Service BOM (SaaSBOM)",
}


def _edgeguard_bom(bom_type: str) -> Path:
    return _BOM_DIR / f"{_PREFIX}-{bom_type}.json"


@pytest.fixture()
def generic_named_boms(tmp_path) -> list[Path]:
    """The seven EdgeGuard BOMs copied under names that reveal nothing about their type."""
    paths = []
    for index, bom_type in enumerate(reversed(list(_PANEL_TITLES))):
        target = tmp_path / f"upload-{index}.json"
        shutil.copyfile(_edgeguard_bom(bom_type), target)
        paths.append(target)
    return paths


@pytest.fixture(scope="module")
def edgeguard_artifact():
    """Artifact and baseline results built from the full-coverage template and its seven BOMs."""
    template = json.loads(_TEMPLATE.read_text(encoding="utf-8"))
    bom_paths = tuple(str(_edgeguard_bom(bom_type)) for bom_type in _PANEL_TITLES)
    baselines = tuple(
        b
        for b in BaselineRegistry().list_baselines()
        if "DEPRECATED" not in b and "DISABLED" not in b
    )
    with contextlib.redirect_stdout(io.StringIO()):
        return generate_artifact(
            vendor_template=template,
            bom_files=bom_paths,
            sbom=None,
            vex=None,
            baselines=baselines,
            interactive=False,
            sbom_summary=False,
        )


class TestLoadBomDocuments:
    def test_keys_each_file_by_the_type_its_content_shows(self, generic_named_boms):
        documents = load_bom_documents(generic_named_boms)

        assert set(documents) == set(_PANEL_TITLES)
        for bom_type in _PANEL_TITLES:
            expected = json.loads(_edgeguard_bom(bom_type).read_text(encoding="utf-8"))
            assert documents[bom_type] == expected

    def test_keeps_the_first_file_when_a_type_repeats(self, tmp_path, caplog):
        first = tmp_path / "first.json"
        second = tmp_path / "second.json"
        shutil.copyfile(_edgeguard_bom("sbom"), first)
        shutil.copyfile(_BOM_DIR / "moxa-thingspro-gateway-sbom.json", second)

        with caplog.at_level(logging.WARNING):
            documents = load_bom_documents([first, second])

        assert set(documents) == {"sbom"}
        assert documents["sbom"] == json.loads(first.read_text(encoding="utf-8"))
        assert "second.json" in caplog.text

    def test_skips_files_it_cannot_classify_or_read(self, tmp_path, caplog):
        good = tmp_path / "good.json"
        unknown = tmp_path / "unknown.json"
        broken = tmp_path / "broken.json"
        shutil.copyfile(_edgeguard_bom("sbom"), good)
        unknown.write_text('{"hello": "world"}', encoding="utf-8")
        broken.write_text("{not json", encoding="utf-8")

        with caplog.at_level(logging.WARNING):
            documents = load_bom_documents([good, unknown, broken])

        assert set(documents) == {"sbom"}
        assert "unknown.json" in caplog.text
        assert "broken.json" in caplog.text


class TestBreakdownFromDocuments:
    @pytest.mark.parametrize(("bom_type", "title"), list(_PANEL_TITLES.items()))
    def test_renders_a_panel_for_each_type(self, generic_named_boms, bom_type, title):
        section = build_bom_breakdown_from_documents(load_bom_documents(generic_named_boms))

        assert title in section, f"no panel for {bom_type}"

    def test_matches_the_section_the_cli_builds_from_file_names(self, generic_named_boms):
        from_documents = build_bom_breakdown_from_documents(load_bom_documents(generic_named_boms))

        assert from_documents == _build_bom_breakdown_section(_BOM_DIR, _PREFIX)

    def test_escapes_values_taken_from_the_bom(self):
        documents = {
            "sbom": {
                "components": [
                    {
                        "name": "<img src=x onerror=alert(1)>",
                        "version": "1.0",
                        "type": "library",
                        "publisher": "Fish & Chips <Ltd>",
                        "licenses": [],
                    }
                ]
            }
        }

        section = build_bom_breakdown_from_documents(documents)

        assert "<img src=x" not in section
        assert "&lt;img src=x onerror=alert(1)&gt;" in section
        assert "Fish &amp; Chips &lt;Ltd&gt;" in section


class TestLabelBreakdown:
    def test_label_expands_every_bom_given_as_documents(
        self, tmp_path, edgeguard_artifact, generic_named_boms
    ):
        artifact, baseline_results = edgeguard_artifact
        output = tmp_path / "label.html"

        generate_html_label(
            artifact,
            baseline_results,
            str(output),
            bom_documents=load_bom_documents(generic_named_boms),
        )

        label = output.read_text(encoding="utf-8")
        for title in _PANEL_TITLES.values():
            assert title in label

    def test_label_without_bom_data_has_no_breakdown(self, tmp_path, edgeguard_artifact):
        artifact, baseline_results = edgeguard_artifact
        output = tmp_path / "label.html"

        generate_html_label(artifact, baseline_results, str(output))

        assert "\N{PACKAGE} Complete BOM Breakdown" not in output.read_text(encoding="utf-8")
