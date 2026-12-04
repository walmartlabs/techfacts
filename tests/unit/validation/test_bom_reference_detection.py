# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""BOM references come from BOM content, never from file names.

The connected wizard stores uploads under temp names, and vendors name their files
as they like. When the inventory picks sbom_ref, vex_ref and cbom_ref by file name,
the SBOM, VEX and crypto checks lose their data. The label then reports controls as
MANUAL or FAIL that the CLI passes for the same BOMs.
"""

import contextlib
import io
import json
import shutil
from pathlib import Path

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.validation.file_loaders import build_inventory_from_multiple_boms

_REPO_ROOT = Path(__file__).resolve().parents[3]
_BOM_DIR = _REPO_ROOT / "examples" / "bom"
_TEMPLATE = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"
_PREFIX = "acme-edgeguard-x9"
_TYPES = ("sbom", "vex", "cbom", "hbom", "mbom", "obom", "saasbom")

# Each scheme maps (index, BOM type) to the file name the BOM is stored under.
_NAMING = {
    "generic": lambda index, bom_type: f"upload-{index}.json",
    "temp-like": lambda index, bom_type: f"tmp{index:08x}.json",
    # Every file wears the name of the next type, so each name points at the wrong BOM.
    "misleading": lambda index, bom_type: f"{_PREFIX}-{_TYPES[(index + 1) % len(_TYPES)]}.json",
}


def _store_boms(directory: Path, naming) -> dict[str, Path]:
    """Copy the seven EdgeGuard BOMs into directory under names the scheme picks."""
    stored = {}
    for index, bom_type in enumerate(_TYPES):
        target = directory / naming(index, bom_type)
        shutil.copyfile(_BOM_DIR / f"{_PREFIX}-{bom_type}.json", target)
        stored[bom_type] = target
    return stored


def _control_statuses(bom_paths) -> dict[tuple[str, str], str]:
    """Run the full pipeline and return {(baseline, control): status}."""
    template = json.loads(_TEMPLATE.read_text(encoding="utf-8"))
    baselines = tuple(
        b
        for b in BaselineRegistry().list_baselines()
        if "DEPRECATED" not in b and "DISABLED" not in b
    )
    with contextlib.redirect_stdout(io.StringIO()):
        _, results = generate_artifact(
            vendor_template=template,
            bom_files=tuple(str(p) for p in bom_paths),
            sbom=None,
            vex=None,
            baselines=baselines,
            interactive=False,
            sbom_summary=False,
        )
    return {
        (baseline_id, check.control_id): check.status.value
        for baseline_id, data in results.items()
        for check in data["result"].check_results
    }


@pytest.fixture(scope="module")
def conventionally_named_statuses():
    return _control_statuses(_BOM_DIR / f"{_PREFIX}-{bom_type}.json" for bom_type in _TYPES)


@pytest.mark.parametrize("scheme", sorted(_NAMING))
def test_refs_follow_bom_content_not_file_names(tmp_path, scheme):
    stored = _store_boms(tmp_path, _NAMING[scheme])
    # Reverse order as well, since the position of a file in the list says nothing about its type.
    bom_files = [{"path": str(stored[bom_type]), "type": None} for bom_type in reversed(_TYPES)]

    inventory = build_inventory_from_multiple_boms(bom_files)

    assert inventory.sbom_ref == str(stored["sbom"])
    assert inventory.vex_ref == str(stored["vex"])
    assert inventory.cbom_ref == str(stored["cbom"])
    assert inventory.sbom_format == "cyclonedx"


@pytest.mark.parametrize("scheme", sorted(_NAMING))
def test_control_results_do_not_depend_on_file_names(
    tmp_path, scheme, conventionally_named_statuses
):
    stored = _store_boms(tmp_path, _NAMING[scheme])

    assert _control_statuses(stored.values()) == conventionally_named_statuses
