# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""An inventory reads one BOM file of each type.

A second SBOM used to add its packages to the artifact while
lifecycle.bom_references.sbom named only the first file, so a buyer who
scanned the referenced SBOM never saw the second file's packages. The
inventory now refuses a second file of any BOM type and names the files.
"""

import contextlib
import io
from pathlib import Path

import pytest

from techfacts.cli.workflows.generate import generate_artifact
from techfacts.exceptions import BomError
from techfacts.validation.file_loaders import build_inventory_from_multiple_boms

_BOM_DIR = Path(__file__).resolve().parents[3] / "examples" / "bom"
_TYPES = ("sbom", "vex", "cbom", "hbom", "mbom", "obom", "saasbom")
_LABELS = {
    "sbom": "SBOM",
    "vex": "VEX",
    "cbom": "CBOM",
    "hbom": "HBOM",
    "mbom": "MBOM",
    "obom": "OBOM",
    "saasbom": "SaaSBOM",
}


def _bom(product: str, bom_type: str) -> Path:
    return _BOM_DIR / f"{product}-{bom_type}.json"


def _files(*paths: Path) -> list[dict[str, str | None]]:
    return [{"path": str(path), "type": None} for path in paths]


def test_two_sboms_are_refused_and_both_named():
    with pytest.raises(BomError) as raised:
        build_inventory_from_multiple_boms(
            _files(
                _bom("moxa-thingspro-gateway", "sbom"),
                _bom("rockwell-factorytalk-view-se", "sbom"),
            )
        )

    message = str(raised.value)
    assert "2 SBOM files" in message
    assert "moxa-thingspro-gateway-sbom.json" in message
    assert "rockwell-factorytalk-view-se-sbom.json" in message


@pytest.mark.parametrize("bom_type", [t for t in _TYPES if t != "sbom"])
def test_two_files_of_any_other_type_are_refused(bom_type):
    files = _files(_bom("acme-edgeguard-x9", bom_type), _bom("siemens-s7-1500", bom_type))

    with pytest.raises(BomError, match=f"2 {_LABELS[bom_type]} files"):
        build_inventory_from_multiple_boms(files)


def test_every_repeated_type_is_named_in_one_message():
    files = _files(
        _bom("moxa-thingspro-gateway", "sbom"),
        _bom("acme-edgeguard-x9", "hbom"),
        _bom("rockwell-factorytalk-view-se", "sbom"),
        _bom("siemens-s7-1500", "hbom"),
    )

    with pytest.raises(BomError) as raised:
        build_inventory_from_multiple_boms(files)

    message = str(raised.value)
    assert "2 SBOM files" in message
    assert "2 HBOM files" in message


def test_the_message_names_files_without_their_directories():
    with pytest.raises(BomError) as raised:
        build_inventory_from_multiple_boms(
            _files(
                _bom("moxa-thingspro-gateway", "sbom"),
                _bom("rockwell-factorytalk-view-se", "sbom"),
            )
        )

    assert str(_BOM_DIR) not in str(raised.value)


def test_one_file_of_each_type_loads():
    inventory = build_inventory_from_multiple_boms(
        _files(*(_bom("acme-edgeguard-x9", bom_type) for bom_type in _TYPES))
    )

    assert sorted(inventory.bom_types) == sorted(_LABELS.values())


def test_files_of_unknown_type_do_not_count_as_a_repeated_type(tmp_path):
    first = tmp_path / "notes.json"
    first.write_text('{"note": "not a BOM"}', encoding="utf-8")
    second = tmp_path / "more-notes.json"
    second.write_text('{"note": "not a BOM either"}', encoding="utf-8")

    inventory = build_inventory_from_multiple_boms(
        _files(_bom("acme-edgeguard-x9", "sbom"), first, second)
    )

    assert inventory.bom_types.count("SBOM") == 1


def test_an_sbom_flag_and_a_bom_file_of_the_same_type_are_refused():
    template = {
        "product_identity": {"vendor": "Test", "product_name": "Test", "version": "1.0.0"},
        "vendor_governance": {"sdlc_attestation": True},
    }

    with pytest.raises(BomError, match="2 SBOM files"):
        with contextlib.redirect_stdout(io.StringIO()):
            generate_artifact(
                vendor_template=template,
                bom_files=(str(_bom("rockwell-factorytalk-view-se", "sbom")),),
                sbom=str(_bom("moxa-thingspro-gateway", "sbom")),
                vex=None,
                baselines=("TF_CORE_V1",),
                interactive=False,
                sbom_summary=False,
            )
