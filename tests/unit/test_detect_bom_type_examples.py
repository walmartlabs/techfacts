# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Content detection gives every example BOM the type its file name names.

tf-generate and the wizard detect a BOM's type from its content, and both drop
a file they cannot type. The Moxa OBOM lists only data and file components,
and none of its property names holds an operational keyword, so it came back
UNKNOWN and its panel went missing from the label.
"""

from pathlib import Path

import pytest

from techfacts.bom.aggregator import detect_bom_type
from techfacts.bom.types import BomType, load_json_with_encoding

_BOM_DIR = Path(__file__).resolve().parents[2] / "examples" / "bom"
_SUFFIX_TYPES = {
    "sbom": BomType.SBOM,
    "vex": BomType.VEX,
    "cbom": BomType.CBOM,
    "hbom": BomType.HBOM,
    "mbom": BomType.MBOM,
    "obom": BomType.OBOM,
    "saasbom": BomType.SAASBOM,
}
# The minimal intake fixtures are not part of the four curated product examples.
_INTAKE_FIXTURES = {"minimal-cyclonedx-sbom.json", "minimal-spdx-sbom.json"}
_PRODUCT_EXAMPLES = sorted(
    path for path in _BOM_DIR.glob("*.json") if path.name not in _INTAKE_FIXTURES
)


def _expected_type(path: Path) -> BomType:
    """The type named by the file name's last part, as in moxa-...-obom.json."""
    return _SUFFIX_TYPES[path.stem.rsplit("-", 1)[1]]


def test_product_examples_hold_seven_boms_for_each_of_four_products():
    assert len(_PRODUCT_EXAMPLES) == 28


@pytest.mark.parametrize("path", _PRODUCT_EXAMPLES, ids=lambda path: path.stem)
def test_detects_the_type_the_file_name_names(path):
    assert detect_bom_type(load_json_with_encoding(str(path))) is _expected_type(path)


def test_data_and_file_components_make_an_obom():
    bom = {
        "bomFormat": "CycloneDX",
        "components": [
            {"type": "data", "name": "eth0", "properties": [{"name": "eth0_ip", "value": "x"}]},
            {"type": "file", "name": "syslog.conf"},
        ],
    }

    assert detect_bom_type(bom) is BomType.OBOM


def test_file_components_alone_stay_unknown():
    bom = {"bomFormat": "CycloneDX", "components": [{"type": "file", "name": "firmware.bin"}]}

    assert detect_bom_type(bom) is BomType.UNKNOWN


def test_a_library_among_data_components_keeps_the_sbom_default():
    bom = {
        "bomFormat": "CycloneDX",
        "components": [{"type": "data", "name": "settings"}, {"type": "library", "name": "zlib"}],
    }

    assert detect_bom_type(bom) is BomType.SBOM
