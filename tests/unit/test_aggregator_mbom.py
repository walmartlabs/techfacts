# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Manufacturing steps built from an MBOM come from what the MBOM states."""

import json

from techfacts.bom.aggregator import BomAggregator
from techfacts.bom.types import BomType


def _processes(tmp_path, mbom: dict) -> list[dict]:
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", **mbom}
    path = tmp_path / "mbom.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    profile_data = BomAggregator().aggregate_boms([{"path": str(path), "type": BomType.MBOM}])
    return profile_data["lifecycle"]["manufacturing_processes"]


def test_compositions_and_component_types_are_not_steps(tmp_path):
    """A composition lists assemblies; it does not describe how anyone built them."""
    mbom = {
        "components": [
            {"type": "device", "bom-ref": "pcb", "name": "Main PCB", "supplier": {"name": "Acme"}},
            {"type": "application", "bom-ref": "fw", "name": "Firmware"},
        ],
        "compositions": [{"aggregate": "complete", "assemblies": ["pcb"]}],
    }

    assert _processes(tmp_path, mbom) == []


def test_process_properties_become_steps(tmp_path):
    mbom = {
        "components": [
            {
                "type": "device",
                "name": "CPU Module Assembly",
                "properties": [
                    {"name": "part_number", "value": "X-1"},
                    {"name": "assembly_process", "value": "SMT + selective wave soldering"},
                ],
            },
            {
                "type": "device",
                "name": "Housing",
                "properties": [{"name": "molding_process", "value": "Injection molding"}],
            },
        ],
    }

    assert _processes(tmp_path, mbom) == [
        {"step": "CPU Module Assembly", "description": "SMT + selective wave soldering"},
        {"step": "Housing", "description": "Injection molding"},
    ]


def test_formulation_tasks_become_steps(tmp_path):
    mbom = {
        "components": [{"type": "application", "name": "Hello World"}],
        "formulation": [
            {
                "workflows": [
                    {
                        "tasks": [
                            {"name": "make build task", "description": "Runs make build."},
                            {"description": "A task without a name"},
                        ]
                    }
                ]
            }
        ],
    }

    assert _processes(tmp_path, mbom) == [
        {"step": "make build task", "description": "Runs make build."},
    ]
