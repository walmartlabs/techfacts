# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-generate names a required field only when the template leaves it blank."""

import json
from pathlib import Path

import pytest

from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.workflows.generate import missing_required_fields

ROOT = Path(__file__).resolve().parents[3]

FILLED = {
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "security_profiles": {
        "security": {
            "default_credentials_present": False,
            "mfa_supported": True,
            "session_timeout_minutes": 15,
        },
        "lifecycle": {"eol_date": "2030-12-31"},
        "compliance": {"incident_notification_hours": 24},
    },
}


@pytest.mark.parametrize(
    "rel",
    [
        "examples/templates/gold-standard-full-coverage.json",
        "examples/templates/gold-standard-full-coverage.md",
        "examples/templates/ot-moxa-iot-gateway-intent-only.json",
        "examples/templates/ot-moxa-iot-gateway-intent-only.md",
    ],
)
def test_filled_example_misses_no_required_field(rel):
    text = (ROOT / rel).read_text(encoding="utf-8")
    template = json.loads(text) if rel.endswith(".json") else parse_markdown_string(text)
    assert missing_required_fields(template) == []


def test_answer_under_the_field_name_counts():
    security = FILLED["security_profiles"]["security"]
    template = {
        **FILLED,
        "security_profiles": {
            **FILLED["security_profiles"],
            "security": {
                "default_credentials_exist": False,
                "mfa_supported": security["mfa_supported"],
                "session_timeout_minutes": 15,
            },
        },
    }
    assert missing_required_fields(template) == []


def test_profiles_at_the_top_level_count():
    template = {"product_identity": FILLED["product_identity"], **FILLED["security_profiles"]}
    assert missing_required_fields(template) == []


def test_blank_and_absent_fields_are_named():
    template = {
        "product_identity": {"vendor": "Acme", "product_name": " ", "version": "1.0"},
        "security_profiles": {
            "security": {"mfa_supported": False, "session_timeout_minutes": None},
            "lifecycle": {"eol_date": "2030-12-31"},
        },
    }
    assert missing_required_fields(template) == [
        ("Product Identity", "Product Name"),
        ("Security", "Default Credentials"),
        ("Security", "Session Timeout (min)"),
        ("Compliance", "Incident Notification Hours"),
    ]
