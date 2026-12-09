# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""One rule for unanswered template fields: blank, TODO..., TBD, TBA or unknown."""

import contextlib
import copy
import io
import json
from pathlib import Path

import pytest

from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.workflows.generate import (
    _template_section_model,
    generate_artifact,
    missing_required_fields,
    normalize_compliance,
)
from techfacts.exceptions import TemplateError
from techfacts.models.artifact import ProductIdentity
from techfacts.validation.file_loaders import is_unfilled

_SBOM = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "  ",
        "TODO",
        "TODO: Your company name",
        "todo acme",
        "TBD",
        "tba",
        "Unknown",
        "To be determined",
    ],
)
def test_unanswered_values(value):
    assert is_unfilled(value)


@pytest.mark.parametrize(
    "value", ["Acme", "No", "N/A", False, 0, [], "Todd Corp", "unknown-vendor"]
)
def test_answered_values(value):
    assert not is_unfilled(value)


@pytest.mark.parametrize(
    "contact", ["TBD", "TODO: security@example.com", "No", "None", "N/A", "unknown"]
)
def test_a_placeholder_or_no_is_no_security_contact(contact):
    template = {
        "compliance": {
            "security_contact": contact,
            "cve_publication_process": "TBD",
            "vulnerability_disclosure_policy_url": "https://acme.example/security",
        }
    }

    compliance = normalize_compliance(template)["compliance"]

    assert "security_contact" not in compliance
    assert "cve_publication_process" not in compliance
    assert compliance["vulnerability_disclosure_policy_url"] == "https://acme.example/security"


def test_a_real_security_contact_stays():
    template = {"compliance": {"security_contact": "psirt@acme.example"}}

    assert normalize_compliance(template)["compliance"]["security_contact"] == "psirt@acme.example"


def test_a_todo_vendor_name_is_missing_not_a_name():
    template = {
        "product_identity": {
            "vendor": "TODO: Your company name",
            "product_name": "Gateway",
            "version": "1.0",
        }
    }

    with pytest.raises(TemplateError, match="vendor: Field required"):
        _template_section_model(ProductIdentity, template, "product_identity")
    assert ("Product Identity", "Vendor") in missing_required_fields(template)


def _network_outcome(template: dict) -> tuple[dict[str, str], list[dict]]:
    """The TF-NET check results and the artifact's network rules tf-generate gives."""
    with contextlib.redirect_stdout(io.StringIO()):
        artifact, results = generate_artifact(
            vendor_template=template,
            bom_files=(),
            sbom=str(_SBOM),
            vex=None,
            baselines=("TF_NETWORK_INTENT_V1",),
            interactive=False,
            sbom_summary=False,
        )
    checks = {
        r.control_id: r.status.value
        for r in results["TF_NETWORK_INTENT_V1"]["result"].check_results
    }
    connectivity = artifact.components[0].security_profiles.connectivity
    rules = connectivity.network_requirements if connectivity else []
    return checks, [rule.model_dump(mode="json", exclude_none=True) for rule in rules]


@pytest.mark.parametrize(
    ("endpoint", "purpose", "failed"),
    [
        ("TODO: Source IP, CIDR or hostname", "HTTPS management UI", "TF-NET-002"),
        ("10.20.0.0/24", "TODO: What this port does", "TF-NET-004"),
    ],
    ids=["todo-source", "todo-purpose"],
)
def test_a_todo_in_a_json_network_rule_reads_as_it_does_in_markdown(endpoint, purpose, failed):
    """md_parser leaves a TODO cell out of a table row; tf-generate reads a JSON rule the same way.

    A TODO source then reads as any source, as a missing one does, and a TODO
    purpose as no purpose. Neither passes a check or reaches the artifact.
    """
    from_markdown = parse_markdown_string(
        "## Product Identity\n\n"
        "- **Vendor:** Acme\n- **Product Name:** Gateway\n- **Version:** 1.0\n\n"
        "## Governance\n\n- **SDLC Attestation:** Yes\n\n"
        "## Network Rules\n\n"
        "| Direction | Port | Protocol | Endpoint | Purpose | Type |\n"
        "|---|---|---|---|---|---|\n"
        f"| inbound | 443 | TCP | {endpoint} | {purpose} | WEB_SERVICE |\n"
    )
    from_json = copy.deepcopy(from_markdown)
    from_json["security_profiles"]["connectivity"]["network_requirements"] = [
        {
            "direction": "inbound",
            "port_range": "443",
            "protocol": "TCP",
            "remote_endpoint": endpoint,
            "purpose": purpose,
            "behavior_type": "WEB_SERVICE",
        }
    ]
    as_written = copy.deepcopy(from_json)

    checks, rules = _network_outcome(from_json)

    assert checks[failed] == "FAIL"
    assert "TODO" not in json.dumps(rules)
    assert (checks, rules) == _network_outcome(from_markdown)
    assert from_json == as_written  # tf-generate leaves the caller's template as it was
