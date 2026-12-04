# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""One rule for unanswered template fields: blank, TODO..., TBD, TBA or unknown."""

import pytest

from techfacts.cli.workflows.generate import (
    _template_section_model,
    missing_required_fields,
    normalize_compliance,
)
from techfacts.exceptions import TemplateError
from techfacts.models.artifact import ProductIdentity
from techfacts.validation.file_loaders import is_unfilled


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
