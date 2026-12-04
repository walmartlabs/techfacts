# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for the TemplateDisclosure Pydantic model."""

import pytest
from pydantic import ValidationError

from techfacts.models.artifact import TemplateDisclosure


class TestTemplateDisclosure:
    """Tests for TemplateDisclosure model validation."""

    def test_valid_disclosure(self):
        """A disclosure with field, reason, and mitigation is valid."""
        d = TemplateDisclosure(
            field="default_credentials_present",
            section="security",
            reason="Hardware provisioning requires factory account",
            mitigation="Commissioning guide mandates credential change",
        )
        assert d.field == "default_credentials_present"
        assert d.section == "security"
        assert d.reason == "Hardware provisioning requires factory account"
        assert d.mitigation == "Commissioning guide mandates credential change"

    def test_mitigation_optional(self):
        """Mitigation can be None."""
        d = TemplateDisclosure(
            field="secure_boot_enabled",
            section="security",
            reason="Legacy bootloader does not support secure boot",
        )
        assert d.mitigation is None

    def test_control_id_optional(self):
        """control_id is optional -- filled by the validation engine later."""
        d = TemplateDisclosure(
            field="tls_enforced",
            section="security",
            reason="Device requires TLS 1.0 for backward compat",
            control_id="TF-CRYPTO-001",
        )
        assert d.control_id == "TF-CRYPTO-001"

    def test_field_required(self):
        """field is required."""
        with pytest.raises(ValidationError):
            TemplateDisclosure(
                section="security",
                reason="Some reason",
            )

    def test_reason_required(self):
        """reason is required."""
        with pytest.raises(ValidationError):
            TemplateDisclosure(
                field="default_credentials_present",
                section="security",
            )

    def test_reason_min_length(self):
        """reason must be at least 5 characters (not just whitespace)."""
        with pytest.raises(ValidationError):
            TemplateDisclosure(
                field="default_credentials_present",
                section="security",
                reason="abc",
            )

    def test_serialization(self):
        """Model serializes to dict correctly."""
        d = TemplateDisclosure(
            field="default_credentials_present",
            section="security",
            reason="Factory provisioning account required",
            mitigation="Forced credential change on first boot",
            control_id="TF-CORE-003",
        )
        data = d.model_dump(exclude_none=True)
        assert data["field"] == "default_credentials_present"
        assert data["reason"] == "Factory provisioning account required"
        assert data["mitigation"] == "Forced credential change on first boot"
        assert data["control_id"] == "TF-CORE-003"
