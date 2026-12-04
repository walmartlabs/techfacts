# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for template section definitions and product-type filtering."""

from techfacts.cli.template_sections import (
    ALL_SECTIONS,
    FieldDef,
    ProductType,
    TemplateSection,
    get_sections_for_type,
)


class TestProductType:
    """Tests for ProductType enum."""

    def test_all_types_defined(self):
        """Four product types plus full."""
        assert set(ProductType) == {
            ProductType.SAAS,
            ProductType.IOT,
            ProductType.SOFTWARE,
            ProductType.APPLIANCE,
            ProductType.FULL,
        }

    def test_values_are_lowercase(self):
        """Enum values match CLI flag values."""
        assert ProductType.SAAS.value == "saas"
        assert ProductType.IOT.value == "iot"
        assert ProductType.SOFTWARE.value == "software"
        assert ProductType.APPLIANCE.value == "appliance"
        assert ProductType.FULL.value == "full"


class TestAllSections:
    """Tests for the master section list."""

    def test_all_sections_is_list(self):
        """ALL_SECTIONS is a non-empty list of TemplateSection."""
        assert isinstance(ALL_SECTIONS, list)
        assert len(ALL_SECTIONS) > 0
        assert all(isinstance(s, TemplateSection) for s in ALL_SECTIONS)

    def test_product_identity_first(self):
        """Product Identity is always the first section."""
        assert ALL_SECTIONS[0].heading == "Product Identity"

    def test_product_identity_universal(self):
        """Product Identity applies to all real product types (FULL is a mode, not a class)."""
        section = ALL_SECTIONS[0]
        for pt in (ProductType.SAAS, ProductType.IOT, ProductType.SOFTWARE, ProductType.APPLIANCE):
            assert pt in section.applies_to

    def test_wireless_not_in_saas(self):
        """Wireless Capabilities should not apply to SaaS."""
        wireless = [s for s in ALL_SECTIONS if s.heading == "Wireless Capabilities"]
        assert len(wireless) == 1
        assert ProductType.SAAS not in wireless[0].applies_to

    def test_industrial_protocols_only_iot_and_optional_appliance(self):
        """Industrial Protocols applies to IoT; optional for Appliance."""
        industrial = [s for s in ALL_SECTIONS if s.heading == "Industrial Protocols"]
        assert len(industrial) == 1
        assert ProductType.IOT in industrial[0].applies_to
        assert ProductType.SAAS not in industrial[0].applies_to
        assert ProductType.SOFTWARE not in industrial[0].applies_to

    def test_each_section_has_required_fields(self):
        """Every section has heading, json_path, helper_text, and applies_to."""
        for section in ALL_SECTIONS:
            assert section.heading, f"Missing heading: {section}"
            assert section.json_path, f"Missing json_path: {section}"
            assert section.applies_to, f"Missing applies_to: {section}"


class TestGetSectionsForType:
    """Tests for filtering sections by product type."""

    def test_full_returns_all(self):
        """FULL type returns every section."""
        full = get_sections_for_type(ProductType.FULL)
        assert len(full) == len(ALL_SECTIONS)

    def test_saas_excludes_physical(self):
        """SaaS template does not include Physical section."""
        saas = get_sections_for_type(ProductType.SAAS)
        headings = [s.heading for s in saas]
        assert "Physical" not in headings
        assert "Product Identity" in headings

    def test_software_is_smallest(self):
        """Software template has fewer sections than any other type."""
        counts = {
            pt: len(get_sections_for_type(pt)) for pt in ProductType if pt != ProductType.FULL
        }
        assert counts[ProductType.SOFTWARE] == min(counts.values())

    def test_iot_is_largest_non_full(self):
        """IoT template has the most sections (excluding full)."""
        counts = {
            pt: len(get_sections_for_type(pt)) for pt in ProductType if pt != ProductType.FULL
        }
        assert counts[ProductType.IOT] == max(counts.values())

    def test_preserves_order(self):
        """Filtered sections maintain the same order as ALL_SECTIONS."""
        saas = get_sections_for_type(ProductType.SAAS)
        saas_headings = [s.heading for s in saas]
        all_headings = [s.heading for s in ALL_SECTIONS]
        # saas_headings should be a subsequence of all_headings
        filtered = [h for h in all_headings if h in saas_headings]
        assert filtered == saas_headings


class TestFieldDefRequired:
    """Tests for FieldDef.required attribute."""

    def test_default_is_not_required(self):
        field = FieldDef("Label", "text")
        assert field.required is False

    def test_explicit_required_true(self):
        field = FieldDef("Label", "text", required=True)
        assert field.required is True

    def test_explicit_required_false(self):
        field = FieldDef("Label", "text", required=False)
        assert field.required is False


class TestRequiredFields:
    """Tests for fields marked as required in ALL_SECTIONS."""

    def test_default_credentials_is_required(self):
        security = next(s for s in ALL_SECTIONS if s.heading == "Security")
        default_creds = next(f for f in security.fields if f.label == "Default Credentials")
        assert default_creds.required

    def test_mfa_supported_is_required(self):
        security = next(s for s in ALL_SECTIONS if s.heading == "Security")
        mfa = next(f for f in security.fields if f.label == "MFA Supported")
        assert mfa.required

    def test_session_timeout_is_required(self):
        security = next(s for s in ALL_SECTIONS if s.heading == "Security")
        timeout = next(f for f in security.fields if f.label == "Session Timeout (min)")
        assert timeout.required

    def test_eol_date_is_required(self):
        lifecycle = next(s for s in ALL_SECTIONS if s.heading == "Lifecycle")
        eol = next(f for f in lifecycle.fields if f.label == "EOL Date")
        assert eol.required

    def test_incident_notification_is_required(self):
        compliance = next(s for s in ALL_SECTIONS if s.heading == "Compliance")
        incident = next(f for f in compliance.fields if f.label == "Incident Notification Hours")
        assert incident.required

    def test_product_identity_vendor_is_required(self):
        identity = next(s for s in ALL_SECTIONS if s.heading == "Product Identity")
        vendor = next(f for f in identity.fields if f.label == "Vendor")
        assert vendor.required

    def test_non_required_fields_exist(self):
        security = next(s for s in ALL_SECTIONS if s.heading == "Security")
        tls = next(f for f in security.fields if f.label == "TLS Enforced")
        assert not tls.required

    def test_mfa_supported_field_exists_in_security(self):
        security = next(s for s in ALL_SECTIONS if s.heading == "Security")
        labels = [f.label for f in security.fields]
        assert "MFA Supported" in labels

    def test_data_residency_exists_in_cloud(self):
        cloud = next(s for s in ALL_SECTIONS if s.heading == "Cloud")
        labels = [f.label for f in cloud.fields]
        assert "Data Residency" in labels
