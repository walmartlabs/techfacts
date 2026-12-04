# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for label_generator.py - only verified working functions."""


class TestLabelGeneratorRenderField:
    """Test _render_field_value function in label_generator.py."""

    def test_render_field_value_string(self):
        """Test rendering a simple string value."""
        from techfacts.reporting.label_generator import _render_field_value

        result = _render_field_value("test_key", "test_value")
        assert isinstance(result, str)
        assert len(result) > 0

    def test_render_field_value_list(self):
        """Test rendering a list value."""
        from techfacts.reporting.label_generator import _render_field_value

        result = _render_field_value("items", ["item1", "item2", "item3"])
        assert isinstance(result, str)
        assert len(result) > 0

    def test_render_field_value_dict(self):
        """Test rendering a dict value."""
        from techfacts.reporting.label_generator import _render_field_value

        result = _render_field_value("config", {"key1": "val1", "key2": "val2"})
        assert isinstance(result, str)
        assert len(result) > 0

    def test_render_field_value_none(self):
        """Test rendering None value."""
        from techfacts.reporting.label_generator import _render_field_value

        result = _render_field_value("empty", None)
        assert isinstance(result, str)

    def test_render_field_value_int(self):
        """Test rendering integer value."""
        from techfacts.reporting.label_generator import _render_field_value

        result = _render_field_value("count", 42)
        assert isinstance(result, str)
        assert "42" in result

    def test_render_field_value_bool(self):
        """Test rendering boolean value."""
        from techfacts.reporting.label_generator import _render_field_value

        result = _render_field_value("enabled", True)
        assert isinstance(result, str)
        assert len(result) > 0


class TestLabelGeneratorFindingDetails:
    """Test _format_finding_details function in label_generator.py."""

    def test_format_finding_details_dict_single_item(self):
        """Test formatting finding details with single-item dict."""
        from techfacts.reporting.label_generator import _format_finding_details

        result = _format_finding_details({"port": 22})
        assert isinstance(result, str)
        assert len(result) > 0

    def test_format_finding_details_dict_multiple_items(self):
        """Test formatting finding details with multiple items."""
        from techfacts.reporting.label_generator import _format_finding_details

        result = _format_finding_details({"port": 22, "protocol": "tcp", "state": "open"})
        assert isinstance(result, str)
        assert len(result) > 0

    def test_format_finding_details_empty_dict(self):
        """Test formatting finding details with empty dict."""
        from techfacts.reporting.label_generator import _format_finding_details

        result = _format_finding_details({})
        assert isinstance(result, str)


class TestLabelGeneratorValidationResults:
    """Test _build_validation_results_rows function."""

    def test_build_validation_results_empty(self):
        """Test building validation results with empty dict."""
        from techfacts.reporting.label_generator import _build_validation_results_rows

        html = _build_validation_results_rows({})
        assert isinstance(html, str)

    def test_build_validation_results_single_baseline(self):
        """Test building validation results with single baseline."""
        from techfacts.reporting.label_generator import _build_validation_results_rows
        from techfacts.validation.engine import ValidationResult

        baseline_results = {
            "TF_CORE_V1": {
                "result": ValidationResult(
                    baseline_id="TF_CORE_V1",
                    target_info={},
                    total_controls=50,
                    passed=45,
                    failed=3,
                    manual=2,
                    errors=0,
                    check_results=[],
                )
            }
        }
        html = _build_validation_results_rows(baseline_results)
        assert isinstance(html, str)
        assert "TF_CORE_V1" in html
        assert "45" in html or "passed" in html

    def test_build_validation_results_multiple_baselines(self):
        """Test building validation results with multiple baselines."""
        from techfacts.reporting.label_generator import _build_validation_results_rows
        from techfacts.validation.engine import ValidationResult

        baseline_results = {
            "TF_CORE_V1": {
                "result": ValidationResult(
                    baseline_id="TF_CORE_V1",
                    target_info={},
                    total_controls=50,
                    passed=50,
                    failed=0,
                    manual=0,
                    errors=0,
                )
            },
            "TF_CRYPTO_ASSURANCE_V1": {
                "result": ValidationResult(
                    baseline_id="TF_CRYPTO_ASSURANCE_V1",
                    target_info={},
                    total_controls=20,
                    passed=15,
                    failed=5,
                    manual=0,
                    errors=0,
                )
            },
        }
        html = _build_validation_results_rows(baseline_results)
        assert isinstance(html, str)
        assert "TF_CORE_V1" in html or "TF_CRYPTO_ASSURANCE_V1" in html


class TestLabelGeneratorComplianceClass:
    """Test _get_compliance_class function."""

    def test_compliance_class_high(self):
        """Test compliance class for high compliance (>= 90%)."""
        from techfacts.reporting.label_generator import _get_compliance_class

        result = _get_compliance_class(95.0)
        assert result == "compliant"

    def test_compliance_class_exact_90(self):
        """Test compliance class at exactly 90%."""
        from techfacts.reporting.label_generator import _get_compliance_class

        result = _get_compliance_class(90.0)
        assert result == "compliant"

    def test_compliance_class_partial(self):
        """Test compliance class for partial compliance (70-89%)."""
        from techfacts.reporting.label_generator import _get_compliance_class

        result = _get_compliance_class(75.0)
        assert result == "partial"

    def test_compliance_class_exact_70(self):
        """Test compliance class at exactly 70%."""
        from techfacts.reporting.label_generator import _get_compliance_class

        result = _get_compliance_class(70.0)
        assert result == "partial"

    def test_compliance_class_low(self):
        """Test compliance class for low compliance (< 70%)."""
        from techfacts.reporting.label_generator import _get_compliance_class

        result = _get_compliance_class(45.0)
        assert result == "non-compliant"

    def test_compliance_class_zero(self):
        """Test compliance class at 0%."""
        from techfacts.reporting.label_generator import _get_compliance_class

        result = _get_compliance_class(0.0)
        assert result == "non-compliant"

    def test_compliance_class_hundred(self):
        """Test compliance class at 100%."""
        from techfacts.reporting.label_generator import _get_compliance_class

        result = _get_compliance_class(100.0)
        assert result == "compliant"


class TestLabelGeneratorRenderProfile:
    """Test _render_profile_section function."""

    def test_render_profile_section_with_none(self):
        """Test rendering profile section with None object."""
        from techfacts.reporting.label_generator import _render_profile_section

        html = _render_profile_section("Test Profile", None)
        assert isinstance(html, str)
