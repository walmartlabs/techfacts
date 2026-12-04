# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for crypto and validation modules."""

import pytest

from techfacts.exceptions import SignatureError


class TestCryptoSignerAlgorithms:
    """Test CryptoSigner algorithm support."""

    def test_supported_algorithms_exist(self):
        """Test that supported algorithms are defined."""
        from techfacts.crypto.signer import CryptoSigner

        assert hasattr(CryptoSigner, "SUPPORTED_ALGORITHMS")
        assert isinstance(CryptoSigner.SUPPORTED_ALGORITHMS, list)
        assert len(CryptoSigner.SUPPORTED_ALGORITHMS) > 0

    def test_default_algorithm_exists(self):
        """Test that default algorithm is defined."""
        from techfacts.crypto.signer import CryptoSigner

        assert hasattr(CryptoSigner, "DEFAULT_ALGORITHM")
        assert isinstance(CryptoSigner.DEFAULT_ALGORITHM, str)

    def test_default_algorithm_in_supported(self):
        """Test that default algorithm is in supported list."""
        from techfacts.crypto.signer import CryptoSigner

        assert CryptoSigner.DEFAULT_ALGORITHM in CryptoSigner.SUPPORTED_ALGORITHMS

    def test_ed25519_supported(self):
        """Test that Ed25519 is a supported algorithm."""
        from techfacts.crypto.signer import CryptoSigner

        assert "Ed25519" in CryptoSigner.SUPPORTED_ALGORITHMS

    def test_rsa_supported(self):
        """Test that RSA is a supported algorithm."""
        from techfacts.crypto.signer import CryptoSigner

        algorithms_str = str(CryptoSigner.SUPPORTED_ALGORITHMS)
        assert "RSA" in algorithms_str or "rsa" in algorithms_str.lower()

    def test_generate_keypair_invalid_algorithm(self):
        """Test that invalid algorithm raises SignatureError."""
        from techfacts.crypto.signer import CryptoSigner

        with pytest.raises(SignatureError):
            CryptoSigner.generate_keypair(algorithm="INVALID_ALGO")


class TestValidationEngineClasses:
    """Test validation engine classes."""

    def test_control_checker_exists(self):
        """Test that ControlChecker class exists."""
        from techfacts.validation.engine import ControlChecker

        assert ControlChecker is not None

    def test_validation_result_exists(self):
        """Test that ValidationResult class exists."""
        from techfacts.validation.engine import ValidationResult

        assert ValidationResult is not None

    def test_validation_result_has_compliance_property(self):
        """Test ValidationResult has compliance_percentage property."""
        from techfacts.validation.engine import ValidationResult

        result = ValidationResult(
            baseline_id="TEST",
            target_info={},
            total_controls=100,
            passed=80,
            failed=15,
            manual=5,
            errors=0,
        )
        assert hasattr(result, "compliance_percentage")
        assert isinstance(result.compliance_percentage, float)

    def test_validation_result_compliance_calculation(self):
        """Test ValidationResult compliance percentage calculation."""
        from techfacts.validation.engine import ValidationResult

        result = ValidationResult(
            baseline_id="TEST",
            target_info={},
            total_controls=100,
            passed=80,
            failed=15,
            manual=5,
            errors=0,
        )
        # 80 passed out of 95 checkable (100 - 5 manual) = 84.21%
        assert 84.0 <= result.compliance_percentage <= 85.0

    def test_validation_result_is_compliant_property(self):
        """Test ValidationResult has is_compliant property."""
        from techfacts.validation.engine import ValidationResult

        result = ValidationResult(
            baseline_id="TEST",
            target_info={},
            total_controls=50,
            passed=50,
            failed=0,
            manual=0,
            errors=0,
        )
        assert hasattr(result, "is_compliant")
        assert result.is_compliant is True

    def test_validation_result_not_compliant(self):
        """Test ValidationResult is_compliant returns False when failures exist."""
        from techfacts.validation.engine import ValidationResult

        result = ValidationResult(
            baseline_id="TEST",
            target_info={},
            total_controls=50,
            passed=45,
            failed=5,
            manual=0,
            errors=0,
        )
        assert result.is_compliant is False

    def test_validation_engine_class_exists(self):
        """Test that ValidationEngine class exists."""
        from techfacts.validation.engine import ValidationEngine

        assert ValidationEngine is not None


class TestBaselineRegistry:
    """Test baseline registry functionality."""

    def test_baseline_registry_class_exists(self):
        """Test that BaselineRegistry class exists."""
        from techfacts.baselines.registry import BaselineRegistry

        assert BaselineRegistry is not None

    def test_baseline_registry_instantiation(self):
        """Test creating a BaselineRegistry instance."""
        from techfacts.baselines.registry import BaselineRegistry

        registry = BaselineRegistry()
        assert registry is not None

    def test_baseline_registry_has_list_method(self):
        """Test that BaselineRegistry has list_available method."""
        from techfacts.baselines.registry import BaselineRegistry

        registry = BaselineRegistry()
        assert hasattr(registry, "list_available") or hasattr(registry, "list_baselines")


class TestInteractiveDeviation:
    """Test interactive deviation collection."""

    def test_interactive_collector_exists(self):
        """Test that InteractiveDeviationCollector exists."""
        from techfacts.validation.interactive import InteractiveDeviationCollector

        assert InteractiveDeviationCollector is not None
