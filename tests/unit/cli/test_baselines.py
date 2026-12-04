# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for tf-baselines command suite."""

from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from techfacts.cli.baselines import (
    baselines_group,
)


class TestBaselinesCommand:
    """Test suite for tf-baselines command group."""

    @pytest.fixture
    def runner(self):
        """Create Click test runner."""
        return CliRunner()

    def test_baselines_imports(self):
        """Test that baselines module can be imported."""
        from techfacts.cli import baselines

        assert baselines is not None
        assert hasattr(baselines, "baselines_group")
        assert hasattr(baselines, "main")

    def test_baselines_help(self, runner):
        """Test baselines group --help output."""
        result = runner.invoke(baselines_group, ["--help"])
        assert result.exit_code == 0
        assert "Explore and manage TechFacts security baselines" in result.output
        assert "list" in result.output
        assert "show" in result.output
        assert "recommend" in result.output
        assert "diff" in result.output


class TestBaselinesList:
    """Test suite for tf-baselines list command."""

    @pytest.fixture
    def runner(self):
        """Create Click test runner."""
        return CliRunner()

    @pytest.fixture
    def mock_registry(self):
        """Create mock baseline registry."""
        mock = MagicMock()
        mock.list_baselines.return_value = [
            "TF_CORE_V1",
            "TF_CRYPTO_ASSURANCE_V1",
            "TF_VEX_VALIDATION_V1",
        ]

        # Mock baseline objects
        mock_baseline = MagicMock()
        mock_baseline.name = "Test Baseline"
        mock_baseline.version = "1.0"
        mock_baseline.controls = {"TF-CORE-001": MagicMock(), "TF-CORE-002": MagicMock()}

        mock.get_baseline.return_value = mock_baseline
        return mock

    def test_list_help(self, runner):
        """Test list command --help output."""
        result = runner.invoke(baselines_group, ["list", "--help"])
        assert result.exit_code == 0
        assert "List all available TechFacts baselines" in result.output
        assert "--verbose" in result.output

    @patch("techfacts.cli.baselines.BaselineRegistry")
    def test_list_shows_baselines(self, mock_registry_class, runner, mock_registry):
        """Test list command displays baselines."""
        mock_registry_class.return_value = mock_registry

        result = runner.invoke(baselines_group, ["list"])

        assert result.exit_code == 0
        assert "TF_CORE_V1" in result.output or "TechFacts Security Baselines" in result.output

    @patch("techfacts.cli.baselines.BaselineRegistry")
    def test_list_verbose(self, mock_registry_class, runner, mock_registry):
        """Test list command with --verbose flag."""
        mock_registry_class.return_value = mock_registry

        result = runner.invoke(baselines_group, ["list", "--verbose"])

        assert result.exit_code == 0

    def test_list_table_format(self, runner):
        """Test that list command outputs a table."""
        result = runner.invoke(baselines_group, ["list"])

        # Should contain table-like output (may vary based on Rich formatting)
        assert result.exit_code == 0


class TestBaselinesShow:
    """Test suite for tf-baselines show command."""

    @pytest.fixture
    def runner(self):
        """Create Click test runner."""
        return CliRunner()

    @pytest.fixture
    def mock_baseline(self):
        """Create mock baseline object."""
        mock = MagicMock()
        mock.name = "TechFacts Core Baseline"
        mock.version = "1.0"
        mock.description = "Essential security controls"
        mock.controls = {
            "TF-CORE-001": MagicMock(title="SBOM Generation", tier=1),
            "TF-CORE-002": MagicMock(title="VEX Publication", tier=1),
            "TF-CORE-003": MagicMock(title="Vulnerability Disclosure", tier=2),
        }
        return mock

    def test_show_help(self, runner):
        """Test show command --help output."""
        result = runner.invoke(baselines_group, ["show", "--help"])
        assert result.exit_code == 0
        assert "Show detailed information about a specific baseline" in result.output

    @patch("techfacts.cli.baselines.BaselineRegistry")
    def test_show_baseline_details(self, mock_registry_class, runner, mock_baseline):
        """Test show command displays baseline details."""
        mock_registry = MagicMock()
        mock_registry.get_baseline.return_value = mock_baseline
        mock_registry_class.return_value = mock_registry

        result = runner.invoke(baselines_group, ["show", "TF_CORE_V1"])

        assert result.exit_code == 0
        assert "TF_CORE_V1" in result.output or "TechFacts Core Baseline" in result.output

    @patch("techfacts.cli.baselines.BaselineRegistry")
    def test_show_nonexistent_baseline(self, mock_registry_class, runner):
        """Test show command with non-existent baseline."""
        mock_registry = MagicMock()
        mock_registry.get_baseline.side_effect = Exception("Baseline not found")
        mock_registry_class.return_value = mock_registry

        result = runner.invoke(baselines_group, ["show", "INVALID_BASELINE"])

        assert result.exit_code == 0  # Should handle gracefully
        assert "not found" in result.output or "Error" in result.output

    def test_show_requires_baseline_id(self, runner):
        """Test show command requires baseline_id argument."""
        result = runner.invoke(baselines_group, ["show"])

        assert result.exit_code != 0
        assert "Missing argument" in result.output or "Error" in result.output


class TestBaselinesRecommend:
    """Test suite for tf-baselines recommend command."""

    @pytest.fixture
    def runner(self):
        """Create Click test runner."""
        return CliRunner()

    def test_recommend_help(self, runner):
        """Test recommend command --help output."""
        result = runner.invoke(baselines_group, ["recommend", "--help"])
        assert result.exit_code == 0
        assert "Recommend appropriate baselines" in result.output
        assert "--type" in result.output
        assert "--crypto" in result.output
        assert "--network" in result.output

    def test_recommend_iot(self, runner):
        """Test recommend command for IoT products."""
        result = runner.invoke(baselines_group, ["recommend", "--type", "iot"])

        assert result.exit_code == 0
        assert "TF_CORE_V1" in result.output
        assert "TF_NETWORK_INTENT_V1" in result.output
        # Check for truncated or full versions of priority levels
        assert (
            "REQU" in result.output
            or "REQUIRED" in result.output
            or "RECO" in result.output
            or "RECOMMENDED" in result.output
        )

    def test_recommend_with_crypto(self, runner):
        """Test recommend command with --crypto flag."""
        result = runner.invoke(baselines_group, ["recommend", "--crypto"])

        assert result.exit_code == 0
        assert "TF_CRYPTO_ASSURANCE_V1" in result.output

    def test_recommend_with_network(self, runner):
        """Test recommend command with --network flag."""
        result = runner.invoke(baselines_group, ["recommend", "--network"])

        assert result.exit_code == 0
        assert "TF_NETWORK_INTENT_V1" in result.output

    def test_recommend_multiple_flags(self, runner):
        """Test recommend with multiple flags."""
        result = runner.invoke(
            baselines_group, ["recommend", "--type", "iot", "--crypto", "--network"]
        )

        assert result.exit_code == 0
        # Should recommend multiple baselines
        assert "TF_CORE_V1" in result.output

    def test_recommend_product_types(self, runner):
        """Test recommend with different product types."""
        types = ["iot", "ot", "firmware", "software", "saas", "ai"]

        for product_type in types:
            result = runner.invoke(baselines_group, ["recommend", "--type", product_type])
            assert result.exit_code == 0

    def test_recommend_shows_usage_example(self, runner):
        """Test that recommend shows usage example."""
        result = runner.invoke(baselines_group, ["recommend", "--type", "iot"])

        assert result.exit_code == 0
        assert "tf-generate" in result.output or "Usage Example" in result.output


class TestBaselinesDiff:
    """Test suite for tf-baselines diff command."""

    @pytest.fixture
    def runner(self):
        """Create Click test runner."""
        return CliRunner()

    @pytest.fixture
    def mock_baselines(self):
        """Create mock baseline objects."""
        baseline1 = MagicMock()
        baseline1.controls = {
            "TF-CORE-001": MagicMock(title="SBOM Generation"),
            "TF-CORE-002": MagicMock(title="VEX Publication"),
            "TF-CORE-003": MagicMock(title="Common Control"),
        }

        baseline2 = MagicMock()
        baseline2.controls = {
            "TF-CRYPTO-001": MagicMock(title="No Weak Ciphers"),
            "TF-CRYPTO-002": MagicMock(title="Key Sizes"),
            "TF-CORE-003": MagicMock(title="Common Control"),
        }

        return baseline1, baseline2

    def test_diff_help(self, runner):
        """Test diff command --help output."""
        result = runner.invoke(baselines_group, ["diff", "--help"])
        assert result.exit_code == 0
        assert "Compare two baselines" in result.output

    @patch("techfacts.cli.baselines.BaselineRegistry")
    def test_diff_two_baselines(self, mock_registry_class, runner, mock_baselines):
        """Test diff command compares two baselines."""
        mock_registry = MagicMock()
        baseline1, baseline2 = mock_baselines
        mock_registry.get_baseline.side_effect = [baseline1, baseline2]
        mock_registry_class.return_value = mock_registry

        result = runner.invoke(baselines_group, ["diff", "TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"])

        assert result.exit_code == 0
        assert "Comparing Baselines" in result.output or "Summary" in result.output

    @patch("techfacts.cli.baselines.BaselineRegistry")
    def test_diff_shows_unique_controls(self, mock_registry_class, runner, mock_baselines):
        """Test diff shows unique controls for each baseline."""
        mock_registry = MagicMock()
        baseline1, baseline2 = mock_baselines
        mock_registry.get_baseline.side_effect = [baseline1, baseline2]
        mock_registry_class.return_value = mock_registry

        result = runner.invoke(baselines_group, ["diff", "TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"])

        assert result.exit_code == 0
        # Should show unique controls
        assert "Unique" in result.output or "controls" in result.output

    @patch("techfacts.cli.baselines.BaselineRegistry")
    def test_diff_shows_overlap(self, mock_registry_class, runner, mock_baselines):
        """Test diff shows overlap percentage."""
        mock_registry = MagicMock()
        baseline1, baseline2 = mock_baselines
        mock_registry.get_baseline.side_effect = [baseline1, baseline2]
        mock_registry_class.return_value = mock_registry

        result = runner.invoke(baselines_group, ["diff", "TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"])

        assert result.exit_code == 0
        assert "Overlap" in result.output or "%" in result.output

    def test_diff_requires_two_arguments(self, runner):
        """Test diff requires two baseline arguments."""
        result = runner.invoke(baselines_group, ["diff", "TF_CORE_V1"])

        assert result.exit_code != 0
        assert "Missing argument" in result.output or "Error" in result.output

    @patch("techfacts.cli.baselines.BaselineRegistry")
    def test_diff_invalid_baseline(self, mock_registry_class, runner):
        """Test diff with invalid baseline."""
        mock_registry = MagicMock()
        mock_registry.get_baseline.side_effect = Exception("Baseline not found")
        mock_registry_class.return_value = mock_registry

        result = runner.invoke(baselines_group, ["diff", "INVALID1", "INVALID2"])

        assert result.exit_code == 0  # Should handle gracefully
        assert "Error" in result.output or "not found" in result.output


class TestBaselinesIntegration:
    """Integration tests for baselines commands."""

    @pytest.fixture
    def runner(self):
        """Create Click test runner."""
        return CliRunner()

    def test_baselines_workflow(self, runner):
        """Test typical baseline exploration workflow."""
        # 1. List all baselines
        result = runner.invoke(baselines_group, ["list"])
        assert result.exit_code == 0

        # 2. Get recommendation
        result = runner.invoke(baselines_group, ["recommend", "--type", "iot"])
        assert result.exit_code == 0

        # 3. Show one baseline from the shipped registry
        result = runner.invoke(baselines_group, ["show", "TF_CORE_V1"])
        assert result.exit_code == 0
        assert "Total Controls: 5" in result.output
        assert "TF-CORE-013" in result.output

        # 4. Compare two shipped baselines
        result = runner.invoke(baselines_group, ["diff", "TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"])
        assert result.exit_code == 0
        assert "Common: 0 controls" in result.output

        # 5. An unknown ID fails and points at the list command
        result = runner.invoke(baselines_group, ["show", "TF_NOPE_V9"])
        assert result.exit_code == 1
        assert "not found" in result.output
