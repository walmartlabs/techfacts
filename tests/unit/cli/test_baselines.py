# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for tf-baselines command suite."""

import json
import re
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.baselines import (
    baselines_group,
)
from techfacts.cli.commands.generate_cmd import generate
from techfacts.exceptions import BaselineError

_ESC = chr(0x1B)
_FORGED = f"{_ESC}[2J{_ESC}[H[bold red]FORGED\nVerification: PASSED"


def _write_plugin(home: Path, file_name: str, **fields: object) -> None:
    plugin_dir = home / ".techfacts" / "baselines"
    plugin_dir.mkdir(parents=True, exist_ok=True)
    plugin = {
        "id": "TF_CUSTOM_DEMO_V1",
        "name": "Demo",
        "version": "1.0.0",
        "controls": [{"id": "TF-CUSTOM-001", "title": "Title", "description": "Description"}],
        **fields,
    }
    (plugin_dir / file_name).write_text(json.dumps(plugin), encoding="utf-8")


@pytest.fixture
def home(tmp_path, monkeypatch):
    """Point the plugin directory at an empty temporary home."""
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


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


class TestPluginInheritance:
    """A plugin with a broken inheritance chain is dropped, and the registry still builds."""

    def test_unknown_parent_drops_the_plugin(self, home, capsys):
        _write_plugin(home, "a.json", id="TF_CUSTOM_A_V1", inherits_from=_FORGED)

        registry = BaselineRegistry()

        out = capsys.readouterr().out
        assert registry.get_baseline("TF_CUSTOM_A_V1") is None
        assert registry.get_baseline("TF_CORE_V1") is not None
        assert "[Plugin System] Failed to load plugin 'TF_CUSTOM_A_V1'" in out
        assert _ESC not in out
        assert "\nVerification: PASSED" not in out

    @pytest.mark.parametrize(
        "plugins",
        [
            {"TF_CUSTOM_SELF_V1": "TF_CUSTOM_SELF_V1"},
            {"TF_CUSTOM_ONE_V1": "TF_CUSTOM_TWO_V1", "TF_CUSTOM_TWO_V1": "TF_CUSTOM_ONE_V1"},
        ],
    )
    def test_inheritance_cycle_drops_the_plugins(self, home, capsys, plugins):
        for plugin_id, parent in plugins.items():
            _write_plugin(home, f"{plugin_id}.json", id=plugin_id, inherits_from=parent)

        registry = BaselineRegistry()

        out = capsys.readouterr().out
        for plugin_id in plugins:
            assert registry.get_baseline(plugin_id) is None
            assert f"[Plugin System] Failed to load plugin '{plugin_id}'" in out
        assert "cycle" in out

    def test_plugin_that_inherits_from_a_dropped_plugin_is_dropped(self, home, capsys):
        _write_plugin(home, "a.json", id="TF_CUSTOM_A_V1", inherits_from="TF_NOPE_V9")
        _write_plugin(home, "b.json", id="TF_CUSTOM_B_V1", inherits_from="TF_CUSTOM_A_V1")

        registry = BaselineRegistry()

        assert registry.get_baseline("TF_CUSTOM_A_V1") is None
        assert registry.get_baseline("TF_CUSTOM_B_V1") is None

    def test_plugin_that_inherits_from_a_built_in_baseline_keeps_its_controls(self, home):
        _write_plugin(home, "ok.json", id="TF_CUSTOM_OK_V1", inherits_from="TF_CORE_V1")

        registry = BaselineRegistry()

        plugin = registry.get_baseline("TF_CUSTOM_OK_V1")
        assert plugin is not None
        assert "TF-CUSTOM-001" in plugin.get_all_controls()
        assert "TF-CORE-013" in plugin.get_all_controls()

    @pytest.mark.parametrize("parent", [_FORGED, "TF_CUSTOM_DEMO_V1"])
    def test_list_succeeds_with_a_broken_plugin(self, home, parent):
        _write_plugin(home, "a.json", inherits_from=parent)

        result = CliRunner().invoke(baselines_group, ["list"])

        assert result.exit_code == 0, result.output
        assert "TF_CORE_V1" in result.output
        assert "Failed to load plugin 'TF_CUSTOM_DEMO_V1'" in result.output
        assert _ESC not in result.output


class TestRegistryFailure:
    """A registry that fails to build prints one error line and exits non-zero."""

    _MESSAGE = f"broken {_ESC}[2J[bold red]registry"

    @pytest.mark.parametrize(
        "args", [["list"], ["show", "TF_CORE_V1"], ["diff", "TF_CORE_V1", "TF_CORE_V1"]]
    )
    def test_baselines_commands(self, args):
        with patch(
            "techfacts.cli.baselines.BaselineRegistry",
            side_effect=BaselineError(self._MESSAGE),
        ):
            result = CliRunner().invoke(baselines_group, args)

        assert result.exit_code == 1
        assert not isinstance(result.exception, BaselineError)
        assert _ESC not in result.output
        assert "[bold red]registry" in result.output

    def test_generate(self, tmp_path):
        with patch(
            "techfacts.cli.commands.generate_cmd.BaselineRegistry",
            side_effect=BaselineError(self._MESSAGE),
        ):
            result = CliRunner().invoke(
                generate, ["--all-baselines", "--output", str(tmp_path / "out.json")]
            )

        assert result.exit_code == 1
        assert not isinstance(result.exception, BaselineError)
        assert _ESC not in result.output
        assert "[bold red]registry" in result.output


class TestPluginFieldsPrintAsText:
    """Plugin names, descriptions and control titles reach the terminal as text."""

    @pytest.fixture
    def plugin_home(self, home, monkeypatch):
        monkeypatch.setenv("FORCE_COLOR", "1")
        _write_plugin(
            home,
            "demo.json",
            name="[bold red]NAME[/bold red]",
            description="[blink]DESC[/blink]",
            controls=[
                {
                    "id": "TF-CUSTOM-001",
                    "title": "[link=https://example.invalid]TITLE[/link][blink]",
                    "description": "d",
                }
            ],
        )
        return home

    @pytest.mark.parametrize(
        "args",
        [
            ["list"],
            ["list", "--verbose"],
            ["show", "TF_CUSTOM_DEMO_V1"],
            ["diff", "TF_CORE_V1", "TF_CUSTOM_DEMO_V1"],
            ["diff", "TF_CUSTOM_DEMO_V1", "TF_CORE_V1"],
        ],
    )
    def test_no_live_markup(self, plugin_home, args):
        result = CliRunner().invoke(baselines_group, args)

        assert result.exit_code == 0, result.output
        assert f"{_ESC}[5m" not in result.output
        assert f"{_ESC}]8" not in result.output
        assert f"{_ESC}[1;31m" not in result.output

    def test_show_prints_markup_literally(self, plugin_home):
        result = CliRunner().invoke(baselines_group, ["show", "TF_CUSTOM_DEMO_V1"])

        # Rich's highlighter colours the brackets; drop its colour codes to read the text
        text = re.sub(f"{_ESC}\\[[0-9;]*m", "", result.output)
        assert result.exit_code == 0, result.output
        assert "[bold red]NAME[/bold red]" in text
        assert "[blink]DESC[/blink]" in text
