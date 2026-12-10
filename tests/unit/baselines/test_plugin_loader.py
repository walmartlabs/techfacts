# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Unit tests for PluginLoader - Custom baseline plugin system.

Tests plugin discovery, loading, validation, and template generation.
"""

import json
from pathlib import Path

import pytest

from techfacts.baselines.plugin_loader import PluginError, PluginLoader


class TestPluginLoader:
    """Test suite for PluginLoader."""

    @pytest.fixture
    def temp_plugin_dir(self, tmp_path):
        """Create temporary plugin directory."""
        plugin_dir = tmp_path / "baselines"
        plugin_dir.mkdir()
        return plugin_dir

    @pytest.fixture
    def plugin_loader(self, temp_plugin_dir):
        """Create PluginLoader with temp directory."""
        return PluginLoader(plugin_dir=temp_plugin_dir)

    @pytest.fixture
    def valid_plugin_data(self):
        """Create valid plugin baseline data."""
        return {
            "id": "TF_CUSTOM_MEDICAL_V1",
            "name": "Medical Device Security Baseline",
            "version": "1.0.0",
            "description": "FDA-compliant security controls for medical devices",
            "author": "Test Author",
            "tier": 1,
            "controls": [
                {
                    "id": "TF-CUSTOM-001",
                    "title": "Patient Data Encryption",
                    "description": "All PHI must be encrypted at rest and in transit",
                    "tier": 1,
                    "rationale": "HIPAA compliance requirement",
                    "references": [{"standard": "HIPAA", "control_id": "164.312(a)(2)(iv)"}],
                    "params": {},
                },
                {
                    "id": "TF-CUSTOM-002",
                    "title": "Audit Logging",
                    "description": "All access to PHI must be logged",
                    "tier": 1,
                    "rationale": "Required for compliance audits",
                    "references": [{"standard": "HIPAA", "control_id": "164.312(b)"}],
                    "params": {},
                },
            ],
        }

    def test_initialization_default_directory(self):
        """Test PluginLoader initializes with default directory."""
        loader = PluginLoader()

        expected_path = Path.home() / ".techfacts" / "baselines"
        assert loader.plugin_dir == expected_path
        assert isinstance(loader.discovered_plugins, dict)

    def test_initialization_custom_directory(self, temp_plugin_dir):
        """Test PluginLoader initializes with custom directory."""
        loader = PluginLoader(plugin_dir=temp_plugin_dir)

        assert loader.plugin_dir == temp_plugin_dir

    def test_discover_plugins_empty_directory(self, plugin_loader, temp_plugin_dir):
        """Test plugin discovery with no plugins."""
        plugins = plugin_loader.discover_plugins()

        assert isinstance(plugins, list)
        assert len(plugins) == 0

    def test_discover_plugins_nonexistent_directory(self, tmp_path):
        """Test plugin discovery when directory doesn't exist."""
        nonexistent = tmp_path / "nonexistent"
        loader = PluginLoader(plugin_dir=nonexistent)

        # Should return empty list, not raise error
        plugins = loader.discover_plugins()
        assert plugins == []

    def test_discover_plugins_single_plugin(
        self, plugin_loader, temp_plugin_dir, valid_plugin_data
    ):
        """Test discovering a single plugin."""
        # Create plugin file
        plugin_file = temp_plugin_dir / "TF_CUSTOM_MEDICAL_V1.json"
        with open(plugin_file, "w") as f:
            json.dump(valid_plugin_data, f)

        plugins = plugin_loader.discover_plugins()

        assert len(plugins) == 1
        assert plugins[0]["id"] == "TF_CUSTOM_MEDICAL_V1"
        assert plugins[0]["name"] == "Medical Device Security Baseline"
        assert plugins[0]["version"] == "1.0.0"
        assert plugins[0]["author"] == "Test Author"
        assert plugins[0]["total_controls"] == 2
        assert str(plugin_file) in plugins[0]["path"]

    def test_discover_plugins_multiple_plugins(self, plugin_loader, temp_plugin_dir):
        """Test discovering multiple plugins."""
        # Create plugin 1
        plugin1 = {
            "id": "TF_CUSTOM_AUTOMOTIVE_V1",
            "name": "Automotive Security",
            "version": "1.0.0",
            "controls": [
                {"id": "TF-CUSTOM-AUTO-001", "title": "CAN Bus Security", "description": "Test"}
            ],
        }
        with open(temp_plugin_dir / "automotive.json", "w") as f:
            json.dump(plugin1, f)

        # Create plugin 2
        plugin2 = {
            "id": "TF_CUSTOM_AVIATION_V1",
            "name": "Aviation Security",
            "version": "2.0.0",
            "controls": [
                {"id": "TF-CUSTOM-AVIATION-001", "title": "ARINC 653", "description": "Test"}
            ],
        }
        with open(temp_plugin_dir / "aviation.json", "w") as f:
            json.dump(plugin2, f)

        plugins = plugin_loader.discover_plugins()

        assert len(plugins) == 2
        plugin_ids = [p["id"] for p in plugins]
        assert "TF_CUSTOM_AUTOMOTIVE_V1" in plugin_ids
        assert "TF_CUSTOM_AVIATION_V1" in plugin_ids

    def test_discover_plugins_skips_malformed_json(self, plugin_loader, temp_plugin_dir, capsys):
        """Test plugin discovery skips malformed JSON files."""
        # Create valid plugin
        valid_plugin = {
            "id": "TF_CUSTOM_VALID_V1",
            "name": "Valid Plugin",
            "version": "1.0.0",
            "controls": [{"id": "TF-CUSTOM-001", "title": "Test", "description": "Test"}],
        }
        with open(temp_plugin_dir / "valid.json", "w") as f:
            json.dump(valid_plugin, f)

        # Create malformed JSON file
        with open(temp_plugin_dir / "malformed.json", "w") as f:
            f.write("{invalid json")

        plugins = plugin_loader.discover_plugins()

        # Should find only the valid plugin
        assert len(plugins) == 1
        assert plugins[0]["id"] == "TF_CUSTOM_VALID_V1"

        # Check warning was printed
        captured = capsys.readouterr()
        assert "Warning: Skipping invalid JSON file" in captured.out

    def test_load_plugin_success(self, plugin_loader, temp_plugin_dir, valid_plugin_data):
        """Test loading a valid plugin."""
        # Create plugin file
        plugin_file = temp_plugin_dir / "medical.json"
        with open(plugin_file, "w") as f:
            json.dump(valid_plugin_data, f)

        # Load plugin
        loaded_data = plugin_loader.load_plugin("TF_CUSTOM_MEDICAL_V1")

        assert loaded_data["id"] == "TF_CUSTOM_MEDICAL_V1"
        assert loaded_data["name"] == "Medical Device Security Baseline"
        assert len(loaded_data["controls"]) == 2

    def test_load_plugin_not_found(self, plugin_loader):
        """Test loading non-existent plugin raises error."""
        with pytest.raises(PluginError, match="Plugin 'TF_CUSTOM_NONEXISTENT_V1' not found"):
            plugin_loader.load_plugin("TF_CUSTOM_NONEXISTENT_V1")

    def test_load_plugin_invalid_json(self, plugin_loader, temp_plugin_dir, capsys):
        """Test loading plugin with invalid JSON."""
        # Create malformed plugin
        plugin_file = temp_plugin_dir / "TF_CUSTOM_BROKEN_V1.json"
        with open(plugin_file, "w") as f:
            f.write("{invalid json")

        # Discover first - malformed JSON will be skipped with warning
        plugins = plugin_loader.discover_plugins()

        # Should not find any plugins (malformed JSON was skipped)
        assert len(plugins) == 0

        # Check warning was printed
        captured = capsys.readouterr()
        assert "Warning: Skipping invalid JSON file" in captured.out

        # Trying to load the skipped plugin should fail
        with pytest.raises(PluginError, match="Plugin 'TF_CUSTOM_BROKEN_V1' not found"):
            plugin_loader.load_plugin("TF_CUSTOM_BROKEN_V1")

    def test_validate_plugin_missing_required_fields(self, plugin_loader, temp_plugin_dir):
        """Test validation fails with missing required fields."""
        # Plugin missing 'version' field
        invalid_plugin = {
            "id": "TF_CUSTOM_INVALID_V1",
            "name": "Invalid Plugin",
            # "version": "1.0.0",  # Missing!
            "controls": [],
        }

        plugin_file = temp_plugin_dir / "invalid.json"
        with open(plugin_file, "w") as f:
            json.dump(invalid_plugin, f)

        plugin_loader.discover_plugins()

        with pytest.raises(PluginError, match="Missing required fields: version"):
            plugin_loader.load_plugin("TF_CUSTOM_INVALID_V1")

    def test_validate_plugin_invalid_id_format(self, plugin_loader, temp_plugin_dir):
        """Test validation fails with invalid ID format."""
        # Plugin ID doesn't start with TF_CUSTOM_
        invalid_plugin = {
            "id": "MY_CUSTOM_BASELINE_V1",  # Invalid!
            "name": "My Baseline",
            "version": "1.0.0",
            "controls": [{"id": "MC-001", "title": "Test", "description": "Test"}],
        }

        plugin_file = temp_plugin_dir / "invalid_id.json"
        with open(plugin_file, "w") as f:
            json.dump(invalid_plugin, f)

        plugin_loader.discover_plugins()

        with pytest.raises(PluginError, match="Plugin ID must start with 'TF_CUSTOM_'"):
            plugin_loader.load_plugin("MY_CUSTOM_BASELINE_V1")

    def test_validate_plugin_invalid_version(self, plugin_loader, temp_plugin_dir):
        """Test validation fails with invalid version format."""
        invalid_plugin = {
            "id": "TF_CUSTOM_BADVERSION_V1",
            "name": "Bad Version",
            "version": "v1.0",  # Invalid semver!
            "controls": [{"id": "BV-001", "title": "Test", "description": "Test"}],
        }

        plugin_file = temp_plugin_dir / "bad_version.json"
        with open(plugin_file, "w") as f:
            json.dump(invalid_plugin, f)

        plugin_loader.discover_plugins()

        with pytest.raises(PluginError, match="Invalid version format"):
            plugin_loader.load_plugin("TF_CUSTOM_BADVERSION_V1")

    def test_validate_plugin_empty_controls(self, plugin_loader, temp_plugin_dir):
        """Test validation fails with empty controls array."""
        invalid_plugin = {
            "id": "TF_CUSTOM_NOCONTROLS_V1",
            "name": "No Controls",
            "version": "1.0.0",
            "controls": [],  # Empty!
        }

        plugin_file = temp_plugin_dir / "no_controls.json"
        with open(plugin_file, "w") as f:
            json.dump(invalid_plugin, f)

        plugin_loader.discover_plugins()

        with pytest.raises(PluginError, match="must contain at least one control"):
            plugin_loader.load_plugin("TF_CUSTOM_NOCONTROLS_V1")

    def test_validate_plugin_invalid_control_structure(self, plugin_loader, temp_plugin_dir):
        """Test validation fails with invalid control structure."""
        invalid_plugin = {
            "id": "TF_CUSTOM_BADCONTROL_V1",
            "name": "Bad Control",
            "version": "1.0.0",
            "controls": [
                {
                    "id": "BC-001",
                    # "title": "Missing Title",  # Missing!
                    "description": "Test",
                }
            ],
        }

        plugin_file = temp_plugin_dir / "bad_control.json"
        with open(plugin_file, "w") as f:
            json.dump(invalid_plugin, f)

        plugin_loader.discover_plugins()

        with pytest.raises(PluginError, match="Control #1 missing required fields: title"):
            plugin_loader.load_plugin("TF_CUSTOM_BADCONTROL_V1")

    def test_is_valid_semver(self, plugin_loader):
        """Test semantic version validation."""
        assert plugin_loader._is_valid_semver("1.0.0") is True
        assert plugin_loader._is_valid_semver("2.1.3") is True
        assert plugin_loader._is_valid_semver("10.20.30") is True

        assert plugin_loader._is_valid_semver("v1.0.0") is False
        assert plugin_loader._is_valid_semver("1.0") is False
        assert plugin_loader._is_valid_semver("1.0.0.0") is False
        assert plugin_loader._is_valid_semver("1.0.x") is False

    @pytest.mark.parametrize(
        "version",
        [
            "\N{ARABIC-INDIC DIGIT ONE}.0.0",
            "1.0.\N{FULLWIDTH DIGIT ZERO}",
            " 1.0.0",
            "1.0.0\n",
            "1. 0.0",
            "+1.0.0",
            "1_0.0.0",
            "1..0",
            100,
        ],
    )
    def test_semver_needs_ascii_digits_and_nothing_else(self, plugin_loader, version):
        assert plugin_loader._is_valid_semver(version) is False

    @pytest.mark.parametrize(
        ("fields", "message"),
        [
            ({"id": "TF_CUSTOM_B[blink]"}, "Plugin ID must start with 'TF_CUSTOM_'"),
            ({"id": "TF_CUSTOM_lower_V1"}, "Plugin ID must start with 'TF_CUSTOM_'"),
            ({"id": "TF_CUSTOM_"}, "Plugin ID must start with 'TF_CUSTOM_'"),
            ({"id": "TF_CUSTOM_X_V1\n"}, "Plugin ID must start with 'TF_CUSTOM_'"),
            ({"id": 7}, "Plugin ID must start with 'TF_CUSTOM_'"),
            ({"name": "Name\x1b[31m"}, "Field 'name'"),
            ({"name": 7}, "Field 'name'"),
            ({"description": "DESC\x1b]8;;https://example.invalid\x07"}, "Field 'description'"),
            ({"description": "a‮b"}, "Field 'description'"),
            ({"version": "1.0.0\x1b[2K"}, "Invalid version format"),
        ],
    )
    def test_validate_plugin_rejects_unsafe_fields(self, plugin_loader, fields, message):
        plugin = {
            "id": "TF_CUSTOM_SAFE_V1",
            "name": "Safe",
            "version": "1.0.0",
            "controls": [{"id": "TF-CUSTOM-001", "title": "Title", "description": "Text"}],
            **fields,
        }

        with pytest.raises(PluginError, match=message) as raised:
            plugin_loader._validate_plugin_structure(plugin, Path("plugin.json"))

        assert "\x1b" not in str(raised.value)

    @pytest.mark.parametrize(
        ("control", "message"),
        [
            ({"id": "TF-[bold]CID"}, "Control #1 ID"),
            ({"id": "TF CUSTOM 001"}, "Control #1 ID"),
            ({"id": ""}, "Control #1 ID"),
            ({"id": 1}, "Control #1 ID"),
            (
                {"title": "[link=https://example.invalid]T[/link]\x1b[2K"},
                "Control #1 field 'title'",
            ),
            ({"title": "line\nForged"}, "Control #1 field 'title'"),
            ({"description": "line\n\x1b[2KForged"}, "Control #1 field 'description'"),
            ({"description": "a⁦b"}, "Control #1 field 'description'"),
        ],
    )
    def test_validate_plugin_rejects_unsafe_control_fields(self, plugin_loader, control, message):
        plugin = {
            "id": "TF_CUSTOM_SAFE_V1",
            "name": "Safe",
            "version": "1.0.0",
            "controls": [
                {"id": "TF-CUSTOM-001", "title": "Title", "description": "Text", **control}
            ],
        }

        with pytest.raises(PluginError, match=message) as raised:
            plugin_loader._validate_plugin_structure(plugin, Path("plugin.json"))

        assert "\x1b" not in str(raised.value)

    def test_validate_plugin_accepts_markup_free_of_control_characters(self, plugin_loader):
        plugin = {
            "id": "TF_CUSTOM_SAFE_2_V1",
            "name": "[bold]Name[/bold]",
            "version": "10.20.30",
            "description": "Société [x]",
            "controls": [{"id": "Org.Med_01-a", "title": "[x] Title", "description": "Text"}],
        }

        plugin_loader._validate_plugin_structure(plugin, Path("plugin.json"))

    def test_validate_plugin_accepts_multiline_and_null_descriptions(self, plugin_loader):
        # Commands print descriptions through safe_text, which keeps them on one line
        plugin = {
            "id": "TF_CUSTOM_SAFE_3_V1",
            "name": "Name",
            "version": "1.0.0",
            "description": None,
            "controls": [
                {"id": "C-1", "title": "Title", "description": "First line\n\tSecond line\r\n"},
                {"id": "C-2", "title": "Title", "description": None},
            ],
        }

        plugin_loader._validate_plugin_structure(plugin, Path("plugin.json"))

    def test_get_plugin_path(self, plugin_loader, temp_plugin_dir, valid_plugin_data):
        """Test getting plugin filesystem path."""
        plugin_file = temp_plugin_dir / "medical.json"
        with open(plugin_file, "w") as f:
            json.dump(valid_plugin_data, f)

        plugin_loader.discover_plugins()

        path = plugin_loader.get_plugin_path("TF_CUSTOM_MEDICAL_V1")
        assert path == plugin_file

    def test_get_plugin_path_not_found(self, plugin_loader):
        """Test getting path for non-existent plugin."""
        path = plugin_loader.get_plugin_path("TF_CUSTOM_NONEXISTENT_V1")
        assert path is None

    def test_create_plugin_template(self, plugin_loader, tmp_path):
        """Test creating plugin template file."""
        output_file = tmp_path / "template.json"

        plugin_loader.create_plugin_template(
            plugin_id="TF_CUSTOM_EXAMPLE_V1", name="Example Baseline", output_path=output_file
        )

        assert output_file.exists()

        # Verify template content
        with open(output_file) as f:
            template = json.load(f)

        assert template["id"] == "TF_CUSTOM_EXAMPLE_V1"
        assert template["name"] == "Example Baseline"
        assert template["version"] == "1.0.0"
        assert len(template["controls"]) == 1
        assert template["controls"][0]["id"] == "TF-CUSTOM-001"

    def test_create_plugin_template_write_error(self, plugin_loader, tmp_path):
        """Test template creation failure."""
        # Try to write to read-only location
        output_file = tmp_path / "readonly" / "template.json"

        with pytest.raises(PluginError, match="Failed to create plugin template"):
            plugin_loader.create_plugin_template(
                plugin_id="TF_CUSTOM_FAIL_V1", name="Fail", output_path=output_file
            )
