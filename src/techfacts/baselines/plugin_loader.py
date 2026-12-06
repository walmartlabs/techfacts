# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""

Plugin Loader - Load custom baselines from user directories.

This module enables the TechFacts plugin system, allowing users to:
1. Create custom baseline JSON files in ~/.techfacts/baselines/
2. Load custom baselines alongside built-in baselines
3. Validate custom baselines against JSON schema
4. Discover available plugins via CLI

Plugin Directory Structure:
```
~/.techfacts/
├── baselines/
│   ├── TF_CUSTOM_MEDICAL_V1.json
│   ├── TF_CUSTOM_AVIATION_V1.json
│   └── TF_CUSTOM_AUTOMOTIVE_V1.json
└── cache/
    └── (remote baseline cache)
```

Example Usage:
```python
from techfacts.baselines.plugin_loader import PluginLoader

loader = PluginLoader()
plugins = loader.discover_plugins()
print(f"Found {len(plugins)} custom baselines")

baseline = loader.load_plugin("TF_CUSTOM_MEDICAL_V1")
print(f"Loaded: {baseline['id']} v{baseline['version']}")
```
"""

import json
import re
from pathlib import Path
from typing import Any

from techfacts.cli.terminal import _UNSAFE, safe_plain
from techfacts.exceptions import TechFactsError

# Commands print plugin and control IDs, so they hold no markup or control characters
PLUGIN_ID_PATTERN = re.compile(r"TF_CUSTOM_[A-Z0-9_]+")
CONTROL_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]+")
_SEMVER_PATTERN = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")


class PluginError(TechFactsError):
    """Raised when plugin loading or validation fails."""

    pass


class PluginLoader:
    """
    Load and validate custom baseline plugins from user directories.

    Attributes:
        plugin_dir: Path to user's plugin directory (~/.techfacts/baselines/)
        discovered_plugins: Cache of discovered plugin metadata
    """

    def __init__(self, plugin_dir: Path | None = None):
        """
        Initialize plugin loader.

        Args:
            plugin_dir: Custom plugin directory (default: ~/.techfacts/baselines/)
        """
        if plugin_dir:
            self.plugin_dir = plugin_dir
        else:
            # Default: ~/.techfacts/baselines/
            home = Path.home()
            self.plugin_dir = home / ".techfacts" / "baselines"

        self.discovered_plugins: dict[str, Path] = {}

    def discover_plugins(self) -> list[dict[str, Any]]:
        """
        Discover all available plugins in plugin directory.

        Returns:
            List of plugin metadata dictionaries:
            [
                {
                    "id": "TF_CUSTOM_MEDICAL_V1",
                    "name": "Medical Device Security Baseline",
                    "version": "1.0.0",
                    "path": "/home/user/.techfacts/baselines/TF_CUSTOM_MEDICAL_V1.json"
                },
                ...
            ]

        Raises:
            PluginError: If plugin directory doesn't exist or is not readable
        """
        if not self.plugin_dir.exists():
            # Plugin directory doesn't exist - no plugins available
            return []

        if not self.plugin_dir.is_dir():
            raise PluginError(f"Plugin path exists but is not a directory: {self.plugin_dir}")

        plugins = []
        self.discovered_plugins = {}

        # Scan for JSON files in plugin directory
        for plugin_file in self.plugin_dir.glob("*.json"):
            try:
                # Load plugin metadata (without full validation)
                with open(plugin_file) as f:
                    plugin_data = json.load(f)

                # Extract required fields
                plugin_id = plugin_data.get("id", plugin_file.stem)
                plugin_name = plugin_data.get("name", plugin_id)
                plugin_version = plugin_data.get("version", "0.0.0")

                # Cache plugin path
                self.discovered_plugins[plugin_id] = plugin_file

                # Add to discovery list
                plugins.append(
                    {
                        "id": plugin_id,
                        "name": plugin_name,
                        "version": plugin_version,
                        "path": str(plugin_file),
                        "author": plugin_data.get("author", "Unknown"),
                        "description": plugin_data.get("description", ""),
                        "total_controls": len(plugin_data.get("controls", [])),
                    }
                )

            except json.JSONDecodeError as e:
                # Skip malformed JSON files
                print(safe_plain(f"Warning: Skipping invalid JSON file: {plugin_file} ({e})"))
                continue
            except Exception as e:
                # Skip files with unexpected errors
                print(safe_plain(f"Warning: Error reading plugin {plugin_file}: {e}"))
                continue

        return plugins

    def load_plugin(self, plugin_id: str) -> dict[str, Any]:
        """
        Load and validate a custom baseline plugin.

        Args:
            plugin_id: Plugin identifier (e.g., "TF_CUSTOM_MEDICAL_V1")

        Returns:
            Plugin baseline data (validated JSON)

        Raises:
            PluginError: If plugin not found or validation fails
        """
        # Discover plugins if not already cached
        if not self.discovered_plugins:
            self.discover_plugins()

        # Check if plugin exists
        if plugin_id not in self.discovered_plugins:
            raise PluginError(
                f"Plugin '{safe_plain(plugin_id)}' not found. "
                f"Available plugins: {safe_plain(', '.join(self.discovered_plugins.keys()))}"
            )

        plugin_file = self.discovered_plugins[plugin_id]

        try:
            with open(plugin_file) as f:
                plugin_data: dict[str, Any] = json.load(f)
        except json.JSONDecodeError as e:
            raise PluginError(
                f"Invalid JSON in plugin file: {safe_plain(plugin_file)}\nError: {safe_plain(e)}"
            ) from e
        except Exception as e:
            raise PluginError(
                f"Failed to load plugin file: {safe_plain(plugin_file)}\nError: {safe_plain(e)}"
            ) from e

        # Validate plugin structure
        self._validate_plugin_structure(plugin_data, plugin_file)

        return plugin_data

    def _validate_plugin_structure(self, plugin_data: dict[str, Any], plugin_file: Path) -> None:
        """
        Validate custom baseline plugin structure.

        Args:
            plugin_data: Plugin baseline JSON data
            plugin_file: Path to plugin file (for error messages)

        Raises:
            PluginError: If plugin structure is invalid
        """
        # Required top-level fields
        required_fields = ["id", "name", "version", "controls"]
        missing_fields = [field for field in required_fields if field not in plugin_data]

        if missing_fields:
            raise PluginError(
                f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                f"Missing required fields: {', '.join(missing_fields)}\n"
                f"Expected structure:\n"
                f"{{\n"
                f'  "id": "TF_CUSTOM_EXAMPLE_V1",\n'
                f'  "name": "Custom Baseline Name",\n'
                f'  "version": "1.0.0",\n'
                f'  "controls": [...]\n'
                f"}}"
            )

        # Validate ID format: commands print the ID, and a tag or escape sequence
        # in it would restyle or rewrite the terminal
        plugin_id = plugin_data["id"]
        if not isinstance(plugin_id, str) or not PLUGIN_ID_PATTERN.fullmatch(plugin_id):
            raise PluginError(
                f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                f"Plugin ID must start with 'TF_CUSTOM_' followed by uppercase letters, "
                f"digits and underscores (got: {safe_plain(plugin_id)})\n"
                f"Example: TF_CUSTOM_MEDICAL_V1"
            )

        # Validate version format (semver)
        version = plugin_data["version"]
        if not self._is_valid_semver(version):
            raise PluginError(
                f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                f"Invalid version format: {safe_plain(version)}\n"
                f"Expected semantic versioning (e.g., 1.0.0, 2.1.3)"
            )

        if "name" in plugin_data:
            self._check_text(plugin_data["name"], "Field 'name'", plugin_file)
        if "description" in plugin_data:
            self._check_text(
                plugin_data["description"], "Field 'description'", plugin_file, description=True
            )

        # Validate controls array
        controls = plugin_data["controls"]
        if not isinstance(controls, list):
            raise PluginError(
                f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                f"Field 'controls' must be a list (got: {type(controls).__name__})"
            )

        if len(controls) == 0:
            raise PluginError(
                f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                f"Field 'controls' must contain at least one control"
            )

        # Validate each control structure
        for idx, control in enumerate(controls):
            if not isinstance(control, dict):
                raise PluginError(
                    f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                    f"Control #{idx + 1} must be a dictionary (got: {type(control).__name__})"
                )

            # Required control fields
            required_control_fields = ["id", "title", "description"]
            missing_control_fields = [
                field for field in required_control_fields if field not in control
            ]

            if missing_control_fields:
                raise PluginError(
                    f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                    f"Control #{idx + 1} missing required fields: {', '.join(missing_control_fields)}\n"
                    f"Expected control structure:\n"
                    f"{{\n"
                    f'  "id": "TF-CUSTOM-001",\n'
                    f'  "title": "Control Title",\n'
                    f'  "description": "Control description"\n'
                    f"}}"
                )

            control_id = control["id"]
            if not isinstance(control_id, str) or not CONTROL_ID_PATTERN.fullmatch(control_id):
                raise PluginError(
                    f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                    f"Control #{idx + 1} ID must contain only letters, digits, '.', '_' "
                    f"and '-' (got: {safe_plain(control_id)})"
                )

            label = f"Control #{idx + 1} field"
            self._check_text(control["title"], f"{label} 'title'", plugin_file)
            self._check_text(
                control["description"], f"{label} 'description'", plugin_file, description=True
            )

    @staticmethod
    def _check_text(
        value: object, label: str, plugin_file: Path, *, description: bool = False
    ) -> None:
        """Raise PluginError unless ``value`` is text free of control and bidirectional characters.

        Commands print these fields to the terminal, where such a character
        could move the cursor or reorder what the operator reads. A description
        may be null and may hold line breaks and tabs: commands print it
        through safe_text, which puts it on one line.
        """
        if description and value is None:
            return
        if not isinstance(value, str):
            raise PluginError(
                f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                f"{label} must be a string (got: {type(value).__name__})"
            )
        checked = (
            value.replace("\n", "").replace("\r", "").replace("\t", "") if description else value
        )
        if _UNSAFE.search(checked):
            raise PluginError(
                f"Plugin validation failed: {safe_plain(plugin_file)}\n"
                f"{label} contains a control, line break or bidirectional formatting "
                f"character (got: {safe_plain(value)})"
            )

    def _is_valid_semver(self, version: object) -> bool:
        """
        Validate semantic versioning format (major.minor.patch).

        Args:
            version: Version string to validate

        Returns:
            True if ``version`` is three runs of ASCII digits separated by dots
        """
        return isinstance(version, str) and _SEMVER_PATTERN.fullmatch(version) is not None

    def get_plugin_path(self, plugin_id: str) -> Path | None:
        """
        Get filesystem path for a plugin.

        Args:
            plugin_id: Plugin identifier

        Returns:
            Path to plugin file, or None if not found
        """
        if not self.discovered_plugins:
            self.discover_plugins()

        return self.discovered_plugins.get(plugin_id)

    def create_plugin_template(self, plugin_id: str, name: str, output_path: Path) -> None:
        """
        Generate a template JSON file for creating custom baselines.

        Args:
            plugin_id: Plugin identifier (e.g., TF_CUSTOM_MEDICAL_V1)
            name: Human-readable plugin name
            output_path: Where to write template file

        Raises:
            PluginError: If template generation fails
        """
        template = {
            "id": plugin_id,
            "name": name,
            "version": "1.0.0",
            "description": f"Custom baseline for {name}",
            "author": "Your Name",
            "tier": 1,
            "controls": [
                {
                    "id": "TF-CUSTOM-001",
                    "title": "Example Control",
                    "description": "This is an example security control",
                    "tier": 1,
                    "rationale": "Explain why this control is important",
                    "references": [
                        {"standard": "NIST 800-53", "control_id": "AC-1"},
                    ],
                    "params": {},
                }
            ],
        }

        try:
            with open(output_path, "w") as f:
                json.dump(template, f, indent=2)
        except Exception as e:
            raise PluginError(f"Failed to create plugin template: {output_path}\nError: {e}") from e
