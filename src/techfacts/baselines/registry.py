# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Baseline registry loader and management for TechFacts."""

import importlib.resources
import json
from pathlib import Path
from typing import Any

from techfacts.baselines.plugin_loader import PluginError, PluginLoader
from techfacts.cli.terminal import safe_lines, safe_plain
from techfacts.exceptions import BaselineError


class BaselineControl:
    """Represents a single security control from a baseline."""

    def __init__(
        self,
        control_id: str,
        category: str,
        title: str,
        description: str,
        severity: str,
        refs: list[str] | None = None,
        check_logic: str | None = None,
        params: dict[str, Any] | None = None,
        expected_value: str | None = None,
    ) -> None:
        self.control_id = control_id
        self.category = category
        self.title = title
        self.description = description
        self.severity = severity
        self.refs = refs or []
        self.check_logic = check_logic
        self.params = params or {}
        self.expected_value = expected_value

    def __repr__(self) -> str:
        return f"<BaselineControl {self.control_id}: {self.title}>"

    def to_dict(self) -> dict[str, Any]:
        """Convert control to dictionary representation."""
        return {
            "control_id": self.control_id,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "refs": self.refs,
            "check_logic": self.check_logic,
            "params": self.params,
            "expected_value": self.expected_value,
        }


class Baseline:
    """
    Represents a complete security baseline profile.

    Handles inheritance from parent profiles and provides access to all controls.
    """

    def __init__(
        self,
        baseline_id: str,
        name: str,
        version: str,
        description: str,
        maintainer: str,
        effective_date: str,
        controls: dict[str, BaselineControl],
        parent_profile: str | None = None,
    ) -> None:
        self.baseline_id = baseline_id
        self.name = name
        self.version = version
        self.description = description
        self.maintainer = maintainer
        self.effective_date = effective_date
        self.controls = controls
        self.parent_profile = parent_profile
        self._resolved_controls: dict[str, BaselineControl] | None = None

    def __repr__(self) -> str:
        return f"<Baseline {self.baseline_id} v{self.version}>"

    def get_control(self, control_id: str) -> BaselineControl | None:
        """
        Get a specific control by ID.

        Args:
            control_id: Control identifier (e.g., TF-CORE-001)

        Returns:
            BaselineControl if found, None otherwise
        """
        return self.controls.get(control_id)

    def get_all_controls(self) -> dict[str, BaselineControl]:
        """
        Get all controls including inherited ones (if parent_profile is resolved).

        Returns:
            Dictionary mapping control IDs to BaselineControl objects
        """
        if self._resolved_controls is not None:
            return self._resolved_controls
        return self.controls

    def set_resolved_controls(self, resolved_controls: dict[str, BaselineControl]) -> None:
        """
        Set the resolved controls after parent inheritance resolution.

        Args:
            resolved_controls: Complete control set including inherited controls
        """
        self._resolved_controls = resolved_controls

    def get_controls_by_category(self, category: str) -> list[BaselineControl]:
        """
        Get all controls in a specific category.

        Args:
            category: Category name (e.g., IAM, NETWORK, HARDENING)

        Returns:
            List of controls in the specified category
        """
        return [
            control
            for control in self.get_all_controls().values()
            if control.category.upper() == category.upper()
        ]


class BaselineRegistry:
    """
    Manages loading and accessing TechFacts baseline profiles.

    Handles baseline inheritance resolution and provides caching for performance.
    """

    def __init__(self, registry_path: Path | None = None, load_plugins: bool = True) -> None:
        """
        Initialize the baseline registry.

        Args:
            registry_path: Path to the registry directory. If None, uses bundled registry.
            load_plugins: Whether to load custom plugins from ~/.techfacts/baselines/
        """
        self.registry_path = registry_path or self.get_bundled_registry_path()
        self._baselines: dict[str, Baseline] = {}
        self._plugin_loader: PluginLoader | None = None
        # IDs of baselines loaded from plugin files, which inheritance may drop
        self._plugin_ids: set[str] = set()
        self.load_plugins = load_plugins
        self._load_all_baselines()

    @staticmethod
    def get_bundled_registry_path() -> Path:
        """Get the path to the bundled baseline registry.

        Uses importlib.resources so this resolves correctly whether techfacts
        is running from an editable checkout, a normal wheel install, or
        inside Pyodide's virtual filesystem (all three mount the package as
        real files, not a zip, so this returns a genuine pathlib.Path).
        """
        return Path(str(importlib.resources.files("techfacts") / "registry" / "core"))

    def _load_all_baselines(self) -> None:
        """
        Load all baseline JSON files from the registry directory and plugins.

        Raises:
            BaselineError: If registry directory doesn't exist or baselines can't be loaded
        """
        if not self.registry_path.exists():
            raise BaselineError(
                f"Registry path does not exist: {self.registry_path}. "
                "Ensure baseline files are properly installed."
            )

        # Sorted so list_baselines() returns the same order on every platform
        json_files = sorted(self.registry_path.glob("*.json"))
        if not json_files:
            raise BaselineError(f"No baseline JSON files found in {self.registry_path}")

        # Load built-in baselines
        for json_file in json_files:
            try:
                baseline = self._load_baseline_file(json_file)
                self._baselines[baseline.baseline_id] = baseline
            except Exception as e:
                raise BaselineError(f"Failed to load baseline from {json_file}: {e}") from e

        # Load custom plugins if enabled
        if self.load_plugins:
            self._load_plugins()

        # Resolve inheritance after all baselines are loaded
        self._resolve_inheritance()

    def _load_plugins(self) -> None:
        """
        Load custom baseline plugins from ~/.techfacts/baselines/

        Plugins are loaded in addition to built-in baselines. Plugins cannot
        override built-in baselines (TF_CORE_*, TF_CRYPTO_*, etc).
        """
        try:
            self._plugin_loader = PluginLoader()
            plugins = self._plugin_loader.discover_plugins()

            if plugins:
                print(f"[Plugin System] Discovered {len(plugins)} custom baseline(s)")

            # Plugin ids, versions and errors come from plugin files: print them as text
            for plugin_info in plugins:
                plugin_id = plugin_info["id"]

                # Prevent plugins from overriding built-in baselines
                if plugin_id in self._baselines:
                    print(
                        f"[Plugin System] Skipping plugin '{safe_plain(plugin_id)}' - "
                        f"cannot override built-in baseline"
                    )
                    continue

                try:
                    # Load plugin data
                    plugin_data = self._plugin_loader.load_plugin(plugin_id)

                    # Convert plugin to Baseline object
                    plugin_baseline = self._plugin_to_baseline(plugin_data)

                    # Add to registry
                    self._baselines[plugin_id] = plugin_baseline
                    self._plugin_ids.add(plugin_id)

                    print(
                        f"[Plugin System] Loaded plugin: {safe_plain(plugin_id)} "
                        f"v{safe_plain(plugin_info['version'])} "
                        f"({plugin_info['total_controls']} controls)"
                    )

                except PluginError as e:
                    print(
                        f"[Plugin System] Failed to load plugin '{safe_plain(plugin_id)}': "
                        f"{safe_lines(str(e))}"
                    )
                    continue

        except Exception as e:
            # Plugin loading failures should not crash the registry
            print(f"[Plugin System] Plugin discovery failed: {safe_lines(str(e))}")

    def _plugin_to_baseline(self, plugin_data: dict[str, Any]) -> Baseline:
        """
        Convert plugin JSON data to Baseline object.

        Args:
            plugin_data: Plugin baseline data (validated by PluginLoader)

        Returns:
            Baseline object
        """
        baseline_id = plugin_data["id"]
        name = plugin_data["name"]
        version = plugin_data["version"]
        description = plugin_data.get("description", "")
        author = plugin_data.get("author", "Community Plugin")
        effective_date = plugin_data.get("effective_date", "2026-01-01")

        # Convert controls to BaselineControl objects
        controls = {}
        for control_data in plugin_data.get("controls", []):
            control = BaselineControl(
                control_id=control_data["id"],
                category=control_data.get("category", "CUSTOM"),
                title=control_data["title"],
                description=control_data["description"],
                severity=control_data.get("severity", "medium"),
                refs=control_data.get("references", []),
                check_logic=control_data.get("check_logic"),
                params=control_data.get("params", {}),
                expected_value=control_data.get("expected_value"),
            )
            controls[control.control_id] = control

        return Baseline(
            baseline_id=baseline_id,
            name=name,
            version=version,
            description=description,
            maintainer=author,
            effective_date=effective_date,
            controls=controls,
            parent_profile=plugin_data.get("inherits_from"),
        )

    def _load_baseline_file(self, file_path: Path) -> Baseline:
        """
        Load a single baseline JSON file.

        Args:
            file_path: Path to the baseline JSON file

        Returns:
            Parsed Baseline object

        Raises:
            BaselineError: If file is invalid or cannot be parsed
        """
        try:
            with open(file_path, encoding="utf-8") as f:
                data = json.load(f)
        except json.JSONDecodeError as e:
            raise BaselineError(f"Invalid JSON in {file_path}: {e}") from e

        # Validate required fields
        required_fields = ["id", "name", "version", "description", "maintainer", "controls"]
        missing_fields = [field for field in required_fields if field not in data]
        if missing_fields:
            raise BaselineError(f"Baseline {file_path} missing required fields: {missing_fields}")

        # Parse controls
        controls = {}
        for control_id, control_data in data.get("controls", {}).items():
            controls[control_id] = BaselineControl(
                control_id=control_id,
                category=control_data.get("category", "UNKNOWN"),
                title=control_data.get("title", ""),
                description=control_data.get("description", ""),
                severity=control_data.get("severity", "MEDIUM"),
                refs=control_data.get("refs", []),
                check_logic=control_data.get("check_logic"),
                params=control_data.get("params", {}),
                expected_value=control_data.get("expected_value"),
            )

        return Baseline(
            baseline_id=data["id"],
            name=data["name"],
            version=data["version"],
            description=data["description"],
            maintainer=data["maintainer"],
            effective_date=data.get("effective_date", ""),
            controls=controls,
            parent_profile=data.get("parent_profile"),
        )

    def _resolve_inheritance(self) -> None:
        """
        Resolve parent profile inheritance for all baselines.

        Child baselines inherit all controls from their parent, with child controls
        overriding parent controls if they share the same ID. A plugin whose
        parent is missing or whose chain forms a cycle is dropped with a
        warning, as a plugin that fails validation is; a built-in baseline
        with a broken chain still raises BaselineError.
        """
        for baseline_id in list(self._baselines):
            baseline = self._baselines.get(baseline_id)
            if baseline is None or not baseline.parent_profile:
                continue
            try:
                resolved_controls = self._get_inherited_controls(baseline)
            except BaselineError as e:
                if baseline_id not in self._plugin_ids:
                    raise
                del self._baselines[baseline_id]
                # The message quotes plugin file text
                print(
                    f"[Plugin System] Failed to load plugin '{safe_plain(baseline_id)}': "
                    f"{safe_plain(e)}"
                )
                continue
            baseline.set_resolved_controls(resolved_controls)

    def _get_inherited_controls(
        self, baseline: Baseline, chain: tuple[str, ...] = ()
    ) -> dict[str, BaselineControl]:
        """
        Recursively resolve inherited controls from parent profiles.

        Args:
            baseline: The baseline to resolve inheritance for
            chain: IDs of the baselines that inherit from ``baseline``, nearest last

        Returns:
            Complete control set including inherited controls

        Raises:
            BaselineError: If parent profile is not found or circular dependency detected
        """
        if not baseline.parent_profile:
            return baseline.controls.copy()

        chain = (*chain, baseline.baseline_id)
        if baseline.parent_profile in chain:
            path = " -> ".join(safe_plain(item) for item in (*chain, baseline.parent_profile))
            raise BaselineError(f"Inheritance cycle: {path}")

        parent = self._baselines.get(baseline.parent_profile)
        if not parent:
            raise BaselineError(
                f"Parent profile '{safe_plain(baseline.parent_profile)}' not found for "
                f"baseline '{safe_plain(baseline.baseline_id)}'"
            )

        # Get parent's resolved controls (handles recursive inheritance)
        parent_controls = self._get_inherited_controls(parent, chain)

        # Merge: child controls override parent controls
        resolved = parent_controls.copy()
        resolved.update(baseline.controls)

        return resolved

    def get_baseline(self, baseline_id: str) -> Baseline | None:
        """
        Get a baseline by its ID.

        Args:
            baseline_id: Baseline identifier (e.g., TF_CORE_V1)

        Returns:
            Baseline object if found, None otherwise
        """
        return self._baselines.get(baseline_id)

    def list_baselines(self) -> list[str]:
        """
        List all available baseline IDs.

        Returns:
            List of baseline identifiers
        """
        return list(self._baselines.keys())

    def get_control(self, baseline_id: str, control_id: str) -> BaselineControl | None:
        """
        Get a specific control from a baseline.

        Args:
            baseline_id: Baseline identifier
            control_id: Control identifier

        Returns:
            BaselineControl if found, None otherwise
        """
        baseline = self.get_baseline(baseline_id)
        if baseline:
            return baseline.get_control(control_id)
        return None
