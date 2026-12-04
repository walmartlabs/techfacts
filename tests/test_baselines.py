# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for baseline registry loading and inheritance."""

import json

import pytest

from techfacts.baselines import Baseline, BaselineControl, BaselineRegistry
from techfacts.exceptions import BaselineError


@pytest.fixture
def temp_registry_path(tmp_path):
    """Create a temporary registry directory with test baseline files."""
    registry_dir = tmp_path / "registry"
    registry_dir.mkdir()

    # Create a parent baseline
    parent_baseline = {
        "id": "TEST_PARENT_V1",
        "name": "Test Parent Baseline",
        "version": "1.0.0",
        "description": "Parent baseline for testing",
        "maintainer": "Test Suite",
        "controls": {
            "TEST-001": {
                "category": "NETWORK",
                "title": "Test Control 1",
                "description": "Parent control",
                "severity": "HIGH",
            },
            "TEST-002": {
                "category": "IAM",
                "title": "Test Control 2",
                "description": "Another parent control",
                "severity": "MEDIUM",
            },
        },
    }

    # Create a child baseline that inherits from parent
    child_baseline = {
        "id": "TEST_CHILD_V1",
        "name": "Test Child Baseline",
        "version": "1.0.0",
        "description": "Child baseline for testing",
        "maintainer": "Test Suite",
        "parent_profile": "TEST_PARENT_V1",
        "controls": {
            "TEST-003": {
                "category": "HARDENING",
                "title": "Test Control 3",
                "description": "Child-specific control",
                "severity": "CRITICAL",
            },
        },
    }

    (registry_dir / "test-parent-v1.json").write_text(json.dumps(parent_baseline))
    (registry_dir / "test-child-v1.json").write_text(json.dumps(child_baseline))

    return registry_dir


def test_baseline_control_creation():
    """Test BaselineControl object creation."""
    control = BaselineControl(
        control_id="TEST-001",
        category="NETWORK",
        title="Test Control",
        description="Test description",
        severity="HIGH",
        refs=["CIS 1.1"],
    )

    assert control.control_id == "TEST-001"
    assert control.category == "NETWORK"
    assert control.severity == "HIGH"
    assert "CIS 1.1" in control.refs


def test_baseline_creation():
    """Test Baseline object creation."""
    controls = {
        "TEST-001": BaselineControl(
            control_id="TEST-001",
            category="NETWORK",
            title="Test",
            description="Test",
            severity="HIGH",
        )
    }

    baseline = Baseline(
        baseline_id="TEST_V1",
        name="Test Baseline",
        version="1.0.0",
        description="Test",
        maintainer="Test",
        effective_date="2026-01-01",
        controls=controls,
    )

    assert baseline.baseline_id == "TEST_V1"
    assert len(baseline.controls) == 1
    assert baseline.get_control("TEST-001") is not None


def test_baseline_registry_loading(temp_registry_path):
    """Test loading baselines from a directory."""
    registry = BaselineRegistry(registry_path=temp_registry_path)

    assert "TEST_PARENT_V1" in registry.list_baselines()
    assert "TEST_CHILD_V1" in registry.list_baselines()

    parent = registry.get_baseline("TEST_PARENT_V1")
    assert parent is not None
    assert len(parent.controls) == 2


def test_baseline_inheritance_resolution(temp_registry_path):
    """Test that child baselines inherit parent controls."""
    registry = BaselineRegistry(registry_path=temp_registry_path)

    child = registry.get_baseline("TEST_CHILD_V1")
    assert child is not None

    # Child should have its own control plus inherited controls
    all_controls = child.get_all_controls()
    assert len(all_controls) == 3  # 2 from parent + 1 from child

    # Verify inherited controls are present
    assert "TEST-001" in all_controls
    assert "TEST-002" in all_controls
    assert "TEST-003" in all_controls


def test_baseline_get_controls_by_category(temp_registry_path):
    """Test filtering controls by category."""
    registry = BaselineRegistry(registry_path=temp_registry_path)

    child = registry.get_baseline("TEST_CHILD_V1")
    network_controls = child.get_controls_by_category("NETWORK")

    assert len(network_controls) == 1
    assert network_controls[0].control_id == "TEST-001"


def test_baseline_registry_missing_parent(tmp_path):
    """Test error handling when parent profile is missing."""
    registry_dir = tmp_path / "registry"
    registry_dir.mkdir()

    # Create child without parent
    child_baseline = {
        "id": "ORPHAN_V1",
        "name": "Orphan Baseline",
        "version": "1.0.0",
        "description": "Has missing parent",
        "maintainer": "Test",
        "parent_profile": "MISSING_PARENT_V1",
        "controls": {},
    }

    (registry_dir / "orphan-v1.json").write_text(json.dumps(child_baseline))

    with pytest.raises(BaselineError, match="Parent profile .* not found"):
        BaselineRegistry(registry_path=registry_dir)


def test_baseline_registry_invalid_json(tmp_path):
    """Test error handling for invalid JSON files."""
    registry_dir = tmp_path / "registry"
    registry_dir.mkdir()

    (registry_dir / "invalid.json").write_text("not valid json {")

    with pytest.raises(BaselineError, match="Invalid JSON"):
        BaselineRegistry(registry_path=registry_dir)


def test_baseline_registry_missing_required_fields(tmp_path):
    """Test error handling for baselines missing required fields."""
    registry_dir = tmp_path / "registry"
    registry_dir.mkdir()

    incomplete_baseline = {
        "id": "INCOMPLETE_V1",
        "name": "Incomplete",
        # Missing version, description, maintainer, controls
    }

    (registry_dir / "incomplete.json").write_text(json.dumps(incomplete_baseline))

    with pytest.raises(BaselineError, match="missing required fields"):
        BaselineRegistry(registry_path=registry_dir)
