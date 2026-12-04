# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Validation engine and control checkers.

TechFacts loads data from pre-generated SBOM/VEX files for validation.
"""

from techfacts.validation.engine import (
    CheckResult,
    ControlChecker,
    ControlCheckResult,
    DeviationCollector,
    ValidationEngine,
    ValidationResult,
)
from techfacts.validation.file_loaders import (
    SystemInventory,
    build_inventory_from_files,
    build_inventory_from_multiple_boms,
    load_network_data_from_file,
    load_sbom_from_file,
    load_vex_from_file,
)
from techfacts.validation.interactive import InteractiveDeviationCollector

__all__ = [
    # Core validation
    "CheckResult",
    "ControlChecker",
    "ControlCheckResult",
    "DeviationCollector",
    "InteractiveDeviationCollector",
    "ValidationEngine",
    "ValidationResult",
    # File loaders (v2.0)
    "SystemInventory",
    "build_inventory_from_files",
    "build_inventory_from_multiple_boms",
    "load_sbom_from_file",
    "load_vex_from_file",
    "load_network_data_from_file",
]
