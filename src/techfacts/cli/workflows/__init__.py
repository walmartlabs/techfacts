# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""TechFacts CLI Workflows - Modular business logic components.

This package contains reusable workflow modules extracted from the monolithic
generate.py CLI tool (Phase 1: Architecture Refactoring).

Modules:
    bom_loader: BOM file loading and classification
    validation_runner: Baseline validation orchestration
    artifact_builder: TechFacts artifact construction

Design Philosophy:
    - Single Responsibility: Each workflow handles one concern
    - Testability: Pure functions with clear inputs/outputs
    - Reusability: Can be used by CLI commands or programmatically
    - No Side Effects: No console output, return data structures
"""

from techfacts.cli.workflows.artifact_builder import ArtifactBuilder
from techfacts.cli.workflows.bom_loader import BOMLoader
from techfacts.cli.workflows.validation_runner import ValidationRunner

__all__ = [
    "BOMLoader",
    "ValidationRunner",
    "ArtifactBuilder",
]
