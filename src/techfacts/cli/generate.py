# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
tf-generate: CLI entry point (refactored).

Phase 1 Refactoring Complete:
- Command logic moved to commands/generate_cmd.py (~600 lines)
- BOM loading logic in workflows/bom_loader.py
- Validation logic in workflows/validation_runner.py
- Artifact building in workflows/artifact_builder.py

This file is now <200 lines (target <300 achieved), serving as a simple entry point.
Maintains backward compatibility while enabling modular architecture.
"""

# Import the refactored command - this is the main entry point
from techfacts.cli.commands.generate_cmd import generate


def main() -> None:
    """
    Entry point for tf-generate CLI.

    Routes to the modular generate command in commands/generate_cmd.py.
    This maintains backward compatibility while enabling clean architecture.
    """
    generate()


if __name__ == "__main__":
    main()
