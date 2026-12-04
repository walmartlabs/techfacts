# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Schema validation module for TechFacts artifacts."""

import json
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from techfacts.exceptions import SchemaError
from techfacts.schema.artifact_schema import artifact_json_schema


class SchemaValidator:
    """Validates TechFacts JSON artifacts against the artifact JSON Schema (Draft 2020-12).

    The schema comes from ``TechFactsArtifact``, the same schema the project
    publishes at ``SCHEMA_URL``. It checks structure and value types only. The
    model's validators (wildcard network rules, deviation justifications) run
    only when ``TechFactsArtifact.model_validate`` loads the artifact.
    """

    def __init__(self, schema: dict[str, Any] | None = None) -> None:
        """
        Args:
            schema: A JSON Schema to validate against. Defaults to the artifact schema.
        """
        self.schema = artifact_json_schema() if schema is None else schema
        Draft202012Validator.check_schema(self.schema)
        self._validator = Draft202012Validator(self.schema)

    def validate(self, artifact: dict[str, Any]) -> None:
        """
        Validate a TechFacts artifact against the schema.

        Args:
            artifact: Parsed TechFacts JSON artifact

        Raises:
            SchemaError: If validation fails, listing each error with its JSON path
        """
        errors = sorted(
            self._validator.iter_errors(artifact),
            key=lambda e: [str(p) for p in e.absolute_path],
        )
        if errors:
            lines = [
                f"  [{'.'.join(str(p) for p in e.absolute_path) or 'root'}] {e.message}"
                for e in errors
            ]
            raise SchemaError(
                f"Schema validation failed with {len(errors)} error(s):\n" + "\n".join(lines)
            )

    def validate_file(self, artifact_path: Path) -> None:
        """
        Validate a TechFacts artifact from a file.

        Args:
            artifact_path: Path to the JSON artifact file

        Raises:
            SchemaError: If file cannot be read or validation fails
        """
        try:
            artifact = json.loads(Path(artifact_path).read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            raise SchemaError(f"Invalid JSON in artifact file: {e}") from e
        except OSError as e:
            raise SchemaError(f"Failed to read artifact file: {e}") from e

        self.validate(artifact)

    @classmethod
    def quick_validate(cls, artifact: dict[str, Any]) -> bool:
        """
        Quick validation check without detailed errors.

        Args:
            artifact: Parsed TechFacts JSON artifact

        Returns:
            True if valid, False otherwise
        """
        try:
            cls().validate(artifact)
            return True
        except SchemaError:
            return False
