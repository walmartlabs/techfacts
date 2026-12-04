# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Schema validation and management for TechFacts."""

from techfacts.schema.artifact_schema import artifact_json_schema
from techfacts.schema.validator import SchemaValidator

__all__ = ["SchemaValidator", "artifact_json_schema"]
