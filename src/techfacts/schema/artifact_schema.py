# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The published JSON Schema of the TechFacts artifact format.

``TechFactsArtifact`` is the source of truth. The repository publishes the
output of ``render()`` at ``docs/schemas/v<FORMAT_VERSION>/artifact.json``,
the file ``SCHEMA_URL`` names, and a test fails when the two differ.

Regenerate the published file after a model change::

    python -m techfacts.schema docs/schemas/v1.0/artifact.json
"""

import json
import sys
from pathlib import Path, PurePosixPath
from typing import Any

from techfacts.version import SCHEMA_PATH, SCHEMA_URL

JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"

# Where the schema lives in the repository. SCHEMA_URL points at this file on main.
PUBLISHED_PATH = PurePosixPath(SCHEMA_PATH)


def artifact_json_schema() -> dict[str, Any]:
    """The JSON Schema (Draft 2020-12) of an artifact file, built from the model.

    It uses the JSON names (aliases) the artifact files use, such as ``$schema``.
    """
    from techfacts.models.artifact import TechFactsArtifact

    body = TechFactsArtifact.model_json_schema(by_alias=True, mode="serialization")
    return {"$schema": JSON_SCHEMA_DIALECT, "$id": SCHEMA_URL, **body}


def render() -> str:
    """The published file's text."""
    return json.dumps(artifact_json_schema(), indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    """Write the schema to the path given, or to stdout without one."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) > 1:
        print("usage: python -m techfacts.schema [OUTPUT]", file=sys.stderr)
        return 2
    if not args:
        sys.stdout.write(render())
        return 0
    Path(args[0]).write_text(render(), encoding="utf-8", newline="\n")
    return 0
