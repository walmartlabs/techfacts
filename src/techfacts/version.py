# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Version numbers and public URLs for TechFacts.

TechFacts carries two version numbers:

- ``__version__`` is the Python package version (PEP 440). It changes with
  every release and pyproject.toml reads it from this module.
- ``FORMAT_VERSION`` is the artifact format version. It changes only when the
  artifact format changes, and it names the JSON Schema that every artifact
  declares in ``$schema``.

docs/VERSIONING.md describes how the two move.
"""

__version__ = "1.0.0rc2"

FORMAT_VERSION = "1.0"

REPO_URL = "https://github.com/walmartlabs/techfacts"
DOCS_URL = f"{REPO_URL}/tree/main/docs"

# The schema file's path in the repository, and the URL artifacts declare in $schema
SCHEMA_PATH = f"docs/schemas/v{FORMAT_VERSION}/artifact.json"
SCHEMA_URL = f"{REPO_URL}/blob/main/{SCHEMA_PATH}"
