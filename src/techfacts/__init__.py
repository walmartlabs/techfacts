# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
TechFacts: Open Standard for Technology Security Attestation

A framework for generating, validating, and consuming cryptographically-signed
security attestations for hardware and software products.
"""

from techfacts.exceptions import (
    BaselineError,
    SchemaError,
    SignatureError,
    TechFactsError,
    ValidationError,
)
from techfacts.version import FORMAT_VERSION, SCHEMA_URL, __version__

__author__ = "Walmart Inc."
__license__ = "Apache-2.0"

__all__ = [
    "__version__",
    "FORMAT_VERSION",
    "SCHEMA_URL",
    "TechFactsError",
    "ValidationError",
    "SignatureError",
    "BaselineError",
    "SchemaError",
]
