# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tell a claim from text that names what it claims and then negates or defers it."""

import re

# "not compliant with IEC 62443", "IEC 62443 certification pending",
# "Certified (expired)", "No automatic updates"
_NEGATES_OR_DEFERS = re.compile(
    r"\b(not|non|no|without|pending|planned|planning|in progress|roadmap|"
    r"partial|partially|working toward|targeting|future|"
    r"expired|lapsed|revoked|suspended|withdrawn)\b",
    re.IGNORECASE,
)


def negates_or_defers(text: str) -> bool:
    """Whether the text holds a word that negates or defers what it names."""
    return bool(_NEGATES_OR_DEFERS.search(text))
