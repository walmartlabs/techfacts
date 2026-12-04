# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Read BOM timestamps as UTC-aware datetimes.

CycloneDX and CSAF write timestamps with a UTC offset, but some tools leave
the offset out. A timestamp without an offset reads as UTC, the rule tf-verify
applies to signature times, so a check gives the same answer on every machine.
Compare the result with ``datetime.now(UTC)``.
"""

from datetime import UTC, datetime
from typing import Any


def parse_timestamp(value: Any) -> datetime:
    """Return ISO 8601 text as an aware datetime, reading a missing offset as UTC.

    Raises ValueError when ``value`` is not text or not ISO 8601.
    """
    if not isinstance(value, str):
        raise ValueError(f"Timestamp must be text, not {type(value).__name__}")
    parsed = datetime.fromisoformat(value)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)
