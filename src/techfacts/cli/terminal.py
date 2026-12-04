# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Print text from untrusted artifacts without letting it control the terminal."""

import re

from rich.markup import escape

# C0 controls, DEL, C1 controls and bidirectional formatting characters
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def safe_text(value: object) -> str:
    """Return ``value`` as text for Rich output.

    Replaces control and bidirectional formatting characters with U+FFFD and
    escapes Rich markup. An artifact field can carry escape sequences that move
    the cursor or rewrite earlier lines; without this, a tampered artifact
    could change what a verification report shows.
    """
    return escape(_UNSAFE.sub("\ufffd", str(value)))


def one_line(message: str) -> str:
    """Fold a Pydantic ValidationError text into one line of ``field: problem`` parts.

    Drops the ``[type=..., input_value=...]`` detail and the documentation
    link line that Pydantic adds after each problem. Other text keeps its
    lines joined with "; ".
    """
    parts: list[str] = []
    for line in message.splitlines():
        text = line.strip()
        if not text or text.startswith("For further information"):
            continue
        cut = text.rfind(" [type=")
        if cut > 0:
            text = text[:cut]
        if line.startswith("  ") and parts:
            parts[-1] = f"{parts[-1]}: {text}"
        else:
            parts.append(text)
    return "; ".join(parts)
