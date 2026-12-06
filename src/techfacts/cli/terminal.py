# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Print text from untrusted artifacts without letting it control the terminal."""

import logging
import re
import sys
import warnings
from typing import TextIO

# C0 controls, DEL, C1 controls and bidirectional formatting characters
_UNSAFE = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]")

# An opening bracket and the backslashes right before it
_BRACKET = re.compile(r"(\\*)\[")


def _escape_markup(text: str) -> str:
    """Escape every "[" in ``text`` so Rich prints it, and the text around it, as written.

    rich.markup.escape escapes only a "[" that starts a complete tag, so two
    escaped values printed side by side, such as "Acme[bold red" and
    "]Widget", can still join into a live tag. It also leaves a trailing run
    of backslashes that escapes the caller's own closing tag. This escapes
    every "[", doubles the backslashes before it so they stay literal, and
    doubles a trailing run of backslashes for the same reason.
    """
    text = _BRACKET.sub(lambda match: match.group(1) * 2 + "\\[", text)
    trailing = len(text) - len(text.rstrip("\\"))
    return text + "\\" * trailing


def safe_text(value: object) -> str:
    """Return ``value`` as text for Rich output.

    Replaces control and bidirectional formatting characters with U+FFFD and
    escapes Rich markup. An artifact field can carry escape sequences that move
    the cursor or rewrite earlier lines; without this, a tampered artifact
    could change what a verification report shows. The result stays inert
    when the caller joins it with other safe_text results or markup.
    """
    return _escape_markup(_UNSAFE.sub("\ufffd", str(value)))


def safe_plain(value: object) -> str:
    """Return ``value`` as text for ``print`` or click.echo, which do not read Rich markup.

    Replaces control and bidirectional formatting characters with U+FFFD, as
    safe_text does, and leaves square brackets alone.
    """
    return _UNSAFE.sub("\ufffd", str(value))


def safe_lines(text: str) -> str:
    """Return ``text`` with its line breaks kept and every other control character replaced."""
    return "\n".join(safe_plain(line) for line in text.split("\n"))


def safe_block(value: object) -> str:
    """Return ``value`` as text for Rich output, keeping its line breaks.

    For a message that spans lines by design, such as a PluginError. Build
    the message with safe_plain around each quoted value, so a line break in
    a value cannot start a forged line.
    """
    return _escape_markup(safe_lines(str(value)))


class _SafeFormatter(logging.Formatter):
    """Format a log record as one safe_plain line, followed by its traceback as safe_lines text."""

    def formatMessage(self, record: logging.LogRecord) -> str:
        return safe_plain(super().formatMessage(record))

    def format(self, record: logging.LogRecord) -> str:
        return safe_lines(super().format(record))


class _StderrHandler(logging.Handler):
    """Write each record to the sys.stderr of the moment, as logging.lastResort does."""

    def emit(self, record: logging.LogRecord) -> None:
        stream: TextIO | None = sys.stderr
        if stream is None:
            return
        try:
            stream.write(self.format(record) + "\n")
            stream.flush()
        except Exception:
            self.handleError(record)


def install_safe_diagnostics() -> None:
    """Print techfacts log records and Python warnings without terminal control characters.

    Log records and warnings quote template, BOM and plugin text, such as a
    Markdown heading or a profile key. Python prints both to stderr as they
    are, so an escape sequence in that text could clear the screen or rewrite
    the lines the operator reads. Each command calls this first. It adds a
    handler for WARNING and above to the ``techfacts`` logger, in place of
    Python's last-resort handler, and wraps ``warnings.formatwarning``.
    Calling it again changes nothing. Code that imports techfacts as a library
    keeps its own logging setup.
    """
    logger = logging.getLogger("techfacts")
    if not any(isinstance(handler, _StderrHandler) for handler in logger.handlers):
        handler = _StderrHandler(logging.WARNING)
        handler.setFormatter(_SafeFormatter())
        logger.addHandler(handler)

    original = warnings.formatwarning
    if getattr(original, "techfacts_safe", False):
        return

    def formatwarning(
        message: Warning | str,
        category: type[Warning],
        filename: str,
        lineno: int,
        line: str | None = None,
    ) -> str:
        # The message becomes one line; the source line Python adds keeps its own line
        return safe_lines(original(safe_plain(message), category, filename, lineno, line))

    formatwarning.techfacts_safe = True  # type: ignore[attr-defined]
    warnings.formatwarning = formatwarning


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
