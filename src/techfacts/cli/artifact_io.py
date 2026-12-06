# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""File helpers shared by tf-generate and tf-sign."""

import json
import os
import tempfile
from pathlib import Path
from typing import Any


def write_artifact_json(document: dict[str, Any], path: Path) -> None:
    """Write artifact JSON through a temporary file so a failure never truncates ``path``.

    The file holds the same values that were signed; verifiers canonicalize
    them, so indentation does not affect signatures. A symlinked ``path`` is
    written through to its target. A new file gets the default mode for the
    current umask; an existing file keeps its mode.
    """
    text = json.dumps(document, indent=2, ensure_ascii=False) + "\n"
    if path.is_symlink():
        path = path.resolve()
    mode = path.stat().st_mode & 0o777 if path.exists() else 0o666 & ~_umask()
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            # Through the descriptor: a chmod by path changes whatever the path
            # names by then, such as a link someone swapped in
            if hasattr(os, "fchmod"):
                os.fchmod(handle.fileno(), mode)
            else:  # Windows before Python 3.13
                os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def key_readable_by_others(path: Path) -> bool:
    """True when group or other users can read the (private key) file."""
    return os.name == "posix" and bool(path.stat().st_mode & 0o077)


def _umask() -> int:
    mask = os.umask(0)
    os.umask(mask)
    return mask
