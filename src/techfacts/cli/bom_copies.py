# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Private copies of the BOM files tf-generate reads.

tf-generate opens each BOM file once, checks the open file, and copies its
bytes into a private temporary directory. The loaders, checkers and label
generator read only the copy. Someone who can write the directory a BOM
sits in cannot swap the checked file for a link to another file afterwards,
because nothing opens the original name again.
"""

import os
import shutil
import stat
import tempfile
from collections.abc import Sequence
from pathlib import Path

from techfacts.exceptions import BomError

# O_NONBLOCK: opening a FIFO planted under a BOM name returns at once instead
# of waiting for a writer; the regular-file check then refuses it
_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_NONBLOCK", 0)
    | getattr(os, "O_NOCTTY", 0)
    | getattr(os, "O_BINARY", 0)
)


class UnsafeBomFile(BomError):
    """Raised when a BOM file fails a check, so tf-generate reads none of it."""

    def __init__(self, path: str | Path, reason: str) -> None:
        self.path = str(path)
        self.reason = reason
        super().__init__(f"Cannot read BOM file {path}: {reason}")


class BomCopies:
    """A temporary directory of BOM copies, each read once from a checked file.

    Each copy sits at ``tf-boms-*/<n>/<file name>`` and keeps the file name
    of the path it came from, so check results, the artifact and the label
    name the BOM as before. Call ``remove`` when the run ends.
    """

    def __init__(self) -> None:
        self._directory: Path | None = None
        self._count = 0

    def copy(self, path: str | Path, roots: Sequence[Path] | None = None) -> str:
        """Copy the regular file at path and return the copy's path.

        With roots (directories resolved with ``strict=True``), the file must
        resolve, with every link followed, to a path under one of them, and
        that path must still name the file that was opened.

        Raises:
            UnsafeBomFile: The file cannot be opened, is not a regular file,
                cannot be resolved, resolves outside roots, or changed
                between the open and the checks.
        """
        try:
            fd = os.open(path, _OPEN_FLAGS)
        except OSError as e:
            raise UnsafeBomFile(path, f"cannot open it ({e.strerror})") from e
        with os.fdopen(fd, "rb") as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode):
                raise UnsafeBomFile(path, "it is not a regular file")
            if roots is not None:
                _check_confined(Path(path), roots, opened)
            target = self._next_directory() / Path(path).name
            with open(target, "xb") as copy:
                shutil.copyfileobj(source, copy)
        return str(target)

    def remove(self) -> None:
        """Delete every copy."""
        if self._directory is not None:
            shutil.rmtree(self._directory, ignore_errors=True)
            self._directory = None

    def _next_directory(self) -> Path:
        if self._directory is None:
            self._directory = Path(tempfile.mkdtemp(prefix="tf-boms-"))
        directory = self._directory / str(self._count)
        self._count += 1
        directory.mkdir()
        return directory


def _check_confined(path: Path, roots: Sequence[Path], opened: os.stat_result) -> None:
    """Refuse an open file unless its path resolves under roots to that same file."""
    try:
        resolved = path.resolve(strict=True)
    except OSError as e:
        raise UnsafeBomFile(path, f"cannot resolve its path ({e.strerror or e})") from e
    if not any(resolved.is_relative_to(root) for root in roots):
        raise UnsafeBomFile(
            path, f"it links to a file outside {', '.join(str(root) for root in roots)}"
        )
    try:
        current = os.stat(resolved)
    except OSError as e:
        raise UnsafeBomFile(path, f"it changed while tf-generate read it ({e.strerror})") from e
    if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
        raise UnsafeBomFile(path, "it changed while tf-generate read it")
