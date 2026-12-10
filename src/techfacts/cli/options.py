# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Click option types shared by the TechFacts commands."""

import contextlib
from pathlib import Path
from typing import Any

import click


def expand_home(path: str) -> str:
    """The path with a leading ~ read as the home folder, as a shell does.

    A shell leaves ~ as typed when the path is quoted ("~/keys/a.pem") or
    follows = (--key=~/keys/a.pem), so the command expands it. ~name for a
    user this system does not have stays as typed, so the command reports
    the missing file.
    """
    if path.startswith("~"):
        with contextlib.suppress(RuntimeError):
            return str(Path(path).expanduser())
    return path


class HomePath(click.Path):
    """A click.Path that reads a leading ~ as the home folder: see expand_home."""

    def convert(self, value: Any, param: click.Parameter | None, ctx: click.Context | None) -> Any:
        if isinstance(value, str):
            value = expand_home(value)
        return super().convert(value, param, ctx)
