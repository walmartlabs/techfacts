# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Click option types shared by the TechFacts commands."""

import contextlib
from pathlib import Path
from typing import Any

import click


class HomePath(click.Path):
    """A click.Path that reads a leading ~ as the home folder, as a shell does.

    A shell leaves ~ as typed when the path is quoted ("~/keys/a.pem") or
    follows = (--key=~/keys/a.pem), so the command expands it.
    """

    def convert(self, value: Any, param: click.Parameter | None, ctx: click.Context | None) -> Any:
        if isinstance(value, str) and value.startswith("~"):
            # ~name for a user this system does not have stays as typed, and
            # the exists check reports the missing file
            with contextlib.suppress(RuntimeError):
                value = str(Path(value).expanduser())
        return super().convert(value, param, ctx)
