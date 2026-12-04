# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Regression tests: tf-baselines show/diff with an unknown baseline ID.

BaselineRegistry.get_baseline returns None for an unknown ID (it does not
raise), so the commands must check for None instead of crashing with an
AttributeError.
"""

import pytest
from click.testing import CliRunner

from techfacts.cli.baselines import baselines_group


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


def test_show_unknown_baseline_exits_nonzero_with_clear_error(runner: CliRunner) -> None:
    result = runner.invoke(baselines_group, ["show", "NO_SUCH_BASELINE"])

    assert result.exit_code == 1
    assert not isinstance(result.exception, AttributeError)
    assert "NO_SUCH_BASELINE" in result.output
    assert "not found" in result.output


def test_diff_unknown_baseline_exits_nonzero_with_clear_error(runner: CliRunner) -> None:
    result = runner.invoke(baselines_group, ["diff", "TF_CORE_V1", "NO_SUCH_BASELINE"])

    assert result.exit_code == 1
    assert not isinstance(result.exception, AttributeError)
    assert "NO_SUCH_BASELINE" in result.output
    assert "not found" in result.output


def test_diff_both_unknown_reports_both(runner: CliRunner) -> None:
    result = runner.invoke(baselines_group, ["diff", "NOPE_ONE", "NOPE_TWO"])

    assert result.exit_code == 1
    assert "NOPE_ONE" in result.output
    assert "NOPE_TWO" in result.output
