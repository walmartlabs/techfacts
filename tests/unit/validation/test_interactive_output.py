# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Deviation prompts show checker messages without letting them control the terminal.

Checker messages and details quote template and BOM values, such as an EOL
date. The operator rates deviations from these prompts before signing, so a
quoted escape sequence or Rich tag must print as text.
"""

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.workflows.generate import collect_deviations
from techfacts.validation.engine import CheckResult, ControlCheckResult, ValidationResult
from techfacts.validation.interactive import InteractiveDeviationCollector

_ESC = chr(0x1B)
_RLO = chr(0x202E)
_MESSAGE = f"EOL date 2030{_ESC}[2J{_ESC}[H [/red] [conceal]hidden"


def _failed_check() -> ControlCheckResult:
    return ControlCheckResult(
        control_id="TF-LIFE-001",
        status=CheckResult.FAIL,
        message=_MESSAGE,
        details={"guidance": f"Set an EOL date {_RLO}desrever", "violations": [f"x{_ESC}[1Ay"]},
    )


def _result(check: ControlCheckResult) -> ValidationResult:
    return ValidationResult(
        baseline_id="TF_LIFECYCLE_V1",
        target_info={},
        total_controls=1,
        passed=0,
        failed=1,
        manual=0,
        errors=0,
        check_results=[check],
    )


def _collector(check: ControlCheckResult) -> InteractiveDeviationCollector:
    return InteractiveDeviationCollector(_result(check))


def test_deviation_table_shows_the_message_as_text(capsys):
    check = _failed_check()

    _collector(check)._display_summary([check])

    out = capsys.readouterr().out
    assert _ESC not in out
    assert "[/red]" in out
    assert "[conceal]hidden" in out


def test_deviation_panel_shows_the_message_and_details_as_text(capsys, monkeypatch):
    monkeypatch.setattr("techfacts.validation.interactive.Confirm.ask", lambda *a, **k: False)
    check = _failed_check()

    _collector(check)._prompt_for_deviation(check)

    out = capsys.readouterr().out
    assert _ESC not in out
    assert _RLO not in out
    assert "[conceal]hidden" in out
    assert "desrever" in out


def test_non_interactive_run_prints_a_checker_error_as_text(capsys):
    check = ControlCheckResult(
        control_id="TF-CORE-013",
        status=CheckResult.ERROR,
        message=_MESSAGE,
        error=ValueError("raised"),
    )
    baseline = BaselineRegistry().get_baseline("TF_CORE_V1")

    collect_deviations(_result(check), baseline, interactive=False)

    out = capsys.readouterr().out
    assert _ESC not in out
    assert "[conceal]hidden" in out
