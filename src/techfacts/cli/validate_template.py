# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-validate-template: check a vendor template before tf-generate runs.

The check reads the template as tf-generate does (Markdown or JSON, with or
without a security_profiles object) and builds each security profile with
the same profile builders, without BOMs. A profile the builders cannot form
is an error: tf-generate would leave it out of the artifact. Every other
problem tf-generate warns about, such as a dropped value or a key that names
no profile field, is a warning.
"""

import copy
import json
import sys
import warnings
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import click
from rich.console import Console

from techfacts.cli.legacy_template import move_vulnerability_disclosure
from techfacts.cli.options import HomePath
from techfacts.cli.terminal import install_safe_diagnostics, one_line, safe_text
from techfacts.exceptions import TemplateError
from techfacts.validation.file_loaders import template_profiles

console = Console()

# Warnings from ProfileBuilder and SecurityProfilesFactory that mean a profile
# stays out of the artifact.
_PROFILE_DROPPED = "Could not build "


@dataclass
class TemplateReport:
    """Problems found in one vendor template."""

    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def valid(self) -> bool:
        return not self.errors


def read_template(path: Path) -> Any:
    """Parse a Markdown (``.md``, ``.markdown``) or JSON vendor template."""
    if path.suffix.lower() in (".md", ".markdown"):
        from techfacts.cli.md_parser import parse_markdown_template

        return parse_markdown_template(path)
    return json.loads(path.read_text(encoding="utf-8"))


def check_template(template: Any) -> TemplateReport:
    """Report what tf-generate would reject or leave out of this template."""
    from techfacts.cli.profile_factory import SecurityProfilesFactory
    from techfacts.cli.workflows.generate import check_required_sections, missing_required_fields

    report = TemplateReport()
    try:
        check_required_sections(template)
    except TemplateError as e:
        report.errors.append(str(e))
        if not isinstance(template, dict):
            return report

    template = copy.deepcopy(template)
    move = move_vulnerability_disclosure(template)
    template = move.template
    if move.moved:
        report.warnings.append(
            "The removed vulnerability_disclosure section holds "
            f"{', '.join(move.moved)}; move them to the compliance profile."
        )
    if move.ignored:
        report.warnings.append(
            "No compliance field matches these vulnerability_disclosure keys: "
            f"{', '.join(move.ignored)}"
        )
    if move.conflicts:
        report.warnings.append(
            "vulnerability_disclosure and the compliance profile give different values "
            f"for {', '.join(move.conflicts)}; tf-generate keeps the compliance values."
        )
    if move.unreadable:
        report.warnings.append(
            "The removed vulnerability_disclosure section is not an object of fields."
        )

    for heading, label in missing_required_fields(template):
        report.warnings.append(f"Required field missing: {label} in {heading}")

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        SecurityProfilesFactory().build_from_inventory(
            inventory=None, vendor_template=template_profiles(template)
        )
    for warning in caught:
        message = one_line(str(warning.message))
        if message.startswith(_PROFILE_DROPPED):
            report.errors.append(f"{message} (tf-generate leaves this profile out)")
        else:
            report.warnings.append(message)
    return report


@click.command()
@click.argument("template_file", type=HomePath(exists=True, dir_okay=False))
@click.option("--json", "json_output", is_flag=True, help="Print the results as JSON")
@click.option(
    "--strict/--no-strict",
    default=True,
    help="Exit 1 when the template has errors (default). --no-strict always exits 0.",
)
def main(template_file: str, json_output: bool, strict: bool) -> None:
    """Check a TechFacts vendor template (Markdown or JSON) before tf-generate.

    Errors are problems that stop tf-generate or leave a whole profile out
    of the artifact. Warnings are values tf-generate drops or cannot read.

    \b
    Examples:
        tf-validate-template techfacts-template.md
        tf-validate-template template.json --json
    """
    install_safe_diagnostics()
    path = Path(template_file)
    try:
        report = check_template(read_template(path))
    except (OSError, UnicodeDecodeError, ValueError) as e:
        # json.JSONDecodeError is a ValueError, as is md_parser's "no sections"
        report = TemplateReport(errors=[f"Cannot read {path.name}: {e}"])

    if json_output:
        click.echo(
            json.dumps(
                {"valid": report.valid, "errors": report.errors, "warnings": report.warnings},
                indent=2,
            )
        )
    else:
        _print_report(path, report)

    sys.exit(1 if strict and not report.valid else 0)


def _print_report(path: Path, report: TemplateReport) -> None:
    for error in report.errors:
        console.print(f"[red]Error:[/red] {safe_text(error)}")
    for warning in report.warnings:
        console.print(f"[yellow]Warning:[/yellow] {safe_text(warning)}")
    name = safe_text(path.name)
    if report.valid:
        console.print(f"[green]{name}: no errors, {len(report.warnings)} warning(s)[/green]")
    else:
        console.print(
            f"[red]{name}: {len(report.errors)} error(s), {len(report.warnings)} warning(s)[/red]"
        )


if __name__ == "__main__":
    main()
