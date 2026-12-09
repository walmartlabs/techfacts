# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
tf-validate: CLI tool for validating TechFacts artifacts.

Checks, in order:
1. JSON parsing (duplicate member names fail)
2. Schema validation against the TechFacts models
3. Format version declared in ``$schema``
4. Signatures in meta.signatures, verified against each --public-key
5. Baseline references: every baseline ID must exist in the registry
6. Deviation tracking, vendor governance, vulnerability disclosure

Each check reports pass, fail, warn or info. tf-validate exits 1 when a check
fails. Strict mode (the default) also exits 1 on warnings, such as an
unsigned artifact or signatures left unverified for lack of --public-key;
--no-strict reports warnings and exits 0. With --public-key, a key that
signed nothing fails; tf-verify adds role and age policies.
"""

import contextlib
import json
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import click
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.options import HomePath
from techfacts.cli.terminal import install_safe_diagnostics, safe_text
from techfacts.crypto.canonical import parse_json
from techfacts.crypto.signer import CryptoSigner
from techfacts.exceptions import SignatureError
from techfacts.models.artifact import TechFactsArtifact
from techfacts.version import SCHEMA_URL

# emoji=False: an artifact field such as ":white_check_mark:" prints as typed
console = Console(emoji=False)

Status = Literal["pass", "fail", "warn", "info"]

# How many schema errors to list before summarizing the rest
_MAX_SCHEMA_ERRORS = 5


@dataclass(frozen=True)
class Check:
    """Outcome of one validation check."""

    name: str
    status: Status
    message: str


@click.command()
@click.argument("artifact_file", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "--public-key",
    "-k",
    "public_keys",
    multiple=True,
    type=HomePath(exists=True, dir_okay=False),
    help="PEM public key of a trusted signer (repeat for each signer)",
)
@click.option(
    "--strict/--no-strict",
    default=True,
    help="Exit 1 on warnings such as an unsigned artifact (default). "
    "--no-strict reports warnings and exits 0 unless a check fails.",
)
@click.option(
    "--json",
    "json_output",
    is_flag=True,
    help="Output results as JSON",
)
def main(artifact_file: str, public_keys: tuple[str, ...], strict: bool, json_output: bool) -> None:
    """
    Validate a TechFacts artifact file.

    Checks:
      - JSON schema compliance
      - Format version ($schema)
      - Signatures (verified with --public-key)
      - Baseline references
      - Deviation tracking and governance fields

    Example:
        tf-validate techfacts-artifact.json
        tf-validate artifact.json --public-key vendor-public.pem
        tf-validate artifact.json --json
    """
    install_safe_diagnostics()
    if not json_output:
        console.print(
            Panel.fit(
                "[bold cyan]TechFacts Validator[/bold cyan]\n"
                "[dim]Verifying artifact integrity and compliance[/dim]",
                border_style="cyan",
            )
        )
        console.print(f"\n[bold]Validating:[/bold] {safe_text(Path(artifact_file).name)}")

    try:
        checks, artifact = run_checks(Path(artifact_file), public_keys, quiet=json_output)
    except Exception as e:  # report any crash as a validation error
        _report_error(f"Unexpected error: {e}", json_output)
        sys.exit(1)

    exit_code = exit_code_for(checks, strict)
    if json_output:
        _print_json(checks, strict, exit_code)
    else:
        _print_table(checks, strict, artifact)
    sys.exit(exit_code)


def run_checks(
    artifact_path: Path, public_keys: Sequence[str] = (), quiet: bool = False
) -> tuple[list[Check], TechFactsArtifact | None]:
    """Run every check against one artifact file.

    Returns the checks and the parsed artifact (None when parsing or schema
    validation failed, in which case the later checks cannot run).
    """
    checks: list[Check] = []

    try:
        artifact_data = parse_json(artifact_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        checks.append(Check("JSON Parsing", "fail", f"Not valid JSON: {e}"))
        return checks, None
    checks.append(Check("JSON Parsing", "pass", "Valid JSON structure"))

    try:
        artifact = TechFactsArtifact.model_validate(artifact_data)
    except ValidationError as e:
        checks.append(Check("Schema Validation", "fail", _summarize_validation_error(e)))
        return checks, None
    checks.append(Check("Schema Validation", "pass", "All required fields present"))

    checks.append(_check_format_version(artifact))
    checks.extend(_check_signatures(artifact_data, public_keys))
    checks.extend(_check_baselines(artifact, quiet))
    checks.append(_check_deviation_tracking(artifact))
    checks.append(_check_vendor_governance(artifact))
    checks.append(_check_vulnerability_disclosure(artifact))
    return checks, artifact


def blocking_checks(checks: list[Check], strict: bool) -> list[Check]:
    """The checks that make tf-validate exit 1: every failure, and every warning in strict mode."""
    return [c for c in checks if c.status == "fail" or (strict and c.status == "warn")]


def exit_code_for(checks: list[Check], strict: bool) -> int:
    """Exit 1 on any failure, and on any warning in strict mode."""
    return 1 if blocking_checks(checks, strict) else 0


def _summarize_validation_error(error: ValidationError) -> str:
    details = [
        f"{'.'.join(str(part) for part in err['loc']) or '(root)'}: {err['msg']}"
        for err in error.errors()[:_MAX_SCHEMA_ERRORS]
    ]
    remaining = error.error_count() - len(details)
    if remaining > 0:
        details.append(f"and {remaining} more")
    return f"{error.error_count()} error(s): " + "; ".join(details)


def _check_format_version(artifact: TechFactsArtifact) -> Check:
    if artifact.schema_ == SCHEMA_URL:
        return Check("Format Version", "pass", f"$schema is {SCHEMA_URL}")
    return Check(
        "Format Version",
        "warn",
        f"$schema is {artifact.schema_}; this tf-validate checks {SCHEMA_URL}",
    )


def _check_signatures(artifact_data: dict[str, Any], public_keys: Sequence[str]) -> list[Check]:
    """One check per signature, plus a failure for each supplied key that signed nothing.

    Verification runs on the parsed file, not the model, so it covers exactly
    the values the signers signed.
    """
    entries = artifact_data["meta"].get("signatures") or []
    if not public_keys:
        # Without a key, a signature entry proves nothing: anyone can add one
        if not entries:
            return [Check("Signatures", "warn", "Unsigned artifact")]
        return [
            Check(
                "Signatures",
                "warn",
                f"{len(entries)} signature(s) not verified (pass --public-key)",
            )
        ]

    checks: list[Check] = []
    keys: list[tuple[str, bytes, str]] = []  # (check name, PEM, fingerprint)
    for key_path in map(Path, public_keys):
        name = f"Public Key: {key_path.name}"
        try:
            pem = key_path.read_bytes()
            keys.append((name, pem, CryptoSigner.get_key_fingerprint(pem)))
        except (OSError, SignatureError) as e:
            checks.append(Check(name, "fail", f"Cannot load public key: {e}"))

    results = CryptoSigner.verify_signatures(artifact_data, [pem for _, pem, _ in keys])
    for result in results:
        name = f"Signature {result.index} ({result.role})"
        if result.status == "valid":
            message = f"Valid {result.algorithm} signature from {result.signer_identity}"
            checks.append(Check(name, "pass", message))
        elif result.status == "invalid":
            checks.append(Check(name, "fail", result.detail))
        else:
            checks.append(Check(name, "info", f"Not verified: {result.detail}"))

    for name, _, fingerprint in keys:
        if not any(r.status == "valid" and r.key_fingerprint == fingerprint for r in results):
            checks.append(Check(name, "fail", "No valid signature from this key"))
    return checks


def _check_baselines(artifact: TechFactsArtifact, quiet: bool) -> list[Check]:
    """Every baseline the artifact names must exist in the registry."""
    declared = list(artifact.meta.baseline_standards)
    component_ids = [bid for component in artifact.components for bid in component.inheritance]
    checks: list[Check] = []

    undeclared = sorted(set(component_ids) - set(declared))
    if undeclared:
        checks.append(
            Check(
                "Baseline Declaration",
                "warn",
                "Components inherit baselines missing from meta.baseline_standards: "
                + ", ".join(undeclared),
            )
        )

    # Plugin loading prints to stdout; keep --json output parseable.
    redirect = contextlib.redirect_stdout(sys.stderr) if quiet else contextlib.nullcontext()
    with redirect:
        registry = BaselineRegistry(BaselineRegistry.get_bundled_registry_path())

    for baseline_id in dict.fromkeys(declared + component_ids):
        baseline = registry.get_baseline(baseline_id)
        if baseline is None:
            checks.append(Check(f"Baseline: {baseline_id}", "fail", "Not found in registry"))
        else:
            checks.append(Check(f"Baseline: {baseline_id}", "pass", f"Found (v{baseline.version})"))
    return checks


def _check_deviation_tracking(artifact: TechFactsArtifact) -> Check:
    below_full = sum(
        1
        for component in artifact.components
        for pct in (component.baseline_compliance or {}).values()
        if pct < 100.0
    )
    if below_full:
        return Check(
            "Deviation Tracking", "info", f"{below_full} baseline result(s) below 100% compliance"
        )
    return Check("Deviation Tracking", "info", "100% compliance or no compliance scores")


def _check_vendor_governance(artifact: TechFactsArtifact) -> Check:
    if artifact.vendor_governance.sdlc_attestation:
        return Check("Vendor Governance", "info", "SDLC attestation present")
    return Check("Vendor Governance", "info", "Vendor does not attest to a secure SDLC")


def _check_vulnerability_disclosure(artifact: TechFactsArtifact) -> Check:
    """Pass when a component's compliance profile names a disclosure policy URL."""
    urls: set[str] = set()
    for component in artifact.components:
        profiles = component.security_profiles
        compliance = profiles.compliance if profiles else None
        if compliance and compliance.vulnerability_disclosure_policy_url:
            urls.add(str(compliance.vulnerability_disclosure_policy_url))
    if urls:
        return Check("Vulnerability Disclosure", "pass", "Policy URL: " + ", ".join(sorted(urls)))
    return Check(
        "Vulnerability Disclosure",
        "warn",
        "No vulnerability_disclosure_policy_url in any component's compliance profile",
    )


def _report_error(message: str, json_output: bool) -> None:
    if json_output:
        click.echo(json.dumps({"valid": False, "error": message}))
    else:
        console.print(f"\n[red]{safe_text(message)}[/red]")


def _print_json(checks: list[Check], strict: bool, exit_code: int) -> None:
    """Write the report to stdout as JSON (no Rich wrapping or markup)."""
    passed_value: dict[Status, bool | None] = {
        "pass": True,
        "fail": False,
        "warn": None,
        "info": None,
    }
    report: dict[str, Any] = {
        "valid": exit_code == 0,
        "strict": strict,
        "checks": [
            {
                "name": c.name,
                "status": c.status,
                "passed": passed_value[c.status],
                "message": c.message,
            }
            for c in checks
        ],
    }
    click.echo(json.dumps(report, indent=2))


_STATUS_LABELS: dict[Status, str] = {
    "pass": "[green]✓ PASS[/green]",
    "fail": "[red]✗ FAIL[/red]",
    "warn": "[yellow]⚠ WARN[/yellow]",
    "info": "[dim]ℹ INFO[/dim]",
}


def _print_table(checks: list[Check], strict: bool, artifact: TechFactsArtifact | None) -> None:
    table = Table(title="Validation Results", show_header=True)
    table.add_column("Check", style="cyan")
    table.add_column("Status", justify="center")
    table.add_column("Details", style="dim")
    for check in checks:
        table.add_row(safe_text(check.name), _STATUS_LABELS[check.status], safe_text(check.message))

    console.print("\n")
    console.print(table)

    counts = {status: sum(1 for c in checks if c.status == status) for status in _STATUS_LABELS}
    summary = (
        f"Passed: {counts['pass']} | Failed: {counts['fail']} | "
        f"Warnings: {counts['warn']} | Info: {counts['info']}"
    )
    blocking = blocking_checks(checks, strict)
    if not blocking:
        note = ""
        if counts["warn"]:
            note = "\n[dim]Strict mode (the default) would fail on the warnings.[/dim]"
        console.print(
            Panel.fit(
                f"[bold green]✓ Validation Passed[/bold green]\n\n{summary}{note}",
                border_style="green",
            )
        )
    else:
        # Name the checks behind the exit code: in strict mode a run with
        # "Failed: 0" still fails, and the counts alone do not say why
        reasons = "\n".join(
            f"  {_STATUS_LABELS[c.status]} {safe_text(c.name)}: {safe_text(c.message)}"
            for c in blocking
        )
        if counts["fail"]:
            intro = "These checks make tf-validate exit 1:"
            hint = ""
        else:
            intro = "No check failed. Strict mode fails on these warnings:"
            hint = "\n[dim]Use --no-strict to report warnings and exit 0.[/dim]"
        console.print(
            Panel.fit(
                f"[bold red]✗ Validation Failed[/bold red]\n\n{intro}\n{reasons}\n\n{summary}{hint}",
                border_style="red",
            )
        )

    if artifact:
        identity = artifact.product_identity
        console.print("\n[bold]Artifact Summary:[/bold]")
        console.print(f"  Product: {safe_text(identity.vendor)} {safe_text(identity.product_name)}")
        console.print(f"  Version: {safe_text(identity.version)}")
        console.print(f"  Baselines: {safe_text(', '.join(artifact.meta.baseline_standards))}")
        console.print(f"  Assurance: {artifact.meta.assurance_level.value}")
        console.print(f"  Components: {len(artifact.components)}")


if __name__ == "__main__":
    main()
