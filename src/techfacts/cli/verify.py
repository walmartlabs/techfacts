# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
tf-verify: check the signatures on a TechFacts artifact against trusted keys.

Pass one --public-key per signer you trust. Prefix a role to bind the key to
it: ``-k auditor=auditor-public.pem`` requires a valid signature with the
auditor role from that key. A role written in an entry is only the signer's
claim; the binding is what ties it to a key you trust.

tf-verify exits 0 when all of these hold, and 1 otherwise:

- the artifact has at least one signature
- no signature fails verification (a failure means someone changed the
  artifact or the signature entry after signing)
- every --public-key verified at least one signature, and every ROLE=PATH key
  verified a signature with that role
- with --max-age, no verified signature is older than the limit or dated in
  the future

Signatures from keys you did not supply show as unverified; they do not fail
the check.

Examples:
    tf-verify artifact.json --public-key vendor-public.pem
    tf-verify artifact.json -k vendor=vendor-public.pem -k auditor=auditor-public.pem
"""

import json
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

from techfacts.cli.options import HomePath, expand_home
from techfacts.cli.terminal import install_safe_diagnostics, safe_text
from techfacts.crypto.canonical import parse_json
from techfacts.crypto.signer import CryptoSigner, SignatureResult
from techfacts.exceptions import SignatureError
from techfacts.models.artifact import SignerRole

# emoji=False: an artifact field such as ":white_check_mark:" prints as typed
console = Console(emoji=False)

_ROLES = {role.value for role in SignerRole}

# Signer clocks drift; a timestamp this far ahead of ours still counts as "now"
_CLOCK_SKEW = timedelta(minutes=5)

_STATUS_LABELS = {
    "valid": "[green]✓ valid[/green]",
    "invalid": "[red]✗ invalid[/red]",
    "unverified": "[yellow]? unverified[/yellow]",
}


@dataclass(frozen=True)
class TrustedKey:
    """A --public-key argument: the key's fingerprint and, optionally, its role."""

    label: str  # the key file path
    fingerprint: str
    role: str | None = None


def parse_key_spec(spec: str) -> tuple[str | None, Path]:
    """Split ``[ROLE=]PATH`` into the role (None when absent) and the path.

    Raises ValueError when no path follows the role.
    """
    role: str | None
    role, separator, path = spec.partition("=")
    if not (separator and role in _ROLES):
        role, path = None, spec
    if not path:
        raise ValueError(f"no key file in {spec!r}")
    return role, Path(expand_home(path))


@click.command()
@click.argument("artifact_file", type=HomePath(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--public-key",
    "-k",
    "key_specs",
    multiple=True,
    required=True,
    metavar="[ROLE=]PATH",
    help="PEM public key of a signer you trust (repeat for each signer). With a ROLE "
    "prefix (vendor, auditor, buyer, integrator, third_party), also require a valid "
    "signature with that role from this key.",
)
@click.option(
    "--max-age",
    type=click.IntRange(min=0),
    help="Fail when a verified signature is older than this many days or dated in the future",
)
@click.option("--json", "json_output", is_flag=True, help="Output results as JSON")
def main(
    artifact_file: Path,
    key_specs: tuple[str, ...],
    max_age: int | None,
    json_output: bool,
) -> None:
    """Verify the signatures in ARTIFACT_FILE."""
    install_safe_diagnostics()
    try:
        specs = [parse_key_spec(spec) for spec in key_specs]
    except ValueError as e:
        raise click.BadParameter(str(e), param_hint="'--public-key'") from e
    for _, path in specs:
        if not path.is_file():
            raise click.BadParameter(f"{path} is not a file", param_hint="'--public-key'")

    try:
        document = parse_json(artifact_file.read_text(encoding="utf-8"))
        if not isinstance(document, dict):
            raise ValueError("the top level is not a JSON object")
        pems = [path.read_bytes() for _, path in specs]
        keys = [
            TrustedKey(str(path), CryptoSigner.get_key_fingerprint(pem), role)
            for (role, path), pem in zip(specs, pems, strict=True)
        ]
        results = CryptoSigner.verify_signatures(document, pems)
    except (OSError, ValueError, SignatureError) as e:
        _report_error(f"Cannot verify {artifact_file.name}: {e}", json_output)
        sys.exit(1)

    problems = find_problems(results, keys, max_age)
    if json_output:
        report = {
            "valid": not problems,
            "signatures": [asdict(result) for result in results],
            "problems": problems,
        }
        click.echo(json.dumps(report, indent=2))
    else:
        _print_report(artifact_file, results, problems)
    sys.exit(1 if problems else 0)


def find_problems(
    results: Sequence[SignatureResult],
    keys: Sequence[TrustedKey],
    max_age_days: int | None = None,
    now: datetime | None = None,
) -> list[str]:
    """Return the reasons verification fails (empty when it passes)."""
    problems: list[str] = []
    if not results:
        problems.append("The artifact has no signatures")
    for result in results:
        if result.status == "invalid":
            problems.append(f"Signature {result.index} ({result.role}): {result.detail}")

    verified = [result for result in results if result.status == "valid"]
    for key in keys:
        from_key = [result for result in verified if result.key_fingerprint == key.fingerprint]
        if not from_key:
            problems.append(f"No valid signature from {key.label}")
        elif key.role and not any(result.role == key.role for result in from_key):
            roles = ", ".join(sorted({result.role for result in from_key}))
            problems.append(
                f"No valid {key.role} signature from {key.label} (it signed as {roles})"
            )

    if max_age_days is not None:
        now = now or datetime.now(UTC)
        for result in verified:
            signed_at = _parse_timestamp(result.timestamp)
            if signed_at is None:
                problems.append(
                    f"Signature {result.index} ({result.role}): "
                    f"unreadable timestamp {result.timestamp!r}"
                )
            elif signed_at > now + _CLOCK_SKEW:
                problems.append(
                    f"Signature {result.index} ({result.role}) is dated in the future "
                    f"({result.timestamp})"
                )
            elif now - signed_at > timedelta(days=max_age_days):
                problems.append(
                    f"Signature {result.index} ({result.role}) is "
                    f"{(now - signed_at).days} days old (limit: {max_age_days})"
                )
    return problems


def _parse_timestamp(text: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def _report_error(message: str, json_output: bool) -> None:
    if json_output:
        click.echo(json.dumps({"valid": False, "error": message}))
    else:
        console.print(f"[red]Error: {safe_text(message)}[/red]")


def _print_report(
    artifact_file: Path, results: Sequence[SignatureResult], problems: Sequence[str]
) -> None:
    table = Table(title=f"Signatures in {safe_text(artifact_file.name)}")
    table.add_column("#", justify="right", style="dim")
    table.add_column("Role", style="yellow")
    table.add_column("Signer", style="cyan")
    table.add_column("Algorithm")
    table.add_column("Signed", style="dim")
    table.add_column("Status")
    table.add_column("Details", style="dim")
    for result in results:
        table.add_row(
            str(result.index),
            safe_text(result.role),
            safe_text(result.signer_identity),
            safe_text(result.algorithm),
            safe_text(result.timestamp),
            _STATUS_LABELS[result.status],
            safe_text(result.detail),
        )
    console.print(table)

    if any(result.status == "unverified" for result in results):
        console.print("[dim]Unverified: no --public-key belongs to that signer.[/dim]")
    if problems:
        console.print("\n[red]✗ Verification failed[/red]")
        for problem in problems:
            console.print(f"  - {safe_text(problem)}")
    else:
        verified = sum(1 for result in results if result.status == "valid")
        console.print(f"\n[green]✓ Verified {verified} of {len(results)} signature(s)[/green]")


if __name__ == "__main__":
    main()
