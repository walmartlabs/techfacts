# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
tf-sign: add a signature to a TechFacts artifact.

Each party signs on its own, and tf-sign appends the new entry to
meta.signatures. The key type sets the algorithm (Ed25519 or RSA-4096).

Examples:
    tf-sign artifact.json --key vendor-private.pem
    tf-sign artifact.json --key auditor-private.pem --role auditor --identity audit@example.com
    tf-verify artifact.json --public-key vendor-public.pem --public-key auditor-public.pem
"""

import sys
from pathlib import Path
from typing import Any, NoReturn, cast

import click
from pydantic import ValidationError
from rich.console import Console

from techfacts.cli.artifact_io import write_artifact_json
from techfacts.cli.options import HomePath
from techfacts.cli.terminal import install_safe_diagnostics, safe_text
from techfacts.crypto.canonical import parse_json
from techfacts.crypto.signer import CryptoSigner
from techfacts.exceptions import SignatureError
from techfacts.models.artifact import SignerRole, TechFactsArtifact

# emoji=False: an artifact field such as ":white_check_mark:" prints as typed
console = Console(emoji=False)


@click.command()
@click.argument("artifact_file", type=HomePath(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--key",
    "-k",
    type=HomePath(exists=True, dir_okay=False, path_type=Path),
    required=True,
    help="PEM private key (Ed25519 or RSA-4096)",
)
@click.option(
    "--role",
    "-r",
    type=click.Choice([role.value for role in SignerRole]),
    default=SignerRole.VENDOR.value,
    show_default=True,
    help="Capacity in which you sign",
)
@click.option(
    "--identity",
    "--signer-identity",
    "-i",
    "identity",
    help="Signer email, DID or organization (vendor role default: product_identity.vendor)",
)
@click.option(
    "--public-key-ref",
    "-p",
    help="Where verifiers get your public key, such as a .well-known URL "
    "(default: sha256:<fingerprint>)",
)
@click.option("--replace", is_flag=True, help="Remove existing signatures before signing")
@click.option(
    "--output",
    "-o",
    type=HomePath(dir_okay=False, path_type=Path),
    help="Write the signed artifact here (default: overwrite ARTIFACT_FILE)",
)
def main(
    artifact_file: Path,
    key: Path,
    role: str,
    identity: str | None,
    public_key_ref: str | None,
    replace: bool,
    output: Path | None,
) -> None:
    """Sign ARTIFACT_FILE and add the signature to meta.signatures."""
    install_safe_diagnostics()
    document = _load_artifact(artifact_file)
    if identity is None:
        if role != SignerRole.VENDOR.value:
            raise click.UsageError(f"--identity is required for the {role} role")
        identity = TechFactsArtifact.model_validate(document).product_identity.vendor

    try:
        private_key = CryptoSigner.read_private_key(key)
    except SignatureError as e:
        _fail(str(e))
    if private_key.readable_by_others:
        console.print(
            f"[yellow]Warning: other users can read {safe_text(str(key))}; "
            f"run chmod 600 on it[/yellow]"
        )
    try:
        signed = CryptoSigner.sign_artifact(
            document,
            private_key.pem,
            role=role,
            signer_identity=identity,
            public_key_ref=public_key_ref,
            replace=replace,
        )
    except (OSError, SignatureError) as e:
        _fail(str(e))

    destination = output or artifact_file
    try:
        write_artifact_json(signed, destination)
    except OSError as e:
        _fail(f"Cannot write {destination}: {e}")

    entry = signed["meta"]["signatures"][-1]
    console.print(
        f"[green]✓[/green] Signed as {safe_text(role)} ({safe_text(identity)}) with {entry['algorithm']}"
    )
    console.print(f"  Key: sha256:{entry['public_key_fingerprint']}")
    console.print(f"  Signatures: {len(signed['meta']['signatures'])}")
    console.print(f"  Output: {safe_text(str(destination))}")


def _load_artifact(path: Path) -> dict[str, Any]:
    """Parse an artifact file and check it against the model; exit 1 on failure."""
    document: dict[str, Any]
    try:
        document = parse_json(path.read_text(encoding="utf-8"))
        TechFactsArtifact.model_validate(document)
    except ValidationError as e:  # before ValueError: pydantic errors subclass it
        _fail(f"{path.name} is not a valid TechFacts artifact ({e.error_count()} errors)")
    except (OSError, ValueError) as e:
        _fail(f"Cannot read {path.name}: {e}")
    return cast(dict[str, Any], document)


def _fail(message: str) -> NoReturn:
    console.print(f"[red]Error: {safe_text(message)}[/red]")
    sys.exit(1)


if __name__ == "__main__":
    main()
