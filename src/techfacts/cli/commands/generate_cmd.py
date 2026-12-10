# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
tf-generate command implementation.

Modular implementation of the TechFacts artifact generation workflow.
This module contains the main generate command and its helper functions.
"""

import gzip
import json
import shutil
import stat
import sys
import tarfile
import tempfile
import traceback
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Any, TypedDict

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.artifact_io import write_artifact_json
from techfacts.cli.bom_copies import BomCopies, UnsafeBomFile
from techfacts.cli.legacy_template import move_vulnerability_disclosure
from techfacts.cli.options import HomePath
from techfacts.cli.terminal import install_safe_diagnostics, safe_lines, safe_text
from techfacts.cli.workflows.generate import (
    check_required_sections,
    generate_artifact,
    missing_required_fields,
    normalize_unfilled,
)
from techfacts.crypto.signer import CryptoSigner
from techfacts.exceptions import BomError, TechFactsError, TemplateError
from techfacts.exporters.cyclonedx_exporter import CycloneDXExporter
from techfacts.models.artifact import SignerRole, TechFactsArtifact, product_display_name
from techfacts.validation.file_loaders import template_profiles, template_section
from techfacts.version import REPO_URL, __version__

# emoji=False: a template value such as ":white_check_mark:" prints as typed
console = Console(emoji=False)


def load_vendor_template(template_path: str) -> dict[str, Any]:
    """Load a vendor template from JSON or Markdown.

    Markdown templates (``.md``) are parsed via the structured Markdown
    parser, which converts headings, key-value lists, and pipe tables
    into the same dict structure as JSON templates. This allows vendors
    to write templates in a more readable format while the CLI handles
    conversion transparently.
    """
    path = Path(template_path)

    try:
        if path.suffix.lower() in (".md", ".markdown"):
            from techfacts.cli.md_parser import parse_markdown_template

            template = parse_markdown_template(path)
        else:
            with open(path, encoding="utf-8") as f:
                template = json.load(f)
    except (UnicodeDecodeError, ValueError) as e:
        # json.JSONDecodeError and md_parser's "no parseable sections" are ValueErrors
        raise TemplateError(f"Cannot read template {path.name}: {e}") from e

    check_required_sections(template)

    move = move_vulnerability_disclosure(template)
    if move.moved:
        console.print(
            "  [yellow]⚠ Template uses the removed vulnerability_disclosure section. "
            f"tf-generate copied {', '.join(move.moved)} into the compliance profile; "
            "move them there in the template.[/yellow]"
        )
    if move.ignored:
        console.print(
            "  [yellow]⚠ tf-generate ignored these keys of the removed "
            "vulnerability_disclosure section (no compliance field matches them): "
            f"{safe_text(', '.join(move.ignored))}[/yellow]"
        )
    if move.conflicts:
        console.print(
            "  [yellow]⚠ The removed vulnerability_disclosure section and the compliance "
            f"profile give different values for {', '.join(move.conflicts)}. "
            "tf-generate kept the compliance profile's values.[/yellow]"
        )
    if move.unreadable:
        console.print(
            "  [yellow]⚠ tf-generate ignored the removed vulnerability_disclosure section: "
            "it is not an object of fields.[/yellow]"
        )
    # A TODO or TBD in a JSON template is no answer, as md_parser reads Markdown,
    # so no TODO path reaches the BOM scan and no TODO name reaches the console
    return normalize_unfilled(move.template)


class NoTemplateInBundle(ValueError):
    """A bundle that extracts cleanly but holds no template.md."""


def extract_bundle(bundle_path: str) -> tuple[str, str]:
    """Extract a .zip or .tar.gz bundle to a temporary directory.

    Bundles created by tf-wizard contain ``template.md`` at the root and BOM
    files under ``boms/``.  The bom_references in ``template.md`` use relative
    paths (e.g. ``boms/sbom.json``) that resolve correctly once the bundle is
    extracted.

    A bundle holds only regular files and directories. tf-generate checks
    every member before it extracts any, and refuses the bundle when one is a
    link, a hard link, a device or a FIFO, or when its name is absolute,
    holds a backslash or a drive letter, or has a ``..`` part. The tar
    ``data`` filter then applies the same rules a second time.

    A bundle cut short in a download, or changed on disk, is a bundle error.
    tarfile stops reading at the end-of-archive marker and so never reaches
    the gzip checksum, so tf-generate reads the whole gzip stream first.
    zipfile checks each member's checksum as it extracts it.

    Args:
        bundle_path: Path to the ``.zip`` or ``.tar.gz`` bundle file.

    Returns:
        A ``(template_md_path, tempdir_path)`` tuple.  Caller must remove
        *tempdir_path* after use.

    Raises:
        ValueError: If the bundle cannot be read, holds a member of the
            kinds above, or holds no ``template.md`` file
            (NoTemplateInBundle, a ValueError).
    """
    inp = Path(bundle_path)
    tempdir = tempfile.mkdtemp(prefix="tf-bundle-")
    try:
        if inp.suffix.lower() == ".zip":
            with zipfile.ZipFile(bundle_path, "r") as zf:
                for info in zf.infolist():
                    _check_bundle_name(info.filename, info.is_dir())
                    kind = stat.S_IFMT(info.external_attr >> 16)
                    if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
                        raise ValueError(
                            f"Bundle member {info.filename} is not a regular file or directory"
                        )
                zf.extractall(tempdir)
        else:
            with gzip.open(bundle_path) as stream:
                while stream.read(1 << 20):
                    pass
            with tarfile.open(bundle_path, "r:gz") as tf:
                members = tf.getmembers()
                for member in members:
                    _check_bundle_name(member.name, member.isdir())
                    if not (member.isfile() or member.isdir()):
                        raise ValueError(
                            f"Bundle member {member.name} is not a regular file or directory"
                        )
                tf.extractall(tempdir, members=members, filter="data")

        candidates = sorted(Path(tempdir).glob("template.md"))
        if not candidates:
            candidates = sorted(Path(tempdir).rglob("*.md"))
        if not candidates:
            raise NoTemplateInBundle("Bundle contains no template.md file")

        return str(candidates[0]), tempdir

    except (tarfile.TarError, zipfile.BadZipFile, gzip.BadGzipFile, EOFError, zlib.error) as e:
        # Includes the data filter's refusals, an unreadable archive, a stream
        # that ends early and compressed data that fails its checksum
        shutil.rmtree(tempdir, ignore_errors=True)
        raise ValueError(f"Cannot extract {inp.name}: {e}") from e
    except Exception:
        shutil.rmtree(tempdir, ignore_errors=True)
        raise


def _check_bundle_name(name: str, is_dir: bool) -> None:
    """Refuse a bundle member name that could land outside the extraction directory."""
    parts = PurePosixPath(name).parts
    if (
        name.startswith(("/", "\\"))
        or "\\" in name
        or (parts and ":" in parts[0])
        or ".." in parts
        # "./" names the bundle's top directory; a file needs a name
        or (not parts and not is_dir)
    ):
        raise ValueError(f"Bundle contains unsafe path: {name}")


def bom_reference_roots(template_path: str | None) -> list[Path]:
    """Directories a template's bom_references may read from.

    The working directory, then the template's directory when a template is
    given, each resolved with every link followed. The last entry is the
    directory relative references start from.
    """
    roots = [Path.cwd().resolve(strict=True)]
    if template_path:
        roots.append(Path(template_path).parent.resolve(strict=True))
    return roots


class BomPaths(TypedDict):
    """BOM file paths a template's bom_references resolve to."""

    sbom: str | None
    vex: str | None
    bom_files: list[str]
    # References to files that do not exist, as the template gives them
    missing: list[str]


def extract_bom_paths_from_template(
    vendor_template: dict[str, Any], template_path: str | None = None
) -> BomPaths:
    """
    Extract BOM file paths from vendor template's lifecycle.bom_references field.

    Supports two formats per entry:
      - String: "path/to/sbom.json"
      - Object: {"path": "path/to/sbom.json", "format": "cyclonedx"}

    Paths are resolved relative to the vendor template file location (if provided)
    or treated as absolute/cwd-relative.

    Args:
        vendor_template: Parsed vendor template dict
        template_path: Path to the vendor template file (for relative path resolution)

    Returns:
        Dict with keys 'sbom', 'vex', 'bom_files' containing resolved file paths.
        'sbom' and 'vex' are single paths (or None), 'bom_files' is a list of other BOMs.
        'missing' lists, as the template gives them, references to files that do not exist.
    """
    result: BomPaths = {"sbom": None, "vex": None, "bom_files": [], "missing": []}

    # Look for bom_references in the lifecycle profile, found where the artifact finds it
    lifecycle = template_section(template_profiles(vendor_template), "lifecycle")
    bom_refs = template_section(lifecycle, "bom_references")

    # A template that lists its profiles under security_profiles can still give
    # bom_references in a top-level lifecycle section
    if not bom_refs:
        bom_refs = template_section(
            template_section(vendor_template, "lifecycle"), "bom_references"
        )

    # Also check top-level bom_references for convenience
    if not bom_refs:
        bom_refs = template_section(vendor_template, "bom_references")

    if not bom_refs:
        return result

    # Build the set of allowed confinement roots for BOM path resolution.
    #
    # Paths are resolved relative to the template's directory but must remain
    # within at least one of these roots to prevent path traversal attacks.
    # Using a union of cwd + template.parent allows the common project layout
    # where templates and BOMs live in sibling directories:
    #
    #   project/
    #     templates/vendor-template.md   ← template.parent
    #     boms/vendor-sbom.json          ← ../boms/vendor-sbom.json in bom_references
    #
    # Both roots are always resolved to absolute canonical paths so that ".."
    # segments cannot bypass the check.
    _conf_roots = bom_reference_roots(template_path)
    # Relative paths are resolved from the template directory (or cwd)
    _rel_base = _conf_roots[-1]

    def _within(p: Path, root: Path) -> bool:
        """Return True if *p* is equal to or a descendant of *root*."""
        try:
            p.relative_to(root)
            return True
        except ValueError:
            return False

    def resolve_path(ref_entry: Any, key: str) -> str | None:
        """Extract and resolve a path from a string, dict or list entry.

        A list gives alternative paths for one file, and the one that exists
        wins. When two exist, the list names two files of one BOM type, and
        resolve_path raises BomError: an artifact reads one file of each type.

        Security: all resolved paths are validated to remain within the
        union of {cwd, template.parent}. This prevents path traversal
        attacks where a malicious template uses bom_references like
        ``../../etc/passwd`` to read arbitrary files while allowing the
        common sibling-directory layout (``../boms/sbom.json``).
        """
        raw_path: Any
        if isinstance(ref_entry, str):
            raw_path = ref_entry
        elif isinstance(ref_entry, dict):
            raw_path = ref_entry.get("path") or ref_entry.get("ref")
        elif isinstance(ref_entry, list):
            found = [resolved for item in ref_entry if (resolved := resolve_path(item, key))]
            if len(found) > 1:
                raise BomError(
                    f"The template's bom_references.{key} names {len(found)} files that exist "
                    f"({', '.join(Path(p).name for p in found)}). An artifact reads one file "
                    "of each BOM type: name one, or generate a separate artifact for each file."
                )
            return found[0] if found else None
        else:
            return None

        if not raw_path or not isinstance(raw_path, str):
            return None

        # Resolve relative to template directory (or cwd when no template),
        # following every link. A non-strict resolve stops expanding a path
        # longer than PATH_MAX and can place a file outside the roots inside them.
        joined = _rel_base / raw_path
        try:
            path = joined.resolve(strict=True)
            exists = True
        except (FileNotFoundError, NotADirectoryError):
            # Nothing to read; the lexical path still decides whether it escapes
            path = joined.resolve()
            exists = False
        except OSError as e:
            raise BomError(
                f"Cannot read BOM reference {raw_path!r}: cannot resolve its path "
                f"({e.strerror or e})"
            ) from e

        # Security: resolved path must be within at least one allowed root
        if not any(_within(path, root) for root in _conf_roots):
            raise BomError(
                f"BOM reference path escapes allowed directories: {raw_path!r} "
                f"(resolved to {path}). Path must be under one of: "
                f"{[str(r) for r in _conf_roots]}"
            )

        if not exists:
            result["missing"].append(raw_path)
            return None
        return str(path)

    # Map BOM reference keys to their roles
    for key, entry in bom_refs.items():
        key_lower = key.lower()
        resolved = resolve_path(entry, key)
        if not resolved:
            continue

        if key_lower == "sbom":
            result["sbom"] = resolved
        elif key_lower == "vex":
            result["vex"] = resolved
        else:
            # cbom, hbom, mbom, obom and saasbom all go to bom_files
            result["bom_files"].append(resolved)

    return result


def default_key_paths() -> tuple[Path, Path]:
    """Private and public key used by --sign when no --key-file is given."""
    keys_dir = Path.home() / ".techfacts" / "keys"
    return keys_dir / "ed25519-private.pem", keys_dir / "ed25519-public.pem"


def sign_document(document: dict[str, Any], key_file: str | None) -> dict[str, Any]:
    """Add a vendor signature to the artifact JSON and return the signed copy.

    Without --key-file, signs with ~/.techfacts/keys/ed25519-private.pem and
    creates that key (mode 0600) on first use. The key type sets the algorithm.
    Each key file is read once, through its checks, and signed with the
    bytes that passed them.
    """
    if key_file:
        key_path = Path(key_file)
        console.print(f"  [dim]Using key file: {safe_text(key_path)}[/dim]")
        key = CryptoSigner.read_private_key(key_path)
        if key.readable_by_others:
            console.print(
                f"  [yellow]Warning: other users can read {safe_text(key_path)}; "
                "run chmod 600 on it[/yellow]"
            )
        private_pem = key.pem
    else:
        key_path, public_path = default_key_paths()
        key_path.parent.parent.parent.mkdir(parents=True, exist_ok=True)  # home
        CryptoSigner.make_key_dir(key_path.parent.parent, 0o755)
        CryptoSigner.make_key_dir(key_path.parent, 0o700)
        private_pem, created = CryptoSigner.ensure_private_key(key_path, public_path)
        if created:
            console.print("  [green]✓[/green] Generated Ed25519 key pair:")
            console.print(f"    Private: {safe_text(key_path)} (mode 600)")
            console.print(f"    Public:  {safe_text(public_path)}")
        else:
            console.print(f"  [dim]Using default key: {safe_text(key_path)}[/dim]")
        console.print(
            f"  [dim]Publish {safe_text(public_path)} so buyers can run "
            "tf-verify --public-key against it[/dim]"
        )

    signed = CryptoSigner.sign_artifact(
        document,
        private_pem,
        role=SignerRole.VENDOR.value,
        signer_identity=document["product_identity"]["vendor"],
    )
    entry = signed["meta"]["signatures"][-1]
    console.print(
        f"  [green]✓[/green] Signed with {entry['algorithm']} "
        f"(key sha256:{entry['public_key_fingerprint'][:16]}...)"
    )
    return signed


def export_artifact(document: dict[str, Any], output_path: str) -> None:
    """Write the artifact JSON, with any signatures, to output_path."""
    write_artifact_json(document, Path(output_path))
    console.print(f"  [green]✓[/green] Artifact exported: {output_path}")


BOM_DISCOVERY_PATTERNS: dict[str, tuple[str, ...]] = {
    bom_type: (f"*.{bom_type}.json", f"*-{bom_type}.json", f"{bom_type}.json")
    for bom_type in ("sbom", "vex", "cbom", "hbom", "mbom", "saasbom", "obom")
}

# Discovered types that reach the run through bom_files, with the names
# tf-generate prints for them
_DISCOVERED_BOM_FILE_TYPES = {
    "cbom": "CBOM",
    "hbom": "HBOM",
    "mbom": "MBOM",
    "saasbom": "SaaSBOM",
    "obom": "OBOM",
}


def discover_bom_files(directory: Path) -> dict[str, list[str]]:
    """BOM files in ``directory`` (not its subdirectories), by type.

    A file counts when its name matches one of the type's patterns, such as
    ``app-sbom.json``, ``app.sbom.json`` or ``sbom.json``. Each type's list
    is sorted and holds each file once, so the first entry does not depend
    on directory order. A symbolic link to a file outside ``directory``, and
    a link whose path cannot be resolved, is skipped and named on the
    console: whoever planted it could otherwise pull any file the operator
    can read into the artifact and label. tf-generate reads each file it
    loads from a private copy (see ``BomCopies``), which checks it again.
    """
    root = directory.resolve(strict=True)
    found: dict[str, list[str]] = {}
    skipped: dict[str, str] = {}
    for bom_type, patterns in BOM_DISCOVERY_PATTERNS.items():
        inside: set[str] = set()
        for path in {match for pattern in patterns for match in directory.glob(pattern)}:
            if not path.is_file():
                continue
            try:
                resolved = path.resolve(strict=True)
            except OSError as e:
                skipped[path.name] = f"cannot resolve its path ({e.strerror or e})"
                continue
            if resolved.is_relative_to(root):
                inside.add(str(path))
            else:
                skipped[path.name] = f"it links to a file outside {root}"
        found[bom_type] = sorted(inside)
    for name, reason in sorted(skipped.items()):
        _note_skipped(name, reason)
    return found


def _note_skipped(name: str, reason: str) -> None:
    """Name a discovered file tf-generate does not load, and why."""
    console.print(f"  [yellow]![/yellow] Skipped {safe_text(name)}: {safe_text(reason)}")


def _copy_discovered(copies: BomCopies, path: str, roots: list[Path]) -> str | None:
    """A private copy of a discovered BOM, or None after naming why it was skipped."""
    try:
        return copies.copy(path, roots)
    except UnsafeBomFile as e:
        _note_skipped(Path(path).name, e.reason)
        return None


def _note_ignored(kind: str, others: list[str]) -> None:
    """Name the extra discovered files tf-generate does not load."""
    if others:
        console.print(
            f"  [yellow]![/yellow] Also found, not loaded (one {kind} per run): "
            f"{safe_text(', '.join(others))}"
        )


def display_summary(
    artifact: TechFactsArtifact,
    baseline_results: dict[str, Any],
    output_path: str,
    signed: bool = True,
) -> None:
    """Display generation summary."""
    console.print("\n" + "=" * 80)
    console.print("[bold green]✓ TechFacts Artifact Generated Successfully![/bold green]")
    console.print("=" * 80 + "\n")

    # Artifact details
    console.print(f"[cyan]Product:[/cyan] {safe_text(artifact.product_identity.display_name())}")
    baselines = ", ".join(safe_text(b) for b in artifact.meta.baseline_standards)
    console.print(f"[cyan]Baselines:[/cyan] {baselines}")
    console.print(f"[cyan]Assurance:[/cyan] {artifact.meta.assurance_level.value}")
    console.print(f"[cyan]Output:[/cyan] {output_path}")

    # Multi-baseline compliance summary
    if baseline_results:
        console.print("\n[bold]Compliance Summary (Multi-Baseline):[/bold]")
        table = Table(show_header=True)
        table.add_column("Baseline", style="cyan")
        table.add_column("Compliance", justify="right")
        table.add_column("Deviations", justify="right")

        for baseline_id, result_data in baseline_results.items():
            result = result_data["result"]
            compliance = result.compliance_percentage
            deviation_count = len(result_data["deviations"])

            compliance_color = (
                "green" if compliance >= 90 else "yellow" if compliance >= 70 else "red"
            )
            table.add_row(
                safe_text(baseline_id),
                f"[{compliance_color}]{compliance:.1f}%[/{compliance_color}]",
                str(deviation_count),
            )

        console.print(table)

        # IEC 62443 SL-C report (if baseline was validated)
        if "TF_IEC62443_SL_V1" in baseline_results:
            from techfacts.scoring.sl_capability import compute_sl_capability, format_sl_report

            sl_result = baseline_results["TF_IEC62443_SL_V1"]["result"]
            sl_score = compute_sl_capability(sl_result)
            console.print()
            console.print(format_sl_report(sl_score))

    # Next steps
    output = safe_text(output_path)
    console.print("\n[bold]Next Steps:[/bold]")
    console.print("  1. Review the generated artifact")
    if signed:
        console.print(
            f"  2. Validate and check the signature: [cyan]tf-validate {output} "
            "--public-key PUBLIC_KEY[/cyan]"
        )
    else:
        console.print(f"  2. Sign it: [cyan]tf-sign {output} --key PRIVATE_KEY[/cyan]")
        console.print(
            f"  3. Validate and check the signature: [cyan]tf-validate {output} "
            "--public-key PUBLIC_KEY[/cyan]"
        )
    console.print(f"  {3 if signed else 4}. Publish to: https://example.com/.well-known/techfacts/")


@click.command()
@click.version_option(version=__version__, prog_name="tf-generate")
@click.option(
    "--baseline",
    "-b",
    "baselines",
    type=str,
    multiple=True,
    required=False,
    help="Security baseline(s) to validate against (can specify multiple).",
)
@click.option(
    "--all-baselines",
    "-a",
    is_flag=True,
    default=False,
    help="Automatically load and validate against ALL available baselines.",
)
@click.option(
    "--sbom",
    "-s",
    type=HomePath(exists=True),
    required=False,
    help="Path to pre-generated SBOM file (CycloneDX or SPDX format). Optional if --input template contains bom_references.",
)
@click.option(
    "--bom-file",
    "-B",
    "bom_files",
    type=HomePath(exists=True),
    multiple=True,
    help="Path to BOM file (SBOM, HBOM, CBOM, etc). Can specify multiple times. Optional if --input template contains bom_references.",
)
@click.option(
    "--vex",
    type=HomePath(exists=True),
    required=False,
    help="Path to pre-generated VEX document.",
)
@click.option(
    "--output",
    "-o",
    type=HomePath(),
    default="techfacts-artifact.json",
    help="Output path for generated artifact.",
)
@click.option(
    "--sign/--no-sign",
    default=True,
    help="Add a vendor signature to meta.signatures.",
)
@click.option(
    "--key-file",
    type=HomePath(exists=True, dir_okay=False),
    help="PEM private key for --sign (Ed25519 or RSA-4096). "
    "Default: ~/.techfacts/keys/ed25519-private.pem, created on first use.",
)
@click.option(
    "--assurance-level",
    type=click.Choice(["SELF_ATTESTED", "LAB_VERIFIED", "THIRD_PARTY_AUDITED"]),
    default="SELF_ATTESTED",
    help="Assurance level for the artifact.",
)
@click.option(
    "--interactive/--no-interactive",
    default=True,
    help="Interactive mode for collecting information.",
)
@click.option(
    "--export-label",
    type=HomePath(),
    help="Export HTML TechFacts Label (procurement-friendly report).",
)
@click.option(
    "--executive-view",
    is_flag=True,
    default=False,
    help="Generate simplified executive dashboard (one-page board presentation format).",
)
@click.option(
    "--export-cyclonedx",
    type=HomePath(),
    help="Export CycloneDX attestation bundle (in-toto format).",
)
@click.option(
    "--input",
    "-i",
    type=HomePath(exists=True),
    help="Vendor template file (.md recommended, .json supported) or a bundle archive (.zip, .tar.gz) created by tf-wizard. A bundle holds template.md and the BOM files at the paths the template names, so it needs no --bom-file.",
)
@click.option(
    "--tier-level",
    type=click.IntRange(1, 3),
    default=2,
    help="Field tier level: 1=Core, 2=Core+Extended, 3=All fields.",
)
@click.option(
    "--sbom-summary/--no-sbom-summary",
    default=True,
    help="Display SBOM component summary during validation.",
)
@click.option(
    "--auto-discover",
    is_flag=True,
    default=False,
    help="Automatically discover and load BOM files from current directory (*.sbom.json, *.vex.json, *.cbom.json, etc).",
)
@click.option(
    "--export-network-rules",
    type=HomePath(),
    default=None,
    help="Export network rules as JSON for firewall orchestration.",
)
@click.option(
    "--export-decision-gate",
    type=HomePath(),
    default=None,
    help="Export decision gate JSON for internal security review automation.",
)
def generate(
    baselines: tuple[str, ...],
    all_baselines: bool,
    sbom: str | None,
    bom_files: tuple[str, ...],
    vex: str | None,
    output: str,
    sign: bool,
    key_file: str | None,
    assurance_level: str,
    interactive: bool,
    export_label: str | None,
    executive_view: bool,
    export_cyclonedx: str | None,
    input: str | None,
    tier_level: int,
    sbom_summary: bool,
    auto_discover: bool,
    export_network_rules: str | None,
    export_decision_gate: str | None,
) -> None:
    """
    Generate TechFacts artifact from a vendor template or pre-generated BOM files.

    Recommended: tf-generate --input template.md --all-baselines --no-interactive

    The vendor template contains product identity, governance, security profiles,
    and bom_references paths. tf-generate loads the BOM files that bom_references
    names, so you need no --sbom or --bom-file.

    Vendors pre-generate SBOMs with their choice of tools (syft, trivy, cdxgen).
    TechFacts loads and validates these files without inspecting a running system.
    """
    install_safe_diagnostics()

    # Auto-load all baselines if --all-baselines flag or no baselines specified
    if all_baselines or not baselines:
        registry_path = BaselineRegistry.get_bundled_registry_path()
        try:
            registry = BaselineRegistry(registry_path)
        except TechFactsError as e:
            console.print(f"[red]Error: {safe_text(e)}[/red]")
            sys.exit(1)
        available_baselines = registry.list_baselines()

        # Filter out deprecated/disabled baselines
        baselines = tuple(
            [b for b in available_baselines if "DEPRECATED" not in b and "DISABLED" not in b]
        )

        if all_baselines:
            console.print(
                "[bold cyan]🔍 Auto-loading ALL available baselines from registry...[/bold cyan]"
            )
        else:
            console.print(
                "[dim]No baselines specified - auto-loading all available baselines...[/dim]"
            )

        # Plugin baseline IDs come from files in the user's home directory
        loaded = ", ".join(safe_text(b) for b in baselines)
        console.print(f"[green]✓[/green] Loaded {len(baselines)} baselines: {loaded}\n")

    _bundle_tempdir: str | None = None
    # Every later step reads a BOM from a private copy of the file that
    # passed the checks, never from the name the operator or template gave
    bom_copies = BomCopies()
    try:
        sbom = bom_copies.copy(sbom) if sbom else None
        vex = bom_copies.copy(vex) if vex else None
        bom_files = tuple(bom_copies.copy(path) for path in bom_files)

        # Auto-discover BOM files if requested
        if auto_discover:
            console.print(
                "[bold cyan]🔍 Auto-discovering BOM files in current directory...[/bold cyan]"
            )
            discovered_files = discover_bom_files(Path("."))
            discovery_roots = [Path(".").resolve(strict=True)]

            # Explicit --sbom, --vex and --bom-file arguments win over discovery
            if discovered_files["sbom"] and not sbom:
                found = discovered_files["sbom"][0]
                sbom = _copy_discovered(bom_copies, found, discovery_roots)
                if sbom:
                    console.print(f"  [green]✓[/green] Found SBOM: {safe_text(found)}")
                    _note_ignored("SBOM", discovered_files["sbom"][1:])

            if discovered_files["vex"] and not vex:
                found = discovered_files["vex"][0]
                vex = _copy_discovered(bom_copies, found, discovery_roots)
                if vex:
                    console.print(f"  [green]✓[/green] Found VEX: {safe_text(found)}")
                    _note_ignored("VEX", discovered_files["vex"][1:])

            # One file of each type per run, as for the SBOM and VEX above: a
            # second file of a type would merge into the artifact under a
            # reference that names only one of them
            if not bom_files and any(discovered_files[t] for t in _DISCOVERED_BOM_FILE_TYPES):
                copies = []
                for bom_type, label in _DISCOVERED_BOM_FILE_TYPES.items():
                    if not discovered_files[bom_type]:
                        continue
                    found, *others = discovered_files[bom_type]
                    copy = _copy_discovered(bom_copies, found, discovery_roots)
                    if copy:
                        copies.append(copy)
                        console.print(f"  [green]✓[/green] Found BOM: {safe_text(found)}")
                        _note_ignored(label, others)
                bom_files = tuple(copies)

            if not sbom and not bom_files and not vex:
                console.print("[yellow]⚠[/yellow]  No BOM files found in current directory")
                console.print(
                    "[dim]   Expected patterns: *.sbom.json, *.vex.json, *.cbom.json, *.hbom.json, *.mbom.json, *.saasbom.json, *.obom.json[/dim]"
                )
            else:
                console.print("[green]✓[/green] Auto-discovery complete\n")

        # Validate required inputs
        if not sbom and not bom_files and not input:
            console.print("[red]Error: No input provided.[/red]")
            console.print()
            console.print(
                "[bold]Recommended:[/bold] tf-generate --input template.md --all-baselines"
            )
            console.print(
                "  The vendor template includes product info, security profiles, and bom_references."
            )
            console.print(
                "  tf-generate loads the BOM files bom_references names; you need no --sbom or --bom-file."
            )
            console.print()
            console.print(
                "[dim]Alternatively: --sbom <path> or --bom-file <path> to pass BOM files directly.[/dim]"
            )
            console.print(f"[dim]See {REPO_URL}/blob/main/docs/CLI_GUIDE.md for details.[/dim]")
            sys.exit(1)

        console.print(
            Panel.fit(
                f"[bold cyan]TechFacts Generator {__version__}[/bold cyan]\n"
                "[dim]Static Aggregator - No runtime inspection required[/dim]",
                border_style="cyan",
            )
        )

        # Bundle input: extract .zip or .tar.gz, resolve template.md, then proceed normally.
        # Bundles created by tf-wizard contain template.md at the root and BOM files under boms/.
        # bom_references in template.md use relative paths (e.g. boms/sbom.json) that resolve
        # correctly once the bundle is extracted to a temp directory.
        if input:
            inp = Path(input)
            is_bundle = inp.suffix.lower() in (".zip", ".tgz", ".gz") or str(inp).endswith(
                ".tar.gz"
            )
            if is_bundle:
                try:
                    input, _bundle_tempdir = extract_bundle(input)
                except ValueError as exc:
                    console.print(f"[red]Bundle error: {safe_text(exc)}[/red]")
                    if isinstance(exc, NoTemplateInBundle):
                        console.print(
                            "[dim]Bundles must contain template.md at the root level.[/dim]"
                        )
                    sys.exit(1)
                console.print(
                    f"[bold cyan]📦 Bundle extracted → {safe_text(Path(input).name)}[/bold cyan]\n"
                )

        # Load vendor template if provided
        vendor_template = None
        if input:
            console.print("\n[bold]Loading Vendor Template[/bold]")
            vendor_template = load_vendor_template(input)
            prod_id = vendor_template["product_identity"]
            name = product_display_name(
                prod_id.get("vendor", ""),
                prod_id.get("product_name", ""),
                prod_id.get("version", ""),
            )
            console.print(f"  [green]✓[/green] Loaded: {safe_text(name)}")

            # Warn on missing required template fields
            for heading, label in missing_required_fields(vendor_template):
                console.print(f"  [yellow]⚠ Required field missing: {label} in {heading}[/yellow]")

            # Auto-scan BOM files from template's bom_references (if CLI args not provided)
            if not sbom and not bom_files:
                console.print(
                    "\n[bold cyan]📦 Auto-scanning BOM files from template bom_references...[/bold cyan]"
                )
                template_boms = extract_bom_paths_from_template(vendor_template, input)
                reference_roots = bom_reference_roots(input)

                if template_boms["sbom"]:
                    sbom = bom_copies.copy(template_boms["sbom"], reference_roots)
                    console.print(f"  [green]✓[/green] SBOM: {safe_text(template_boms['sbom'])}")

                if template_boms["vex"] and not vex:
                    vex = bom_copies.copy(template_boms["vex"], reference_roots)
                    console.print(f"  [green]✓[/green] VEX: {safe_text(template_boms['vex'])}")

                if template_boms["bom_files"]:
                    bom_files = tuple(
                        bom_copies.copy(bf, reference_roots) for bf in template_boms["bom_files"]
                    )
                    for bf in template_boms["bom_files"]:
                        bom_type = (
                            Path(bf).stem.rsplit("-", 1)[-1].upper()
                            if "-" in Path(bf).stem
                            else "BOM"
                        )
                        console.print(f"  [green]✓[/green] {safe_text(bom_type)}: {safe_text(bf)}")

                for missing in template_boms["missing"]:
                    console.print(
                        f"  [yellow]⚠[/yellow]  BOM file not found: {safe_text(missing)} "
                        "[dim](paths are relative to the template)[/dim]"
                    )

                if not sbom and not bom_files and not vex:
                    if template_boms["missing"]:
                        raise BomError(
                            "No BOM file to read: the template's bom_references name "
                            f"{', '.join(template_boms['missing'])}, which "
                            f"{'does' if len(template_boms['missing']) == 1 else 'do'} not exist"
                        )
                    raise BomError(
                        "No BOM file to read: add bom_references under the template's "
                        'lifecycle, such as "bom_references": {"sbom": {"path": '
                        '"./bom/product-sbom.json"}}, '
                        "or pass --sbom or --bom-file"
                    )
                console.print("[green]✓[/green] Loaded the BOM files the template names\n")

        # Steps 1-7: run the generation pipeline (product identity through
        # artifact assembly). See generate_artifact() for the step-by-step
        # breakdown, extracted so the wizard's /api/generate handler can
        # reuse it.
        artifact, baseline_results = generate_artifact(
            vendor_template=vendor_template,
            bom_files=bom_files,
            sbom=sbom,
            vex=vex,
            baselines=baselines,
            tier_level=tier_level,
            assurance_level=assurance_level,
            interactive=interactive,
            sbom_summary=sbom_summary,
        )

        # Step 8: Sign artifact. The file gets exactly the JSON that was
        # signed; the model is rebuilt from it for the label and exports.
        document = artifact.model_dump(mode="json", by_alias=True, exclude_none=True)
        if sign:
            console.print("\n[bold]Step 8: Cryptographic Signing[/bold]")
            document = sign_document(document, key_file)
            artifact = TechFactsArtifact.model_validate(document)
        else:
            console.print("\n[yellow]Skipping signature (--no-sign)[/yellow]")

        # Step 9: Export
        console.print(f"\n[bold]Step 9: Exporting to {output}[/bold]")
        export_artifact(document, output)

        # Step 10: Export HTML Label (if requested)
        if export_label:
            console.print("\n[bold]Step 10: Generating TechFacts Label[/bold]")

            # Choose which label generator to use
            if executive_view:
                from techfacts.reporting.label_generator import generate_executive_dashboard

                label_path = generate_executive_dashboard(artifact, baseline_results, export_label)
                console.print(f"  [green]✓[/green] Executive Dashboard exported: {label_path}")
            else:
                from techfacts.reporting.bom_breakdown import load_bom_documents
                from techfacts.reporting.label_generator import generate_html_label

                # The BOM breakdown shows the files this run loaded, never other
                # files that share their name prefix
                label_path = generate_html_label(
                    artifact,
                    baseline_results,
                    export_label,
                    bom_documents=load_bom_documents(
                        [path for path in (sbom, vex, *bom_files) if path]
                    ),
                )
                console.print(f"  [green]✓[/green] HTML Label exported: {label_path}")

        # Step 11: Export CycloneDX Attestation (if requested)
        if export_cyclonedx:
            console.print("\n[bold]Step 11: Generating CycloneDX Attestation[/bold]")
            exporter = CycloneDXExporter()
            attestation = exporter.export_attestation(
                artifact=artifact,
                baseline_results={
                    baseline_id: data["result"] for baseline_id, data in baseline_results.items()
                },
                output_format="json",
            )
            with open(export_cyclonedx, "w") as f:
                f.write(attestation)
            console.print(f"  [green]✓[/green] CycloneDX attestation exported: {export_cyclonedx}")
            console.print(
                "  [dim]Format: in-toto Statement v1 (https://in-toto.io/Statement/v1)[/dim]"
            )

        # Step 12: Export Network Rules (if requested)
        if export_network_rules:
            console.print("\n[bold]Step 12: Exporting Network Rules[/bold]")
            from techfacts.reporting.network_export import extract_network_rules

            # Get network requirements from the artifact's one component
            nr_component = artifact.single_component("the network rules export")
            nr_connectivity = getattr(nr_component.security_profiles, "connectivity", None)
            nr_requirements = (
                getattr(nr_connectivity, "network_requirements", []) if nr_connectivity else []
            )

            product_str = artifact.product_identity.display_name()
            network_data = extract_network_rules(nr_requirements, product_str)

            with open(export_network_rules, "w") as f:
                json.dump(network_data, f, indent=2)
            console.print(f"  [green]\u2713[/green] Network rules exported: {export_network_rules}")

        # Step 13: Export Decision Gate (if requested)
        if export_decision_gate:
            console.print("\n[bold]Step 13: Exporting Decision Gate[/bold]")
            from techfacts.reporting.decision_gate import extract_decision_gate

            dg_component = artifact.single_component("the decision gate export")
            gate_data = extract_decision_gate(artifact, dg_component)
            with open(export_decision_gate, "w") as f:
                json.dump(gate_data, f, indent=2)
            console.print(f"  [green]\u2713[/green] Decision gate exported: {export_decision_gate}")

        # Success summary
        display_summary(artifact, baseline_results, output, signed=sign)

    except (TechFactsError, FileNotFoundError) as e:
        console.print(f"\n[red]Error: {safe_text(e)}[/red]")
        sys.exit(1)
    except KeyboardInterrupt:
        console.print("\n[yellow]Operation cancelled by user[/yellow]")
        sys.exit(0)
    except Exception as e:
        # The message and traceback can quote template text: print both
        # neutralized rather than let Python print them as they are
        console.print(f"\n[red]Unexpected error: {safe_text(e)}[/red]")
        sys.stderr.write(safe_lines("".join(traceback.format_exception(e))))
        sys.exit(1)
    finally:
        bom_copies.remove()
        if _bundle_tempdir:
            shutil.rmtree(_bundle_tempdir, ignore_errors=True)
