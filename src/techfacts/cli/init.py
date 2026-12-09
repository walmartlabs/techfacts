# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
tf-init: CLI tool for initializing TechFacts workspace.

This tool sets up:
1. Directory structure
2. Example configuration files
3. Cryptographic keypairs
4. Template artifacts, or with --minimal a starter vendor template
"""

import os
import stat
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

import click
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm

from techfacts.cli.product_archetypes import SOURCE_HINT
from techfacts.cli.template_sections import ProductType, get_sections_for_type
from techfacts.cli.terminal import install_safe_diagnostics
from techfacts.crypto.signer import CryptoSigner
from techfacts.version import REPO_URL, SCHEMA_URL

if TYPE_CHECKING:
    from techfacts.cli.product_archetypes import ProductArchetype

console = Console()


class _Starter(NamedTuple):
    """The starter vendor template tf-init --minimal wrote."""

    path: Path
    format_label: str
    source_label: str
    field_count: int
    archetype: "ProductArchetype | None"


@click.command()
@click.option(
    "--path",
    "-p",
    type=click.Path(),
    default=".",
    help="Path to initialize TechFacts workspace",
)
@click.option(
    "--generate-keys/--no-generate-keys",
    default=True,
    help="Generate Ed25519 keypair",
)
@click.option(
    "--create-template/--no-create-template",
    default=True,
    help="Create template artifact file",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Output path for template (default: techfacts-template.md in --path)",
)
@click.option(
    "--format",
    "fmt",
    type=click.Choice(["md", "json"], case_sensitive=False),
    default="md",
    help="Template output format (default: md). JSON preserved for backward compatibility.",
)
@click.option(
    "--minimal",
    "-m",
    is_flag=True,
    help="Write a minimal 15-field Tier 1 vendor template (5 min to complete) "
    "in place of the example artifacts",
)
@click.option(
    "--archetype",
    "-a",
    type=click.Choice(
        ["iot_gateway", "plc", "hmi", "medical_device", "cloud_service"],
        case_sensitive=False,
    ),
    help="Pre-fill template from a product archetype (use with --minimal)",
)
@click.option(
    "--type",
    "product_type",
    type=click.Choice(["saas", "iot", "software", "appliance", "full"], case_sensitive=False),
    default=None,
    help="Product type for template generation. Generates a template with only applicable sections.",
)
def main(
    path: str,
    generate_keys: bool,
    create_template: bool,
    output: str,
    fmt: str,
    minimal: bool,
    archetype: str | None,
    product_type: str | None,
) -> None:
    """Initialize a TechFacts workspace.

    Creates:
      - .techfacts/ directory structure
      - Cryptographic keypairs (Ed25519)
      - Template configuration files
      - Example artifact templates

    Templates default to Markdown format (.md), which renders in GitHub,
    works with any AI model, and supports pipe tables for network rules.
    Use --format json for backward compatibility with JSON tooling.

    Use --minimal for a 15-field starter template (5 minutes to complete)
    in place of the example artifacts.
    Use --archetype with --minimal to pre-fill from a product type.
    Use --type to write only a product-type-specific template with
    applicable sections, without setting up the workspace.

    For interactive template creation, use the HTML wizard: tf-wizard
    For AI-assisted creation, see https://github.com/walmartlabs/techfacts/blob/main/SKILL.md

    Examples:
        tf-init --minimal
        tf-init --minimal --archetype iot_gateway
        tf-init --minimal --format json -o my-product.json
        tf-init --type iot
        tf-init --path ./my-project
    """
    install_safe_diagnostics()
    folder = Path(path)

    # Product-type template generation (fast path): the template only
    if product_type:
        pt = ProductType(product_type.lower())
        content = _build_typed_markdown(pt)
        out_path = Path(output) if output else folder / f"techfacts-template-{product_type}.md"
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(content, encoding="utf-8")
        section_count = len(get_sections_for_type(pt))
        console.print(f"[green]Created:[/green] {out_path}")
        console.print(f"[dim]{section_count} sections for {product_type} product type[/dim]")
        sys.exit(0)

    starter: _Starter | None = None
    try:
        console.print(
            Panel.fit(
                "[bold cyan]TechFacts Workspace Initialization[/bold cyan]\n"
                "[dim]Setting up directory structure and keys[/dim]",
                border_style="cyan",
            )
        )

        workspace = folder.resolve()
        techfacts_dir = workspace / ".techfacts"

        console.print(f"\n[bold]Workspace:[/bold] {workspace}")

        # Create directory structure
        console.print("\n[bold]Step 1: Creating Directory Structure[/bold]")
        bom_dir = workspace / "bom"
        keys_dir = techfacts_dir / "keys"
        directories = [
            techfacts_dir,
            keys_dir,
            techfacts_dir / "artifacts",
            techfacts_dir / "templates",
            bom_dir,
        ]

        # Only the owner may add or replace files in .techfacts and next to the
        # private keys. Raises on a directory that is a link, that another user
        # owns or that other users can change.
        key_dir_modes = {techfacts_dir: 0o755, keys_dir: 0o700}
        workspace.mkdir(parents=True, exist_ok=True)
        for directory in directories:
            if directory in key_dir_modes:
                created = CryptoSigner.make_key_dir(directory, key_dir_modes[directory])
            else:
                created = not directory.exists()
                directory.mkdir(parents=True, exist_ok=True)
            if created:
                console.print(f"  [green]✓[/green] Created: {directory.relative_to(workspace)}")
            else:
                console.print(f"  [yellow]⊘[/yellow] Exists: {directory.relative_to(workspace)}")

        # Create bom/README.md if it does not exist
        bom_readme = bom_dir / "README.md"
        if not bom_readme.exists():
            bom_readme.write_text(
                "# BOM Files\n"
                "\n"
                "Place your SBOM, VEX, and CBOM files here.\n"
                "\n"
                f"See {REPO_URL}/blob/main/docs/BOM_QUICKSTART.md for generation commands.\n"
                "\n"
                "Update the Lifecycle section in your template with paths:\n"
                "\n"
                "```markdown\n"
                "- **SBOM:** ./bom/product-sbom.json\n"
                "- **VEX:** ./bom/product-vex.json\n"
                "```\n",
                encoding="utf-8",
            )
            console.print("  [green]✓[/green] Created: bom/README.md")

        # Generate keypairs
        if generate_keys:
            console.print("\n[bold]Step 2: Generating Cryptographic Keys[/bold]")
            _generate_keys(techfacts_dir / "keys")
        else:
            console.print("\n[yellow]Skipping key generation[/yellow]")

        # Create template
        if minimal:
            # The starter vendor template takes the place of the example artifacts
            console.print("\n[bold]Step 3: Writing the Starter Template[/bold]")
            default_name = (
                "techfacts-template.md" if fmt.lower() == "md" else "techfacts-template.json"
            )
            starter = _generate_minimal_template(
                Path(output) if output else folder / default_name, fmt, archetype
            )
        elif create_template:
            console.print("\n[bold]Step 3: Creating Template Files[/bold]")
            _create_templates(techfacts_dir / "templates")
        else:
            console.print("\n[yellow]Skipping template creation[/yellow]")

        # Create config file
        console.print("\n[bold]Step 4: Creating Configuration[/bold]")
        _create_config(techfacts_dir)

        # Create .gitignore
        _create_gitignore(techfacts_dir)

    except Exception as e:
        console.print(f"\n[red]Error: {e}[/red]")
        sys.exit(1)

    # Success summary
    if starter is not None:
        _print_starter_summary(starter)
        return
    console.print(
        Panel.fit(
            "[bold green]✓ Workspace Initialized[/bold green]\n\n"
            f"[cyan]Location:[/cyan] {techfacts_dir}\n"
            f"[cyan]Keys:[/cyan] {techfacts_dir / 'keys'}\n"
            f"[cyan]Templates:[/cyan] {techfacts_dir / 'templates'}\n\n"
            "[bold]Next Steps:[/bold]\n"
            "  1. Review configuration in .techfacts/config.json\n"
            "  2. Customize templates in .techfacts/templates/\n"
            "  3. Generate artifact: [cyan]tf-generate --help[/cyan]",
            border_style="green",
        )
    )


def _ask_for_rsa_key() -> bool:
    """Whether to add an RSA-4096 pair. With no input, as in a script or CI job: no."""
    try:
        return Confirm.ask(
            "  [cyan]Generate RSA-4096 keypair (slower, larger)?[/cyan]", default=False
        )
    except EOFError:
        console.print()  # End the line the question left open
        return False


def _generate_keys(keys_dir: Path) -> None:
    """Create Ed25519 (and optionally RSA-4096) key pairs; private keys get mode 0600."""
    pairs = [("Ed25519", "ed25519")]
    if _ask_for_rsa_key():
        pairs.append(("RSA-4096", "rsa4096"))

    for algorithm, prefix in pairs:
        private_path = keys_dir / f"{prefix}-private.pem"
        public_path = keys_dir / f"{prefix}-public.pem"
        exposed = _readable_by_others(private_path)
        # Raises on a key that is a symbolic link or that another user owns
        if CryptoSigner.ensure_keypair(private_path, public_path, algorithm):
            console.print(f"  [green]✓[/green] Generated {algorithm} keypair")
            console.print(f"    Private: {private_path.name} (mode 600)")
            console.print(f"    Public:  {public_path.name}")
            continue

        fingerprint = CryptoSigner.get_key_fingerprint(public_path.read_bytes())
        console.print(
            f"  [yellow]![/yellow] Reusing the {algorithm} key already in "
            f"{keys_dir.parent.name}/{keys_dir.name} (sha256:{fingerprint[:16]}...)"
        )
        console.print(
            "    Sign with it only if you created it: whoever wrote this file can sign as you"
        )
        if exposed:
            console.print(
                f"  [yellow]![/yellow] Other users could read {private_path.name}; tf-init "
                "restricted it to mode 600. Replace the key if someone may have copied it"
            )

    console.print(
        "\n  Sign with: tf-generate ... --key-file "
        f"{keys_dir / 'ed25519-private.pem'}  (or tf-sign --key)"
    )

    # Security notice
    console.print("\n  [yellow]⚠ Security Notice:[/yellow]")
    console.print("    - Keep private keys secure and never commit to version control")
    console.print("    - Publish public keys to: https://example.com/.well-known/techfacts/")
    console.print("    - Rotate keys periodically")


def _readable_by_others(private_path: Path) -> bool:
    """True when the private key is a regular file that group or other users can read."""
    try:
        info = private_path.lstat()
    except FileNotFoundError:
        return False
    return os.name == "posix" and stat.S_ISREG(info.st_mode) and bool(info.st_mode & 0o077)


def _create_templates(templates_dir: Path) -> None:
    """Create template artifact files."""
    import json

    # Minimal template
    minimal_template = {
        "$schema": SCHEMA_URL,
        "meta": {
            "assurance_level": "SELF_ATTESTED",
            "baseline_standards": ["TF_CORE_V1"],
        },
        "product_identity": {
            "vendor": "YOUR_COMPANY_NAME",
            "product_name": "YOUR_PRODUCT_NAME",
            "version": "1.0.0",
        },
        "vendor_governance": {
            "certifications": ["ISO-27001"],
            "sdlc_attestation": True,
        },
        "components": [
            {
                "name": "Operating System",
                "type": "OPERATING_SYSTEM",
                "inheritance": ["TF_CORE_V1"],
                "security_profiles": {
                    "network": {
                        "compliance": "COMPLIANT",
                        "ingress_rules": [],
                        "egress_rules": [],
                    },
                    "compliance": {
                        "security_contact": "security@example.com",
                    },
                },
            }
        ],
    }

    minimal_path = templates_dir / "minimal-artifact.json"
    if not minimal_path.exists():
        with open(minimal_path, "w") as f:
            json.dump(minimal_template, f, indent=2)
        console.print(f"  [green]✓[/green] Created: {minimal_path.name}")
    else:
        console.print(f"  [yellow]⊘[/yellow] Exists: {minimal_path.name}")

    # Full template with examples
    full_template = {
        "$schema": SCHEMA_URL,
        "meta": {
            "assurance_level": "LAB_VERIFIED",
            "baseline_standards": ["TF_CORE_V1"],
        },
        "product_identity": {
            "vendor": "Acme Enterprise Solutions",
            "product_name": "Smart Gateway Pro",
            "version": "2.5.0",
            "cpe": "cpe:2.3:h:acme:smart_gateway:2.5.0:*:*:*:*:*:*:*",
        },
        "vendor_governance": {
            "certifications": ["ISO-27001", "SOC2-Type2", "IEC-62443-4-1"],
            "privacy_policy": "https://example.com/privacy",
            "sdlc_attestation": True,
            "background_checks": True,
        },
        "components": [
            {
                "name": "Linux OS (Hardened Debian 12)",
                "type": "OPERATING_SYSTEM",
                "inheritance": ["TF_CORE_V1"],
                "security_profiles": {
                    "network": {
                        "compliance": "PARTIAL",
                        "ingress_rules": [
                            {"port": 443, "proto": "TCP", "purpose": "HTTPS Management API"},
                            {"port": 8883, "proto": "TCP", "purpose": "MQTT-TLS (IoT Data)"},
                        ],
                        "egress_rules": [
                            {
                                "dest": "ntp.pool.org",
                                "port": 123,
                                "proto": "UDP",
                                "purpose": "Time Sync (NTP)",
                            },
                            {
                                "dest": "updates.example.com",
                                "port": 443,
                                "proto": "TCP",
                                "purpose": "Secure OTA Updates",
                            },
                        ],
                        "proxy_aware": True,
                        "deviations": [
                            {
                                "id": "TF-CORE-002",
                                "requirement": "Disable insecure protocols (Telnet, FTP, HTTP)",
                                "status": "PARTIAL",
                                "justification": "HTTP port 80 redirects to HTTPS for user convenience. No sensitive data transmitted over HTTP.",
                                "mitigation": {
                                    "control": "Automatic HTTPS Redirect",
                                    "description": "All HTTP requests receive 301 redirect to HTTPS endpoint",
                                },
                                "risk_level": "ACCEPTED_LOW",
                            }
                        ],
                    },
                    "iam": {
                        "compliance": "COMPLIANT",
                        "sso_support": ["SAML2.0", "OIDC"],
                        "mfa_enforced": True,
                        "default_creds": "UNIQUE_PER_DEVICE",
                    },
                    "data": {
                        "at_rest": "AES-256-GCM (Full Disk Encryption)",
                        "in_transit": "TLS 1.3",
                        "key_storage": "TPM 2.0",
                    },
                    "compliance": {
                        "security_contact": "psirt@example.com",
                        "vulnerability_disclosure_policy_url": "https://example.com/.well-known/security.txt",
                        "pgp_key_id": "0x1234567890ABCDEF",
                        "iso_29147_compliant": True,
                    },
                },
            }
        ],
    }

    full_path = templates_dir / "full-example-artifact.json"
    if not full_path.exists():
        with open(full_path, "w") as f:
            json.dump(full_template, f, indent=2)
        console.print(f"  [green]✓[/green] Created: {full_path.name}")
    else:
        console.print(f"  [yellow]⊘[/yellow] Exists: {full_path.name}")


def _create_config(techfacts_dir: Path) -> None:
    """Create configuration file."""
    import json

    config = {
        "version": "1.0",
        "defaults": {
            "assurance_level": "SELF_ATTESTED",
            "baseline": "TF_CORE_V1",
            "signing_algorithm": "Ed25519",
            "private_key_path": ".techfacts/keys/ed25519-private.pem",
        },
        "vendor": {
            "name": "YOUR_COMPANY_NAME",
            "contact_email": "security@example.com",
            "website": "https://example.com",
        },
        "registry": {
            "local_path": "registry/core",
        },
    }

    config_path = techfacts_dir / "config.json"
    if not config_path.exists():
        with open(config_path, "w") as f:
            json.dump(config, f, indent=2)
        console.print("  [green]✓[/green] Created: config.json")
    else:
        console.print("  [yellow]⊘[/yellow] Exists: config.json")


def _create_gitignore(techfacts_dir: Path) -> None:
    """Create .gitignore for sensitive files."""
    gitignore_content = """# TechFacts Private Keys
*.pem
*-private.*

# Sensitive Artifacts
*.p12
*.pfx

# Temporary Files
*.tmp
*.bak

# Environment Files
.env
.env.local
"""

    gitignore_path = techfacts_dir / ".gitignore"
    if not gitignore_path.exists():
        gitignore_path.write_text(gitignore_content)
        console.print("  [green]✓[/green] Created: .gitignore (protects private keys)")
    else:
        console.print("  [yellow]⊘[/yellow] Exists: .gitignore")


def _generate_minimal_template(
    output_path: Path,
    fmt: str = "md",
    archetype_id: str | None = None,
) -> _Starter:
    """Write a minimal Tier 1 vendor template to output_path.

    Produces a focused template with ~15 fields that a vendor can complete
    in under 5 minutes. Covers only the essentials: product identity,
    basic governance, vulnerability disclosure contact, and one network
    rule example. All other profiles are omitted (not null, just absent).

    Default output is Markdown (.md). Use fmt="json" for JSON output.

    When an archetype is selected, the template inherits sensible defaults
    for network rules, security settings, and industrial protocols from
    the archetype library. The vendor fills in identity fields and the
    address each inbound rule accepts connections from.
    """
    import json

    from techfacts.cli.product_archetypes import ARCHETYPES, list_archetypes

    use_markdown = fmt.lower() == "md"

    archetype: ProductArchetype | None = None
    if archetype_id:
        archetype = ARCHETYPES.get(archetype_id)
        if archetype is None:
            console.print(f"[red]Unknown archetype: {archetype_id}[/red]")
            console.print("[dim]Available archetypes:[/dim]")
            for a in list_archetypes():
                console.print(f"  [cyan]{a['id']}[/cyan]: {a['description']}")
            sys.exit(1)

        if use_markdown:
            content = _build_minimal_markdown_from_archetype(archetype)
        else:
            template = _build_minimal_from_archetype(archetype)
        source_label = f"archetype: {archetype.name}"
    else:
        if use_markdown:
            content = _build_blank_minimal_markdown()
        else:
            template = _build_blank_minimal_template()
        source_label = "blank Tier 1 template"

    # Write the template
    output_path.parent.mkdir(parents=True, exist_ok=True)
    if use_markdown:
        output_path.write_text(content, encoding="utf-8")
        # Count lines with actual data (not blank or comment lines)
        field_count = sum(
            1
            for line in content.splitlines()
            if line.strip().startswith("- **")
            or ("|" in line and "---" not in line and line.strip() != "")
        )
    else:
        with open(output_path, "w") as f:
            json.dump(template, f, indent=2)
            f.write("\n")
        field_count = _count_fields(template)
    console.print(f"  [green]✓[/green] Wrote: {output_path}")

    format_label = "Markdown" if use_markdown else "JSON"
    return _Starter(output_path, format_label, source_label, field_count, archetype)


def _print_starter_summary(starter: _Starter) -> None:
    """The closing panel of tf-init --minimal: the template it wrote and what to do next."""
    # The template's SBOM path, ./bom/product-sbom.json, starts from the template's folder
    sbom_path = starter.path.parent / "bom" / "product-sbom.json"
    console.print(
        Panel.fit(
            f"[bold green]✓ Minimal template created[/bold green]\n\n"
            f"[cyan]File:[/cyan] {starter.path}\n"
            f"[cyan]Format:[/cyan] {starter.format_label}\n"
            f"[cyan]Source:[/cyan] {starter.source_label}\n"
            f"[cyan]Fields:[/cyan] ~{starter.field_count} (Tier 1 only)\n\n"
            f"[bold]Next Steps:[/bold]\n"
            f"  1. Open [cyan]{starter.path}[/cyan] and replace TODO values\n"
            f"  2. Add/remove network rules for your product's actual ports\n"
            f"  3. Save your SBOM as [cyan]{sbom_path}[/cyan]\n"
            f"  4. Generate artifact: [cyan]tf-generate --input {starter.path} --all-baselines --no-sign[/cyan]\n\n"
            "[dim]For every section: tf-init --type full[/dim]\n"
            f"[dim]For interactive creation: tf-wizard (HTML wizard)[/dim]",
            border_style="green",
        )
    )

    if starter.archetype is not None:
        console.print(
            f"\n[dim]Pre-filled from [bold]{starter.archetype.name}[/bold] archetype "
            f"(typical vendors: {', '.join(starter.archetype.typical_vendors[:3])})[/dim]"
        )


def _build_blank_minimal_markdown() -> str:
    """Build a blank minimal template in Markdown format.

    Same content as the JSON minimal template, expressed as structured
    Markdown with key-value pairs and a pipe table for network rules.
    """
    return f"""\
# TechFacts Vendor Template

> Tier 1 Core template: ~5 minutes to complete.
> Replace all TODO values with your product data.
> Add or remove network rules to match your product's actual ports.
> Run: tf-generate --input this-file.md --all-baselines --no-sign

---

## Product Identity

- **Vendor:** TODO: Your company name
- **Product Name:** TODO: Product name and model
- **Version:** TODO: Version (e.g., 2.1.0)

## Governance

- **Certifications:** TODO: e.g., ISO 27001, SOC 2, IEC 62443-4-1
- **SDLC Attestation:** No

## Vulnerability Disclosure

- **Security Contact:** TODO: security@example.com
- **Vulnerability Disclosure Policy URL:** TODO: URL to your vulnerability disclosure policy

## Network Rules

> Add one row per port your product opens (inbound) or connects to (outbound).
> Common types: WEB_SERVICE, INDUSTRIAL_PROTOCOL, TELEMETRY, TIME_SYNC,
> REMOTE_MANAGEMENT, SOFTWARE_UPDATE, AUTHENTICATION, DNS_LOOKUP

| Direction | Port | Protocol | Endpoint | Purpose | Encryption | Type |
|---|---|---|---|---|---|---|
| inbound | 443 | TCP | {SOURCE_HINT} | TODO: What this port does (e.g., HTTPS management UI) | TLS | WEB_SERVICE |
| outbound | 123 | UDP | pool.ntp.org | NTP time synchronization | none | TIME_SYNC |

## Lifecycle

- **SBOM:** ./bom/product-sbom.json
"""


def _build_typed_markdown(product_type: ProductType) -> str:
    """Build a product-type-specific Markdown template.

    Generates a Markdown template containing only the sections applicable
    to the given product type, using template_sections.py as the single
    source of truth.

    Args:
        product_type: The product type to generate a template for.

    Returns:
        A Markdown string with sections filtered by product type.
    """
    type_labels = {
        ProductType.SAAS: "SaaS / Cloud API",
        ProductType.IOT: "IoT / OT Device",
        ProductType.SOFTWARE: "Software Package",
        ProductType.APPLIANCE: "Network Appliance",
        ProductType.FULL: "Full Coverage",
    }

    type_label = type_labels[product_type]
    sections = get_sections_for_type(product_type)

    lines: list[str] = [
        f"# TechFacts Vendor Template: {type_label}",
        "",
        f"> Product type: {product_type.value}",
        "> Replace all TODO values with your product data.",
        "> Run: tf-generate --input this-file.md --all-baselines --no-sign",
        "",
        "---",
        "",
    ]

    for section in sections:
        lines.append(f"## {section.heading}")
        lines.append("")
        lines.append(f"> {section.helper_text}")
        lines.append("")

        if section.fields is not None:
            for field in section.fields:
                placeholder = field.placeholder or field.default or ""
                if field.field_type == "bool":
                    placeholder = field.default or "No"
                elif not placeholder:
                    placeholder = "TODO"
                lines.append(f"- **{field.label}:** {placeholder}")
        elif section.table_columns is not None:
            # Build table header
            header = " | ".join(col.label for col in section.table_columns)
            separator = " | ".join(["---"] * len(section.table_columns))
            todo_row = " | ".join(["TODO"] * len(section.table_columns))
            lines.append(f"| {header} |")
            lines.append(f"| {separator} |")
            lines.append(f"| {todo_row} |")

        lines.append("")

    def _add(line: str) -> None:
        lines.append(line)

    # Collect all disclosure triggers from included sections
    all_triggers: list[tuple[str, str]] = []
    for section in sections:
        if section.disclosure_triggers:
            for field_label, trigger_value in section.disclosure_triggers:
                all_triggers.append((field_label, trigger_value))

    if all_triggers:
        _add("## Disclosures\n")
        _add("> If any field above deviates from security best practice,")
        _add("> explain below. One disclosure per line.")
        _add("> Format: `- **[Field Name]:** [Reason] | [Mitigation]`\n")
        example_field, example_val = all_triggers[0]
        _add(
            f"> Example: `- **{example_field}:** Engineering constraint requiring {example_val.lower()} | Compensating control description`\n"
        )
        _add("> Fields that may need disclosure:")
        for field_label, trigger_value in all_triggers:
            _add(f"> - {field_label} (if set to {trigger_value})")
        _add("")

    return "\n".join(lines)


def _build_minimal_markdown_from_archetype(archetype: "ProductArchetype") -> str:
    """Build a minimal Markdown template pre-filled from a product archetype."""
    src = archetype.default_template
    profiles = src.get("security_profiles", {})
    connectivity = profiles.get("connectivity", {})

    # Extract data from archetype
    governance = src.get("vendor_governance", {})
    compliance = profiles.get("compliance", {})
    network_rules = connectivity.get("network_requirements", [])
    industrial = connectivity.get("industrial_protocols", [])

    # Build certifications string
    certs = governance.get("certifications", [])
    certs_str = ", ".join(certs) if certs else "TODO: e.g., ISO 27001, SOC 2"

    # Build network rules table rows
    rule_rows = []
    for rule in network_rules:
        row = (
            f"| {rule.get('direction', 'inbound')} "
            f"| {rule.get('port_range', '443')} "
            f"| {rule.get('protocol', 'TCP')} "
            f"| {rule.get('remote_endpoint', '*')} "
            f"| {rule.get('purpose', 'TODO')} "
            f"| {rule.get('encryption_method', 'none')} "
            f"| {rule.get('behavior_type', 'WEB_SERVICE')} |"
        )
        rule_rows.append(row)

    if not rule_rows:
        rule_rows = [
            f"| inbound | 443 | TCP | {SOURCE_HINT} | TODO: What this port does | TLS | WEB_SERVICE |",
            "| outbound | 123 | UDP | pool.ntp.org | NTP time synchronization | none | TIME_SYNC |",
        ]

    rules_table = "\n".join(rule_rows)

    # Build industrial protocols table (if archetype has them)
    proto_section = ""
    if industrial:
        proto_rows = []
        for proto in industrial:
            row = (
                f"| {proto.get('protocol', '')} "
                f"| {_bool_str(proto.get('enabled', True))} "
                f"| {proto.get('role', 'both')} "
                f"| {_bool_str(proto.get('security_enabled', False))} "
                f"| {_bool_str(proto.get('authentication_required', False))} "
                f"| {proto.get('notes', '')} |"
            )
            proto_rows.append(row)
        proto_table = "\n".join(proto_rows)
        proto_section = f"""
## Industrial Protocols

| Protocol | Enabled | Role | Security | Auth Required | Notes |
|---|---|---|---|---|---|
{proto_table}
"""

    contact = compliance.get("security_contact") or "TODO: security@example.com"
    policy = (
        compliance.get("vulnerability_disclosure_policy_url")
        or "TODO: URL to your vulnerability disclosure policy"
    )

    return f"""\
# TechFacts Vendor Template: {archetype.name}

> Pre-filled from the {archetype.name} archetype.
> Replace TODO values with your product data. Review and adjust pre-filled rules.
> Run: tf-generate --input this-file.md --all-baselines --no-sign

---

## Product Identity

- **Vendor:** TODO: Your company name
- **Product Name:** TODO: Product name and model
- **Version:** TODO: Version (e.g., 2.1.0)

## Governance

- **Certifications:** {certs_str}
- **SDLC Attestation:** {_bool_str(governance.get("sdlc_attestation", False))}

## Vulnerability Disclosure

- **Security Contact:** {contact}
- **Vulnerability Disclosure Policy URL:** {policy}

## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Encryption | Type |
|---|---|---|---|---|---|---|
{rules_table}
{proto_section}
## Lifecycle

- **SBOM:** ./bom/product-sbom.json
"""


def _bool_str(val: bool) -> str:
    """Convert a boolean to Yes/No for Markdown output."""
    return "Yes" if val else "No"


def _minimal_lifecycle() -> dict:
    """The lifecycle profile of a minimal template: where to find the SBOM.

    It belongs under ``security_profiles``: in a template that has that
    section, the artifact and the checkers read no top-level profile. It names
    no format: tf-generate reads CycloneDX and SPDX and detects which it has.
    """
    return {
        "bom_references": {
            "sbom": {
                "path": "./bom/product-sbom.json",
            },
        },
    }


def _build_blank_minimal_template() -> dict:
    """Build a blank minimal template with placeholder values.

    15 fields across 4 sections: product identity (3), governance (2),
    vulnerability disclosure (2, in the compliance profile), and one example
    network rule (8 fields for inbound + outbound).
    """
    return {
        "_metadata": {
            "template_version": "3.0",
            "template_purpose": "Minimal Tier 1 vendor template (5 min to complete)",
            "instructions": (
                "Replace all TODO values with your product data. "
                "Add or remove network rules to match your product's actual ports. "
                "Run: tf-generate --input this-file.json --all-baselines --no-sign"
            ),
            "tier": "1 (Core)",
            "estimated_time": "5 minutes",
        },
        "product_identity": {
            "vendor": "TODO: Your company name",
            "product_name": "TODO: Product name and model",
            "version": "TODO: Version (e.g., 2.1.0)",
        },
        "vendor_governance": {
            "certifications": ["TODO: e.g., ISO 27001, SOC 2, IEC 62443-4-1"],
            "sdlc_attestation": False,
        },
        "security_profiles": {
            "compliance": {
                "security_contact": "TODO: security@example.com",
                "vulnerability_disclosure_policy_url": "TODO: URL to your vulnerability disclosure policy",
            },
            "connectivity": {
                "network_required": True,
                "network_requirements": [
                    {
                        "direction": "inbound",
                        "port_range": "443",
                        "protocol": "TCP",
                        "remote_endpoint": SOURCE_HINT,
                        "purpose": "TODO: What this port does (e.g., HTTPS management UI)",
                        "encryption_method": "TLS",
                        "behavior_type": "WEB_SERVICE",
                    },
                    {
                        "direction": "outbound",
                        "port_range": "123",
                        "protocol": "UDP",
                        "remote_endpoint": "pool.ntp.org",
                        "purpose": "NTP time synchronization",
                        "encryption_method": "none",
                        "behavior_type": "TIME_SYNC",
                    },
                ],
            },
            "lifecycle": _minimal_lifecycle(),
        },
    }


def _build_minimal_from_archetype(archetype: "ProductArchetype") -> dict[str, Any]:
    """Build a minimal template pre-filled from a product archetype.

    Extracts identity placeholders, governance defaults, and network rules
    from the archetype. Keeps the template focused on Tier 1 fields.
    """
    src = archetype.default_template
    profiles = src.get("security_profiles", {})
    connectivity = profiles.get("connectivity", {})

    # Extract network rules from archetype
    network_rules = connectivity.get("network_requirements", [])

    # Extract governance and disclosure defaults from archetype
    governance = src.get("vendor_governance", {})
    compliance = profiles.get("compliance", {})

    # Build industrial protocols section (only if archetype has them)
    industrial = connectivity.get("industrial_protocols", [])

    connectivity_section: dict = {
        "network_required": True,
        "network_requirements": network_rules
        if network_rules
        else [
            {
                "direction": "inbound",
                "port_range": "443",
                "protocol": "TCP",
                "remote_endpoint": SOURCE_HINT,
                "purpose": "TODO: What this port does",
                "encryption_method": "TLS",
                "behavior_type": "WEB_SERVICE",
            },
        ],
    }

    if industrial:
        connectivity_section["industrial_protocols"] = industrial

    template: dict = {
        "_metadata": {
            "template_version": "3.0",
            "template_purpose": f"Minimal Tier 1 template for {archetype.name}",
            "archetype": archetype.name,
            "instructions": (
                "This template was pre-filled from the "
                f"{archetype.name} archetype. Replace TODO values with your "
                "product data. Review and adjust the pre-filled network rules."
            ),
            "tier": "1 (Core)",
            "estimated_time": "5 minutes",
        },
        "product_identity": {
            "vendor": "TODO: Your company name",
            "product_name": "TODO: Product name and model",
            "version": "TODO: Version (e.g., 2.1.0)",
        },
        "vendor_governance": {
            "certifications": governance.get("certifications", []),
            "sdlc_attestation": governance.get("sdlc_attestation", False),
        },
        "security_profiles": {
            "compliance": {
                "security_contact": compliance.get("security_contact")
                or "TODO: security@example.com",
                "vulnerability_disclosure_policy_url": compliance.get(
                    "vulnerability_disclosure_policy_url"
                )
                or "TODO: URL to your vulnerability disclosure policy",
            },
            "connectivity": connectivity_section,
            "lifecycle": _minimal_lifecycle(),
        },
    }

    return template


def _count_fields(obj: dict | list, depth: int = 0) -> int:
    """Count user-editable fields in a template (excludes _metadata)."""
    count = 0
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "_metadata":
                continue
            if isinstance(value, dict):
                count += _count_fields(value, depth + 1)
            elif isinstance(value, list):
                count += _count_fields(value, depth + 1)
            else:
                count += 1
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                count += _count_fields(item, depth + 1)
            else:
                count += 1
    return count


if __name__ == "__main__":
    main()
