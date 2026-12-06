# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
tf-baselines: Baseline exploration and management CLI

Interactive commands for discovering, comparing, and understanding
TechFacts security baselines.

Usage:
    tf-baselines list                          # Show all available baselines
    tf-baselines recommend --type iot          # Get baseline recommendations
    tf-baselines diff TF_CORE_V1 TF_CRYPTO_ASSURANCE_V1  # Compare baselines
    tf-baselines show TF_CORE_V1               # Show baseline details
"""

import sys

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from techfacts.baselines.registry import BaselineRegistry
from techfacts.cli.terminal import install_safe_diagnostics, safe_text
from techfacts.exceptions import TechFactsError


@click.group()
def baselines_group() -> None:
    """
    Explore and manage TechFacts security baselines.

    Baselines define security controls and validation requirements.
    Use these commands to discover which baselines apply to your products.
    """
    install_safe_diagnostics()


def _load_registry(console: Console) -> BaselineRegistry:
    """Build the registry, or print the error and exit 1 if a baseline file is broken."""
    try:
        return BaselineRegistry(BaselineRegistry.get_bundled_registry_path())
    except TechFactsError as e:
        console.print(f"[red]Error: {safe_text(e)}[/red]")
        sys.exit(1)


@baselines_group.command(name="list")
@click.option("--verbose", "-v", is_flag=True, help="Show detailed information for each baseline")
def list_baselines(verbose: bool) -> None:
    """List all available TechFacts baselines."""
    console = Console()

    registry = _load_registry(console)
    baseline_ids = registry.list_baselines()

    console.print(
        Panel.fit(
            "[bold cyan]TechFacts Security Baselines[/bold cyan]\n"
            f"Available: {len(baseline_ids)} baselines",
            border_style="cyan",
        )
    )

    if not verbose:
        # Simple table view
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Baseline ID", style="cyan", width=35)
        table.add_column("Controls", justify="right", style="green")
        table.add_column("Description", style="white")

        for baseline_id in sorted(baseline_ids):
            baseline = registry.get_baseline(baseline_id)
            if baseline is None:
                continue
            control_count = len(baseline.controls)

            # Get short description
            description = baseline.name if hasattr(baseline, "name") else baseline_id
            if len(description) > 60:
                description = description[:57] + "..."

            table.add_row(safe_text(baseline_id), str(control_count), safe_text(description))

        console.print(table)
        console.print("\n[dim]Use --verbose for detailed information[/dim]")
        console.print("[dim]Use 'tf-baselines show <baseline_id>' to see full details[/dim]")

    else:
        # Verbose view with details
        for baseline_id in sorted(baseline_ids):
            baseline = registry.get_baseline(baseline_id)
            if baseline is None:
                continue
            control_count = len(baseline.controls)

            # Plugin baselines come from files in the user's home directory
            console.print(f"\n[bold cyan]{safe_text(baseline_id)}[/bold cyan]")
            if hasattr(baseline, "name"):
                console.print(f"  Name: {safe_text(baseline.name)}")
            if hasattr(baseline, "version"):
                console.print(f"  Version: {safe_text(baseline.version)}")
            console.print(f"  Controls: {control_count}")

            # Show first 3 control IDs as preview
            control_ids = list(baseline.controls.keys())[:3]
            if control_ids:
                sample = ", ".join(safe_text(control_id) for control_id in control_ids)
                console.print(f"  Sample Controls: {sample}...")


@baselines_group.command(name="show")
@click.argument("baseline_id")
def show_baseline(baseline_id: str) -> None:
    """Show detailed information about a specific baseline."""
    console = Console()

    registry = _load_registry(console)

    try:
        baseline = registry.get_baseline(baseline_id)
    except Exception:
        console.print(f"[red]Error: Baseline '{safe_text(baseline_id)}' not found[/red]")
        console.print("[dim]Use 'tf-baselines list' to see available baselines[/dim]")
        return

    if baseline is None:
        console.print(f"[red]Error: Baseline '{safe_text(baseline_id)}' not found[/red]")
        console.print("[dim]Use 'tf-baselines list' to see available baselines[/dim]")
        sys.exit(1)

    # Display baseline details
    # Plugin baselines come from files in the user's home directory
    console.print(
        Panel.fit(f"[bold cyan]{safe_text(baseline_id)}[/bold cyan]", border_style="cyan")
    )

    if hasattr(baseline, "name"):
        console.print(f"\n[bold]Name:[/bold] {safe_text(baseline.name)}")
    if hasattr(baseline, "version"):
        console.print(f"[bold]Version:[/bold] {safe_text(baseline.version)}")
    if hasattr(baseline, "description"):
        console.print(f"[bold]Description:[/bold] {safe_text(baseline.description)}")

    console.print(f"\n[bold]Total Controls:[/bold] {len(baseline.controls)}")

    # Show controls table
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Control ID", style="cyan", width=15)
    table.add_column("Title", style="white", width=50)
    table.add_column("Tier", justify="center", style="yellow")

    for control_id, control in baseline.controls.items():
        title = control.title if hasattr(control, "title") else control_id
        tier = str(control.tier) if hasattr(control, "tier") else "1"

        if len(title) > 47:
            title = title[:44] + "..."

        table.add_row(safe_text(control_id), safe_text(title), safe_text(tier))

    console.print("\n[bold]Controls:[/bold]")
    console.print(table)


@baselines_group.command(name="recommend")
@click.option(
    "--type",
    "product_type",
    type=click.Choice(["iot", "ot", "firmware", "software", "saas", "ai"], case_sensitive=False),
    help="Product type for recommendation",
)
@click.option("--crypto", is_flag=True, help="Include cryptography requirements")
@click.option("--network", is_flag=True, help="Include network security requirements")
def recommend_baselines(product_type: str | None, crypto: bool, network: bool) -> None:
    """
    Recommend appropriate baselines for your product.

    Provides baseline recommendations based on product type and features.
    """
    console = Console()

    console.print(Panel.fit("[bold cyan]Baseline Recommendations[/bold cyan]", border_style="cyan"))

    recommendations: list[dict[str, str]] = []

    # Core baseline - always recommended
    recommendations.append(
        {
            "baseline_id": "TF_CORE_V1",
            "priority": "REQUIRED",
            "reason": "Essential security controls for all products",
        }
    )

    # Product type specific recommendations
    if product_type:
        console.print(f"\n[bold]Product Type:[/bold] {product_type.upper()}")

        if product_type.lower() in ["iot", "ot", "firmware"]:
            recommendations.append(
                {
                    "baseline_id": "TF_NETWORK_INTENT_V1",
                    "priority": "RECOMMENDED",
                    "reason": f"{product_type.upper()} devices typically have network communication requirements",
                }
            )

    # Feature-based recommendations
    if crypto:
        recommendations.append(
            {
                "baseline_id": "TF_CRYPTO_ASSURANCE_V1",
                "priority": "RECOMMENDED",
                "reason": "Cryptographic implementations require specialized validation",
            }
        )

    if network:
        recommendations.append(
            {
                "baseline_id": "TF_NETWORK_INTENT_V1",
                "priority": "RECOMMENDED",
                "reason": "Network-connected products need port and protocol validation",
            }
        )

    # VEX validation - always recommended
    recommendations.append(
        {
            "baseline_id": "TF_VEX_VALIDATION_V1",
            "priority": "RECOMMENDED",
            "reason": "Vulnerability disclosure and VEX document validation",
        }
    )

    # Note: TF_AI_TRANSPARENCY_V1 removed from active baselines (zero automated checkers).
    # AITransparencyProfile remains as a data capture profile in artifact.py.

    # Display recommendations table
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Priority", style="yellow", width=12)
    table.add_column("Baseline", style="cyan", width=30)
    table.add_column("Reason", style="white", width=50)

    for rec in recommendations:
        priority_style = {
            "REQUIRED": "[bold red]REQUIRED[/bold red]",
            "RECOMMENDED": "[bold yellow]RECOMMENDED[/bold yellow]",
            "OPTIONAL": "[dim]OPTIONAL[/dim]",
        }
        styled_priority = priority_style.get(rec["priority"], rec["priority"])

        table.add_row(styled_priority, rec["baseline_id"], rec["reason"])

    console.print("\n[bold]Recommended Baselines:[/bold]")
    console.print(table)

    # Usage example
    baseline_flags = " ".join(
        [
            f"--baseline {rec['baseline_id']}"
            for rec in recommendations
            if rec["priority"] in ["REQUIRED", "RECOMMENDED"]
        ]
    )

    console.print("\n[bold]Usage Example:[/bold]")
    console.print(f"  [dim]tf-generate --sbom sbom.json {baseline_flags}[/dim]")


@baselines_group.command(name="diff")
@click.argument("baseline1")
@click.argument("baseline2")
def diff_baselines(baseline1: str, baseline2: str) -> None:
    """
    Compare two baselines and show differences.

    Displays controls that are unique to each baseline and controls
    that appear in both.
    """
    console = Console()

    registry = _load_registry(console)

    try:
        b1 = registry.get_baseline(baseline1)
        b2 = registry.get_baseline(baseline2)
    except Exception as e:
        console.print("[red]Error: Could not load baselines[/red]")
        console.print(f"[dim]{safe_text(e)}[/dim]")
        return

    missing = [name for name, found in ((baseline1, b1), (baseline2, b2)) if found is None]
    if b1 is None or b2 is None:
        for name in missing:
            console.print(f"[red]Error: Baseline '{safe_text(name)}' not found[/red]")
        console.print("[dim]Use 'tf-baselines list' to see available baselines[/dim]")
        sys.exit(1)

    console.print(
        Panel.fit(
            f"[bold cyan]Comparing Baselines[/bold cyan]\n"
            f"{safe_text(baseline1)} vs {safe_text(baseline2)}",
            border_style="cyan",
        )
    )

    # Get control sets
    controls1 = set(b1.controls.keys())
    controls2 = set(b2.controls.keys())

    only_in_1 = controls1 - controls2
    only_in_2 = controls2 - controls1
    common = controls1 & controls2

    # Summary statistics; baseline IDs and control fields can come from plugin files
    name1, name2 = safe_text(baseline1), safe_text(baseline2)
    console.print("\n[bold]Summary:[/bold]")
    console.print(f"  {name1}: {len(controls1)} controls")
    console.print(f"  {name2}: {len(controls2)} controls")
    console.print(f"  Common: {len(common)} controls")
    console.print(f"  Unique to {name1}: {len(only_in_1)} controls")
    console.print(f"  Unique to {name2}: {len(only_in_2)} controls")

    # Show unique controls in baseline1
    if only_in_1:
        console.print(f"\n[bold cyan]Unique to {name1}:[/bold cyan]")
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Control ID", style="cyan", width=15)
        table.add_column("Title", style="white", width=60)

        for control_id in sorted(only_in_1):
            control = b1.controls[control_id]
            title = control.title if hasattr(control, "title") else control_id
            if len(title) > 57:
                title = title[:54] + "..."
            table.add_row(safe_text(control_id), safe_text(title))

        console.print(table)

    # Show unique controls in baseline2
    if only_in_2:
        console.print(f"\n[bold cyan]Unique to {name2}:[/bold cyan]")
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Control ID", style="cyan", width=15)
        table.add_column("Title", style="white", width=60)

        for control_id in sorted(only_in_2):
            control = b2.controls[control_id]
            title = control.title if hasattr(control, "title") else control_id
            if len(title) > 57:
                title = title[:54] + "..."
            table.add_row(safe_text(control_id), safe_text(title))

        console.print(table)

    # Show overlap percentage
    total_unique = len(controls1 | controls2)
    overlap_pct = (len(common) / total_unique * 100) if total_unique > 0 else 0

    console.print(
        f"\n[bold]Overlap:[/bold] {overlap_pct:.1f}% ({len(common)}/{total_unique} total unique controls)"
    )


def main() -> None:
    """Entry point for tf-baselines CLI."""
    baselines_group()


if __name__ == "__main__":
    main()
