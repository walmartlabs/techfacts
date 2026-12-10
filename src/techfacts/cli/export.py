# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Export TechFacts Badges CLI

Generates compliance badges from TechFacts artifacts.

Usage:
    tf export badge artifact.json --baseline TF_CORE_V1 --format svg
    tf export badge artifact.json --format png --size large --output badge.png
    tf export badge artifact.json --type vulnerability --format svg
"""

from pathlib import Path
from typing import Literal

import click
from rich.console import Console

from techfacts.cli.options import HomePath
from techfacts.cli.terminal import install_safe_diagnostics, safe_text
from techfacts.exporters.badge import BadgeGenerator

console = Console()

# click.Choice restricts the CLI values to exactly these literals.
BadgeType = Literal["compliance", "vulnerability", "certificate"]
BadgeFormat = Literal["svg", "png"]
BadgeSize = Literal["small", "medium", "large"]


@click.group(name="export")
def export_group() -> None:
    """Export TechFacts artifacts to various formats."""
    install_safe_diagnostics()


@export_group.command(name="badge")
@click.argument("artifact", type=HomePath(exists=True, path_type=Path))
@click.option(
    "--baseline",
    "-b",
    type=str,
    help="Baseline ID for compliance badge (e.g., TF_CORE_V1). Omit for overall compliance.",
)
@click.option(
    "--type",
    "-t",
    type=click.Choice(["compliance", "vulnerability", "certificate"]),
    default="compliance",
    help="Badge type to generate.",
)
@click.option(
    "--format",
    "-f",
    type=click.Choice(["svg", "png"]),
    default="svg",
    help="Output format (SVG for web/README, PNG for PDFs/presentations).",
)
@click.option(
    "--size",
    "-s",
    type=click.Choice(["small", "medium", "large"]),
    default="medium",
    help="Badge size (PNG only).",
)
@click.option(
    "--output",
    "-o",
    type=HomePath(path_type=Path),
    help="Output file path. Defaults to stdout for SVG, <artifact>-badge.png for PNG.",
)
def export_badge(
    artifact: Path,
    baseline: str | None,
    type: BadgeType,
    format: BadgeFormat,
    size: BadgeSize,
    output: Path | None,
) -> None:
    """Generate compliance badge from TechFacts artifact.

    Examples:
        \b
        # Overall compliance badge (SVG)
        tf export badge artifact.json > compliance.svg

        \b
        # IoT Core baseline badge (PNG)
        tf export badge artifact.json -b TF_CORE_V1 -f png -o iot-core.png

        \b
        # Vulnerability badge
        tf export badge artifact.json -t vulnerability -f svg > vulns.svg

        \b
        # Certificate status badge (large PNG)
        tf export badge artifact.json -t certificate -f png -s large -o certs.png
    """
    try:
        generator = BadgeGenerator(artifact)

        # Generate badge based on type
        if type == "compliance":
            badge_content = generator.generate_compliance_badge(
                baseline_id=baseline, format=format, size=size
            )
        elif type == "vulnerability":
            badge_content = generator.generate_vulnerability_badge(format=format, size=size)
        elif type == "certificate":
            badge_content = generator.generate_certificate_badge(format=format, size=size)

        # Determine output path
        if output:
            output_path = output
        elif format == "png":
            output_path = artifact.parent / f"{artifact.stem}-{type}-badge.png"
        else:
            # SVG to stdout as it is: Rich would read text in brackets as markup
            if isinstance(badge_content, str):
                click.echo(badge_content)
            else:
                click.echo(badge_content.decode("utf-8"))
            return

        # Write to file
        if isinstance(badge_content, str):
            output_path.write_text(badge_content)
            mode = "SVG"
        else:
            output_path.write_bytes(badge_content)
            mode = "PNG"

        console.print(
            f"[green]✓[/green] Badge exported: [cyan]{safe_text(output_path)}[/cyan] ({mode})"
        )

        # Show usage examples
        if format == "svg":
            console.print("\n[bold]Usage in README.md:[/bold]")
            console.print(f"![TechFacts Badge]({safe_text(output_path.name)})")

    except Exception as e:
        # The message can quote artifact text
        console.print(f"[red]Error generating badge:[/red] {safe_text(e)}")
        raise click.Abort() from e


@export_group.command(name="summary-card")
@click.argument("artifact", type=HomePath(exists=True, path_type=Path))
@click.option(
    "--format",
    "-f",
    type=click.Choice(["html", "png"]),
    default="html",
    help="Output format (HTML for embedding, PNG for images).",
)
@click.option(
    "--output", "-o", type=HomePath(path_type=Path), required=True, help="Output file path."
)
def export_summary_card(artifact: Path, format: Literal["html", "png"], output: Path) -> None:
    """Generate visual summary card from TechFacts artifact.

    Creates a 300x600px card with:
    - Product identity and version
    - Compliance score (star rating)
    - Vulnerability counts
    - Network ports
    - Certificate status
    - Baseline badges

    Examples:
        \b
        # HTML card for embedding in labels
        tf export summary-card artifact.json -f html -o summary.html

        \b
        # PNG card for presentations (requires selenium)
        tf export summary-card artifact.json -f png -o summary.png
    """
    try:
        from techfacts.exporters.summary_card import SummaryCardGenerator

        generator = SummaryCardGenerator(artifact)

        if format == "html":
            html_content = generator.generate_html_card()

            # Wrap in full HTML document
            full_html = f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TechFacts Summary Card</title>
    <style>
        body {{
            margin: 0;
            padding: 20px;
            background: #f5f5f5;
            display: flex;
            justify-content: center;
            align-items: center;
            min-height: 100vh;
        }}
    </style>
</head>
<body>
    {html_content}
</body>
</html>
"""
            output.write_text(full_html)
            console.print(
                f"[green]✓[/green] Summary card HTML saved: [cyan]{safe_text(output)}[/cyan]"
            )
            console.print("\n[bold]Usage:[/bold]")
            console.print(f"  Open in browser: open {safe_text(output)}")
            console.print("  Embed in label: Insert <div> from file into HTML")

        elif format == "png":
            generator.generate_png_card(output)

    except Exception as e:
        # The message can quote artifact text
        console.print(f"[red]Error generating summary card:[/red] {safe_text(e)}")
        raise click.Abort() from e


if __name__ == "__main__":
    export_group()
