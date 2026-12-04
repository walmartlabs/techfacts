# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""

tf-plugin: Manage TechFacts baseline plugins.

This CLI tool allows users to:
- List available plugins
- Install plugin templates
- Validate custom baselines
- Show plugin documentation

Example Usage:
```bash
# List installed plugins
tf-plugin list

# Create a plugin template
tf-plugin create TF_CUSTOM_MEDICAL_V1 --name "Medical Device Security" --output medical.json

# Validate a plugin
tf-plugin validate ~/.techfacts/baselines/TF_CUSTOM_MEDICAL_V1.json

# Show plugin info
tf-plugin info TF_CUSTOM_MEDICAL_V1
```
"""

import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from techfacts.baselines.plugin_loader import PluginError, PluginLoader

console = Console()


@click.group(name="plugin")
def plugin_cli() -> None:
    """Manage TechFacts baseline plugins."""
    pass


@plugin_cli.command()
def list() -> None:
    """List all installed custom baseline plugins."""
    try:
        loader = PluginLoader()
        plugins = loader.discover_plugins()

        if not plugins:
            console.print("[yellow]No custom plugins found.[/yellow]")
            console.print(f"\n[dim]Plugin directory: {loader.plugin_dir}[/dim]")
            console.print("[dim]Create a plugin with: tf-plugin create[/dim]")
            return

        # Create table
        table = Table(title=f"Custom Baseline Plugins ({len(plugins)} found)")
        table.add_column("ID", style="cyan")
        table.add_column("Name", style="green")
        table.add_column("Version", style="yellow")
        table.add_column("Controls", justify="right", style="blue")
        table.add_column("Author", style="dim")

        for plugin in plugins:
            table.add_row(
                plugin["id"],
                plugin["name"],
                plugin["version"],
                str(plugin["total_controls"]),
                plugin["author"],
            )

        console.print(table)
        console.print(f"\n[dim]Plugin directory: {loader.plugin_dir}[/dim]")

    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)


@plugin_cli.command()
@click.argument("plugin_id")
def info(plugin_id: str) -> None:
    """Show detailed information about a plugin."""
    try:
        loader = PluginLoader()
        plugin_data = loader.load_plugin(plugin_id)

        # Display plugin metadata
        console.print(
            Panel.fit(
                f"[bold cyan]{plugin_data['name']}[/bold cyan]\n"
                f"[dim]{plugin_data.get('description', 'No description')}[/dim]",
                title=f"Plugin: {plugin_id}",
                border_style="cyan",
            )
        )

        console.print("\n[bold]Metadata:[/bold]")
        console.print(f"  Version: [yellow]{plugin_data['version']}[/yellow]")
        console.print(f"  Author: [green]{plugin_data.get('author', 'Unknown')}[/green]")
        console.print(f"  Tier: [blue]{plugin_data.get('tier', 1)}[/blue]")

        if plugin_data.get("inherits_from"):
            console.print(f"  Inherits: [cyan]{plugin_data['inherits_from']}[/cyan]")

        # Display controls
        controls = plugin_data.get("controls", [])
        console.print(f"\n[bold]Controls ({len(controls)}):[/bold]")

        for control in controls:
            console.print(f"\n  [cyan]{control['id']}[/cyan]: {control['title']}")
            console.print(f"    {control['description']}")
            console.print(f"    Severity: [yellow]{control.get('severity', 'medium')}[/yellow]")

        # Show file path
        plugin_path = loader.get_plugin_path(plugin_id)
        console.print(f"\n[dim]File: {plugin_path}[/dim]")

    except PluginError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)
    except Exception as e:
        console.print(f"[red]Unexpected error: {e}[/red]")
        sys.exit(1)


@plugin_cli.command()
@click.argument("plugin_id")
@click.option("--name", "-n", required=True, help="Human-readable plugin name")
@click.option(
    "--output", "-o", type=click.Path(), help="Output file path (default: plugin_id.json)"
)
def create(plugin_id: str, name: str, output: str | None) -> None:
    """Create a new plugin template."""
    try:
        # Validate plugin ID format
        if not plugin_id.startswith("TF_CUSTOM_"):
            console.print(
                "[red]Error: Plugin ID must start with 'TF_CUSTOM_'[/red]\n"
                "[yellow]Example: TF_CUSTOM_MEDICAL_V1[/yellow]"
            )
            sys.exit(1)

        # Determine output path
        if output:
            output_path = Path(output)
        else:
            output_path = Path(f"{plugin_id}.json")

        # Check if file exists
        if output_path.exists():
            if not click.confirm(f"File {output_path} exists. Overwrite?"):
                console.print("[yellow]Cancelled.[/yellow]")
                return

        # Create template
        loader = PluginLoader()
        loader.create_plugin_template(plugin_id, name, output_path)

        console.print(f"[green]✓[/green] Created plugin template: {output_path}")
        console.print("\n[cyan]Next steps:[/cyan]")
        console.print(f"  1. Edit {output_path} and customize the controls")
        console.print(f"  2. Validate: tf-plugin validate {output_path}")
        console.print(f"  3. Install: cp {output_path} ~/.techfacts/baselines/")
        console.print(f"  4. Use: tf-generate -b {plugin_id} ...")

    except PluginError as e:
        console.print(f"[red]Error: {e}[/red]")
        sys.exit(1)
    except Exception as e:
        console.print(f"[red]Unexpected error: {e}[/red]")
        sys.exit(1)


@plugin_cli.command()
@click.argument("file_path", type=click.Path(exists=True))
def validate(file_path: str) -> None:
    """Validate a custom baseline plugin file."""
    try:
        file_path_obj = Path(file_path)

        # Load and validate using PluginLoader
        import json

        with open(file_path_obj) as f:
            plugin_data = json.load(f)

        plugin_id = plugin_data.get("id", "UNKNOWN")

        # Create temporary loader to validate
        loader = PluginLoader()
        loader._validate_plugin_structure(plugin_data, file_path_obj)

        console.print(f"[green]✓[/green] Plugin validation passed: {plugin_id}")
        console.print("\n[bold]Plugin Details:[/bold]")
        console.print(f"  ID: [cyan]{plugin_id}[/cyan]")
        console.print(f"  Name: [green]{plugin_data.get('name', 'Unknown')}[/green]")
        console.print(f"  Version: [yellow]{plugin_data.get('version', '0.0.0')}[/yellow]")
        console.print(f"  Controls: [blue]{len(plugin_data.get('controls', []))}[/blue]")

        console.print("\n[cyan]To install this plugin:[/cyan]")
        console.print("  mkdir -p ~/.techfacts/baselines/")
        console.print(f"  cp {file_path} ~/.techfacts/baselines/")

    except PluginError as e:
        console.print(f"[red]✗ Validation failed:[/red] {e}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        console.print(f"[red]✗ Invalid JSON:[/red] {e}")
        sys.exit(1)
    except Exception as e:
        console.print(f"[red]Unexpected error: {e}[/red]")
        sys.exit(1)


def main() -> None:
    """Entry point for tf-plugin CLI."""
    plugin_cli()


if __name__ == "__main__":
    main()
