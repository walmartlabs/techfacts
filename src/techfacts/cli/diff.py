# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""

tf-diff: SBOM diff command for OTA update validation.

Compare two TechFacts artifacts to assess security impact of firmware updates.

Example Usage:
```bash
# Compare two artifacts (JSON output)
tf-diff baseline.json updated.json --output diff-report.json

# Generate HTML side-by-side comparison
tf-diff baseline.json updated.json --format html --output diff-report.html

# Quick assessment (console only)
tf-diff baseline.json updated.json
```
"""

import json
import sys
from html import escape
from pathlib import Path

import click
from click.core import ParameterSource
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from techfacts.analysis.sbom_diff import SBOMDiff, load_artifact_from_file
from techfacts.cli.options import HomePath, expand_home
from techfacts.cli.terminal import install_safe_diagnostics, safe_text
from techfacts.exceptions import TechFactsError
from techfacts.models.diff_report import DiffReport, DiffType, RiskLevel
from techfacts.registry import (
    InsecureTransportError,
    is_url,
    load_artifact,
    redact_url,
    url_display_name,
    url_origin,
)

# emoji=False: an artifact field such as ":white_check_mark:" prints as typed
console = Console(emoji=False)

TOKEN_ENV = "TECHFACTS_REGISTRY_TOKEN"
API_KEY_ENV = "TECHFACTS_REGISTRY_API_KEY"


@click.group(name="diff")
def diff_cli() -> None:
    """Compare TechFacts artifacts to detect SBOM changes."""
    install_safe_diagnostics()


@diff_cli.command(name="artifacts")
@click.argument("baseline_file")
@click.argument("updated_file")
@click.option("--output", "-o", type=HomePath(), help="Output file path (JSON or HTML)")
@click.option(
    "--format",
    "-f",
    type=click.Choice(["json", "html", "console"]),
    default="console",
    help="Output format (default: console)",
)
@click.option("--verbose", "-v", is_flag=True, help="Show detailed component changes")
@click.option(
    "--auth-token",
    envvar=TOKEN_ENV,
    show_envvar=True,
    help="Bearer token for remote artifacts. Set the environment variable instead: "
    "other local users can read a command line.",
)
@click.option(
    "--api-key",
    envvar=API_KEY_ENV,
    show_envvar=True,
    help="API key for remote artifacts, sent as X-API-Key. Set the environment variable instead.",
)
@click.option(
    "--force-refresh", is_flag=True, help="Skip cache and force re-download remote artifacts"
)
def compare_artifacts(
    baseline_file: str,
    updated_file: str,
    output: str | None,
    format: str,
    verbose: bool,
    auth_token: str | None,
    api_key: str | None,
    force_refresh: bool,
) -> None:
    """
    Compare two TechFacts artifacts to detect component and vulnerability changes.

    Supports both local files and remote URLs:

    \b
    Local files:
      python -m techfacts.cli.diff artifacts baseline.json updated.json

    \b
    Remote URLs:
      python -m techfacts.cli.diff artifacts https://registry.example.com/v1.0.0.json https://registry.example.com/v1.1.0.json

    \b
    Mixed (local + remote), with the API key read without echo:
      read -rs TECHFACTS_REGISTRY_API_KEY && export TECHFACTS_REGISTRY_API_KEY
      python -m techfacts.cli.diff artifacts baseline.json https://registry.example.com/v1.1.0.json

    Credentials go to HTTPS URLs on one origin only. Use this for OTA update
    risk assessment and supply chain change detection.
    """
    try:
        _warn_about_command_line_credentials()

        # Determine if inputs are URLs or local files
        baseline_is_url = is_url(baseline_file)
        updated_is_url = is_url(updated_file)

        # One credential, one origin: never hand a registry credential to a second host
        if auth_token or api_key:
            origins = sorted({url_origin(f) for f in (baseline_file, updated_file) if is_url(f)})
            if len(origins) > 1:
                console.print(
                    "[red]Error: Refusing to send registry credentials to two origins "
                    f"({safe_text(', '.join(origins))}). Download one artifact on its own "
                    "and pass the local file.[/red]"
                )
                sys.exit(1)

        # Load baseline artifact
        if baseline_is_url:
            console.print(
                f"[cyan]Downloading baseline:[/cyan] {safe_text(redact_url(baseline_file))}"
            )
            baseline = load_artifact(
                baseline_file,
                auth_token=auth_token,
                api_key=api_key,
                force_refresh=force_refresh,
            )
            baseline_name = url_display_name(baseline_file)
        else:
            baseline_path = Path(expand_home(baseline_file))
            if not baseline_path.exists():
                console.print(
                    f"[red]Error: Baseline file not found: {safe_text(baseline_file)}[/red]"
                )
                sys.exit(1)
            console.print(f"[cyan]Loading baseline:[/cyan] {safe_text(baseline_path.name)}")
            baseline = load_artifact_from_file(baseline_path)
            baseline_name = baseline_path.name

        # Load updated artifact
        if updated_is_url:
            console.print(
                f"[cyan]Downloading updated:[/cyan] {safe_text(redact_url(updated_file))}"
            )
            updated = load_artifact(
                updated_file,
                auth_token=auth_token,
                api_key=api_key,
                force_refresh=force_refresh,
            )
            updated_name = url_display_name(updated_file)
        else:
            updated_path = Path(expand_home(updated_file))
            if not updated_path.exists():
                console.print(
                    f"[red]Error: Updated file not found: {safe_text(updated_file)}[/red]"
                )
                sys.exit(1)
            console.print(f"[cyan]Loading updated:[/cyan] {safe_text(updated_path.name)}")
            updated = load_artifact_from_file(updated_path)
            updated_name = updated_path.name

        # Compare artifacts
        console.print("[cyan]Analyzing differences...[/cyan]\n")
        diff_engine = SBOMDiff()
        diff_report = diff_engine.compare_artifacts(
            baseline=baseline,
            updated=updated,
            baseline_path=baseline_name,
            updated_path=updated_name,
        )

        # Display results based on format
        if format == "console" or not output:
            _display_console_report(diff_report, verbose)

        if format == "json" or (output and output.endswith(".json")):
            _save_json_report(diff_report, output or "diff-report.json")

        if format == "html" or (output and output.endswith(".html")):
            _save_html_report(diff_report, output or "diff-report.html")

        # Exit code based on risk level
        if diff_report.risk_level == RiskLevel.CRITICAL:
            sys.exit(2)  # Critical risk
        elif diff_report.risk_level == RiskLevel.HIGH:
            sys.exit(1)  # High risk
        else:
            sys.exit(0)  # Low/Medium risk (acceptable)

    except (TechFactsError, InsecureTransportError) as e:
        console.print(f"[red]Error: {safe_text(e)}[/red]")
        sys.exit(1)
    except json.JSONDecodeError as e:
        console.print(f"[red]Invalid JSON in artifact file: {safe_text(e)}[/red]")
        sys.exit(1)
    except Exception as e:
        console.print(f"[red]Unexpected error: {safe_text(e)}[/red]")
        sys.exit(1)


def _warn_about_command_line_credentials() -> None:
    """Point to the environment variable when a credential came from the command line."""
    ctx = click.get_current_context()
    for param, option, envvar in (
        ("auth_token", "--auth-token", TOKEN_ENV),
        ("api_key", "--api-key", API_KEY_ENV),
    ):
        if ctx.get_parameter_source(param) is ParameterSource.COMMANDLINE:
            click.echo(
                f"Warning: other local users can read {option} from the process list. "
                f"Set {envvar} instead.",
                err=True,
            )


def _display_console_report(diff_report: DiffReport, verbose: bool = False) -> None:
    """Display diff report in console with Rich formatting.

    CVE ids, severities, component names, versions, the rationale and the
    recommendations quote the compared artifacts, so each goes through safe_text.
    """

    # Risk level banner
    risk_color = {
        RiskLevel.LOW: "green",
        RiskLevel.MEDIUM: "yellow",
        RiskLevel.HIGH: "red",
        RiskLevel.CRITICAL: "bright_red",
    }

    console.print(
        Panel.fit(
            f"[bold {risk_color[diff_report.risk_level]}]{diff_report.risk_level.value} RISK[/bold {risk_color[diff_report.risk_level]}]\n"
            f"[dim]{safe_text(diff_report.risk_rationale)}[/dim]",
            border_style=risk_color[diff_report.risk_level],
            title="Risk Assessment",
        )
    )

    # Summary table
    summary = diff_report.summary
    table = Table(title="Diff Summary", show_header=True)
    table.add_column("Metric", style="cyan")
    table.add_column("Baseline", justify="right", style="yellow")
    table.add_column("Updated", justify="right", style="green")
    table.add_column("Change", justify="right", style="white")

    total_change = summary.total_components_updated - summary.total_components_baseline
    table.add_row(
        "Total Components",
        str(summary.total_components_baseline),
        str(summary.total_components_updated),
        f"{total_change:+d}" if total_change else "0",
    )
    table.add_row(
        "Added Components",
        "-",
        str(summary.added_count),
        f"+{summary.added_count}" if summary.added_count > 0 else "0",
    )
    table.add_row(
        "Removed Components",
        str(summary.removed_count),
        "-",
        f"-{summary.removed_count}" if summary.removed_count > 0 else "0",
    )
    table.add_row("Updated Components", "-", str(summary.updated_count), str(summary.updated_count))
    table.add_row(
        "Unchanged Components", str(summary.unchanged_count), str(summary.unchanged_count), "0"
    )
    table.add_row(
        "Vulnerabilities (New)",
        "-",
        str(summary.new_vulnerabilities),
        f"+{summary.new_vulnerabilities}" if summary.new_vulnerabilities > 0 else "0",
        style="red" if summary.new_vulnerabilities > 0 else "white",
    )
    table.add_row(
        "Vulnerabilities (Fixed)",
        str(summary.fixed_vulnerabilities),
        "-",
        f"-{summary.fixed_vulnerabilities}" if summary.fixed_vulnerabilities > 0 else "0",
        style="green" if summary.fixed_vulnerabilities > 0 else "white",
    )

    console.print(table)

    # Vulnerability changes (if any)
    if diff_report.vulnerability_changes:
        console.print("\n[bold]Vulnerability Changes:[/bold]")
        vuln_table = Table()
        vuln_table.add_column("CVE", style="yellow")
        vuln_table.add_column("Component", style="cyan")
        vuln_table.add_column("Change", style="white")
        vuln_table.add_column("Severity", style="red")
        vuln_table.add_column("KEV", style="bright_red")

        for vuln in diff_report.vulnerability_changes[:10]:  # Show first 10
            change_icon = "🆕" if vuln.diff_type == DiffType.ADDED else "✓"
            change_style = "red" if vuln.diff_type == DiffType.ADDED else "green"

            vuln_table.add_row(
                safe_text(vuln.cve_id),
                safe_text(vuln.component_name),
                f"[{change_style}]{change_icon} {vuln.diff_type.value}[/{change_style}]",
                safe_text(vuln.severity or "UNKNOWN"),
                "⚠️ YES" if vuln.is_kev else "No",
            )

        console.print(vuln_table)

        if len(diff_report.vulnerability_changes) > 10:
            console.print(f"[dim]... and {len(diff_report.vulnerability_changes) - 10} more[/dim]")

    # Component changes (if verbose)
    if verbose:
        if diff_report.added_components:
            console.print(
                f"\n[bold green]Added Components ({len(diff_report.added_components)}):[/bold green]"
            )
            for comp in diff_report.added_components[:10]:
                console.print(
                    f"  [green]+[/green] {safe_text(comp.name)} ({safe_text(comp.new_version)})"
                )

        if diff_report.removed_components:
            console.print(
                f"\n[bold red]Removed Components ({len(diff_report.removed_components)}):[/bold red]"
            )
            for comp in diff_report.removed_components[:10]:
                console.print(
                    f"  [red]-[/red] {safe_text(comp.name)} ({safe_text(comp.old_version)})"
                )

        if diff_report.updated_components:
            console.print(
                f"\n[bold yellow]Updated Components ({len(diff_report.updated_components)}):[/bold yellow]"
            )
            for comp in diff_report.updated_components[:10]:
                console.print(
                    f"  [yellow]↻[/yellow] {safe_text(comp.name)}: "
                    f"{safe_text(comp.old_version)} → {safe_text(comp.new_version)}"
                )

    # Recommendations
    if diff_report.recommendations:
        console.print("\n[bold]Recommendations:[/bold]")
        for rec in diff_report.recommendations:
            console.print(f"  {safe_text(rec)}")


def _save_json_report(diff_report: DiffReport, output_path: str) -> None:
    """Save diff report as JSON file."""
    output_file = Path(output_path)

    with open(output_file, "w") as f:
        json.dump(diff_report.model_dump(mode="json"), f, indent=2)

    console.print(f"\n[green]✓ JSON report saved:[/green] {output_file}")


def _save_html_report(diff_report: DiffReport, output_path: str) -> None:
    """Save diff report as HTML file with side-by-side comparison."""
    output_file = Path(output_path)

    # Generate HTML report
    html_content = _generate_html_report(diff_report)

    with open(output_file, "w") as f:
        f.write(html_content)

    console.print(f"\n[green]✓ HTML report saved:[/green] {output_file}")


def _generate_html_report(diff_report: DiffReport) -> str:
    """Generate HTML report with side-by-side comparison.

    Every value from the compared artifacts goes through esc(), since a
    hostile artifact could carry markup in a component name or version.
    """

    def esc(value: object) -> str:
        return "-" if value is None else escape(str(value))

    risk_color = {
        RiskLevel.LOW: "#27ae60",
        RiskLevel.MEDIUM: "#f39c12",
        RiskLevel.HIGH: "#e74c3c",
        RiskLevel.CRITICAL: "#c0392b",
    }

    # Component change rows
    component_rows = ""

    # Added components
    for comp in diff_report.added_components:
        component_rows += f"""
        <tr style="background-color: #d5f4e6;">
            <td>{esc(comp.name)}</td>
            <td>-</td>
            <td><strong>{esc(comp.new_version)}</strong></td>
            <td><span style="color: green;">➕ ADDED</span></td>
        </tr>
        """

    # Removed components
    for comp in diff_report.removed_components:
        component_rows += f"""
        <tr style="background-color: #fadbd8;">
            <td>{esc(comp.name)}</td>
            <td><strong>{esc(comp.old_version)}</strong></td>
            <td>-</td>
            <td><span style="color: red;">➖ REMOVED</span></td>
        </tr>
        """

    # Updated components
    for comp in diff_report.updated_components:
        component_rows += f"""
        <tr style="background-color: #fcf3cf;">
            <td>{esc(comp.name)}</td>
            <td>{esc(comp.old_version)}</td>
            <td><strong>{esc(comp.new_version)}</strong></td>
            <td><span style="color: orange;">↻ UPDATED</span></td>
        </tr>
        """

    # Vulnerability change rows
    vuln_rows = ""
    for vuln in diff_report.vulnerability_changes:
        change_color = "green" if vuln.diff_type == DiffType.REMOVED else "red"
        change_text = "✓ FIXED" if vuln.diff_type == DiffType.REMOVED else "🆕 NEW"
        kev_badge = (
            '<span style="background:red;color:white;padding:2px 6px;border-radius:3px;">KEV</span>'
            if vuln.is_kev
            else ""
        )

        vuln_rows += f"""
        <tr>
            <td><code>{esc(vuln.cve_id)}</code></td>
            <td>{esc(vuln.component_name)}</td>
            <td><span style="color: {change_color};">{change_text}</span></td>
            <td>{esc(vuln.severity or "UNKNOWN")}</td>
            <td>{kev_badge}</td>
        </tr>
        """

    # Recommendation list
    rec_list = "".join([f"<li>{esc(rec)}</li>" for rec in diff_report.recommendations])

    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>SBOM Diff Report: {esc(diff_report.baseline_version)} → {esc(diff_report.updated_version)}</title>
        <style>
            body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; margin: 40px; background: #f5f5f5; }}
            .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 40px; border-radius: 10px; box-shadow: 0 2px 10px rgba(0,0,0,0.1); }}
            h1 {{ color: #2c3e50; border-bottom: 3px solid #3498db; padding-bottom: 15px; }}
            h2 {{ color: #34495e; margin-top: 40px; }}
            .risk-banner {{ padding: 20px; border-radius: 8px; margin: 20px 0; text-align: center; color: white; font-size: 24px; font-weight: bold; }}
            table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
            th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
            th {{ background-color: #34495e; color: white; font-weight: bold; }}
            tr:hover {{ background-color: #f9f9f9; }}
            .summary {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px; margin: 30px 0; }}
            .metric {{ background: #ecf0f1; padding: 20px; border-radius: 8px; text-align: center; }}
            .metric-value {{ font-size: 36px; font-weight: bold; color: #2c3e50; }}
            .metric-label {{ color: #7f8c8d; margin-top: 10px; }}
            code {{ background: #ecf0f1; padding: 2px 6px; border-radius: 3px; font-family: 'Courier New', monospace; }}
            ul {{ line-height: 1.8; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h1>SBOM Diff Report</h1>
            <p><strong>Baseline:</strong> {esc(diff_report.baseline_artifact)} (v{esc(diff_report.baseline_version)})</p>
            <p><strong>Updated:</strong> {esc(diff_report.updated_artifact)} (v{esc(diff_report.updated_version)})</p>
            <p><strong>Generated:</strong> {diff_report.comparison_timestamp.isoformat()}</p>

            <div class="risk-banner" style="background-color: {risk_color[diff_report.risk_level]};">
                {diff_report.risk_level.value} RISK
                <div style="font-size: 14px; margin-top: 10px; font-weight: normal;">{esc(diff_report.risk_rationale)}</div>
            </div>

            <h2>Summary</h2>
            <div class="summary">
                <div class="metric">
                    <div class="metric-value" style="color: green;">{diff_report.summary.added_count}</div>
                    <div class="metric-label">Added Components</div>
                </div>
                <div class="metric">
                    <div class="metric-value" style="color: red;">{diff_report.summary.removed_count}</div>
                    <div class="metric-label">Removed Components</div>
                </div>
                <div class="metric">
                    <div class="metric-value" style="color: orange;">{diff_report.summary.updated_count}</div>
                    <div class="metric-label">Updated Components</div>
                </div>
                <div class="metric">
                    <div class="metric-value" style="color: red;">{diff_report.summary.new_vulnerabilities}</div>
                    <div class="metric-label">New Vulnerabilities</div>
                </div>
                <div class="metric">
                    <div class="metric-value" style="color: green;">{diff_report.summary.fixed_vulnerabilities}</div>
                    <div class="metric-label">Fixed Vulnerabilities</div>
                </div>
                <div class="metric">
                    <div class="metric-value" style="color: {"red" if diff_report.summary.new_kev_vulnerabilities > 0 else "green"};">{diff_report.summary.new_kev_vulnerabilities}</div>
                    <div class="metric-label">New KEV Vulnerabilities</div>
                </div>
            </div>

            <h2>Component Changes</h2>
            <table>
                <thead>
                    <tr>
                        <th>Component Name</th>
                        <th>Baseline Version</th>
                        <th>Updated Version</th>
                        <th>Change Type</th>
                    </tr>
                </thead>
                <tbody>
                    {component_rows if component_rows else '<tr><td colspan="4" style="text-align:center;color:#95a5a6;">No component changes detected</td></tr>'}
                </tbody>
            </table>

            {"<h2>Vulnerability Changes</h2><table><thead><tr><th>CVE</th><th>Component</th><th>Change</th><th>Severity</th><th>KEV</th></tr></thead><tbody>" + vuln_rows + "</tbody></table>" if vuln_rows else ""}

            <h2>Recommendations</h2>
            <ul>
                {rec_list if rec_list else '<li style="color:#95a5a6;">No specific recommendations</li>'}
            </ul>
        </div>
    </body>
    </html>
    """

    return html


def main() -> None:
    """Entry point for tf-diff CLI."""
    diff_cli()


if __name__ == "__main__":
    main()
