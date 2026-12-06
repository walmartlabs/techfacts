# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Interactive CLI prompts for deviation collection using Rich."""

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table

from techfacts.cli.terminal import safe_text
from techfacts.models.artifact import Deviation, DeviationStatus, RiskLevel
from techfacts.validation.engine import CheckResult, ControlCheckResult, ValidationResult

# emoji=False: a checker message that quotes ":white_check_mark:" prints as typed
console = Console(emoji=False)

# A failed check is a known failure. A check that needs a human (MANUAL) or that
# raised (ERROR) verified nothing: the deviation says so, and the control still
# counts against compliance.
_DEVIATION_STATUSES = {
    CheckResult.FAIL: DeviationStatus.NON_COMPLIANT,
    CheckResult.MANUAL: DeviationStatus.UNVERIFIED,
    CheckResult.ERROR: DeviationStatus.UNVERIFIED,
}

# Shown when a person rates a deviation; UNASSESSED is not a choice a reviewer makes
_RISK_COLORS = {
    "INFO": "cyan",
    "ACCEPTED_LOW": "green",
    "ACCEPTED_MEDIUM": "yellow",
    "CRITICAL": "red",
    "UNASSESSED": "magenta",
}


def deviation_status(result: CheckResult) -> DeviationStatus:
    """The deviation status for a check result that is not a pass."""
    return _DEVIATION_STATUSES.get(result, DeviationStatus.NON_COMPLIANT)


class InteractiveDeviationCollector:
    """
    Enhanced deviation collector with interactive Rich CLI prompts.

    This collector provides a guided interface for documenting deviations
    from baseline controls, including risk assessment and mitigation strategies.
    """

    RISK_LEVELS = {
        "1": ("INFO", "Informational - No security impact"),
        "2": ("ACCEPTED_LOW", "Low risk - Minimal security impact with compensating controls"),
        "3": ("ACCEPTED_MEDIUM", "Medium risk - Moderate impact with documented mitigation"),
        "4": ("CRITICAL", "Critical - Significant security risk requiring immediate attention"),
    }

    DEVIATION_STATUSES = {result: status.value for result, status in _DEVIATION_STATUSES.items()}

    def __init__(self, validation_result: ValidationResult) -> None:
        """
        Initialize the interactive collector.

        Args:
            validation_result: Validation result containing check results
        """
        self.validation_result = validation_result
        self.deviations: list[Deviation] = []

    def collect_deviations(self, auto_accept_manual: bool = False) -> list[Deviation]:
        """
        Interactively collect deviation information for non-compliant controls.

        Args:
            auto_accept_manual: If True, automatically accept MANUAL checks without prompting

        Returns:
            List of Deviation models ready for artifact inclusion
        """
        non_compliant = self.validation_result.get_deviations()

        if not non_compliant:
            console.print("[green]✓ All controls passed! No deviations to document.[/green]")
            return []

        # Display summary
        self._display_summary(non_compliant)

        # Prompt for each deviation
        for idx, result in enumerate(non_compliant, 1):
            console.print(f"\n[bold cyan]Deviation {idx} of {len(non_compliant)}[/bold cyan]")

            # Skip manual checks if auto-accept enabled
            if auto_accept_manual and result.status == CheckResult.MANUAL:
                deviation = self._create_auto_accepted_deviation(result)
                self.deviations.append(deviation)
                console.print(
                    f"[dim]Auto-accepted manual check: {safe_text(result.control_id)}[/dim]"
                )
                continue

            prompted = self._prompt_for_deviation(result)
            if prompted:
                self.deviations.append(prompted)

        return self.deviations

    def _display_summary(self, non_compliant: list[ControlCheckResult]) -> None:
        """Display a summary table of non-compliant controls."""
        console.print("\n[bold yellow]⚠ Deviations Found[/bold yellow]")
        console.print(f"Found {len(non_compliant)} control(s) requiring deviation documentation.\n")

        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Control ID", style="cyan", width=15)
        table.add_column("Status", width=12)
        table.add_column("Issue", width=60)

        # Messages quote template and BOM text: truncate, then neutralize
        for result in non_compliant:
            status_color = "red" if result.status == CheckResult.FAIL else "yellow"
            message = result.message[:57] + "..." if len(result.message) > 60 else result.message
            table.add_row(
                safe_text(result.control_id),
                f"[{status_color}]{result.status.value}[/{status_color}]",
                safe_text(message),
            )

        console.print(table)

    def _prompt_for_deviation(self, result: ControlCheckResult) -> Deviation | None:
        """
        Prompt user for comprehensive deviation information.

        Args:
            result: Control check result requiring deviation

        Returns:
            Deviation model or None if skipped
        """
        # Display control information
        panel_content = f"""[bold]Control:[/bold] {safe_text(result.control_id)}
[bold]Status:[/bold] {result.status.value}
[bold]Issue:[/bold] {safe_text(result.message)}"""

        if result.details:
            details = safe_text(self._format_details(result.details))
            panel_content += f"\n[bold]Details:[/bold] {details}"

        console.print(
            Panel(
                panel_content,
                title="[bold red]Deviation Required[/bold red]",
                border_style="red" if result.status == CheckResult.FAIL else "yellow",
            )
        )

        # Ask if user wants to document this deviation
        if not Confirm.ask("\nDocument this deviation?", default=True):
            console.print("[dim]Skipped - will use default values[/dim]")
            return self._create_default_deviation(result)

        # Collect deviation information
        console.print("\n[bold]Deviation Documentation[/bold]")

        # Risk level assessment
        risk_level = self._prompt_risk_level()

        # Justification
        justification = self._prompt_justification(result)

        # Mitigation strategy (if applicable)
        mitigation = self._prompt_mitigation(risk_level)

        # Additional notes
        notes = Prompt.ask(
            "\n[cyan]Additional notes[/cyan] (optional)",
            default="",
        )

        # Convert string risk_level to RiskLevel enum
        risk_level_enum = RiskLevel(risk_level)

        return Deviation(
            id=result.control_id,
            requirement=self._requirement(result),
            status=deviation_status(result.status),
            justification=justification,
            risk_level=risk_level_enum,
            mitigation=mitigation if mitigation else None,
            notes=notes if notes else None,
        )

    def _prompt_risk_level(self) -> str:
        """Prompt user to select risk level."""
        console.print("\n[bold yellow]Risk Level Assessment[/bold yellow]")

        # Display options
        for key, (level, description) in self.RISK_LEVELS.items():
            color = _RISK_COLORS[level]
            console.print(f"  [{color}]{key}[/{color}] - {level}: {description}")

        # No default: pressing Enter must not record an acceptance nobody chose
        choice = Prompt.ask(
            "\n[cyan]Select risk level[/cyan]",
            choices=list(self.RISK_LEVELS.keys()),
        )
        level, _ = self.RISK_LEVELS[choice]
        return level

    def _prompt_justification(self, result: ControlCheckResult) -> str:
        """Prompt user for detailed justification."""
        console.print("\n[bold yellow]Justification[/bold yellow] (minimum 10 characters)")

        # Provide context-specific guidance
        if result.status == CheckResult.MANUAL:
            console.print(
                "[dim]Explain why this control requires manual verification or cannot be automated.[/dim]"
            )
        elif result.status == CheckResult.FAIL:
            console.print(
                "[dim]Explain why this control cannot be met and what compensating controls exist.[/dim]"
            )
        elif result.status == CheckResult.ERROR:
            console.print(
                "[dim]The automated check did not run. Explain how you verified this control, "
                "or why you cannot.[/dim]"
            )

        while True:
            justification = Prompt.ask("[cyan]Enter justification[/cyan]")
            if len(justification) >= 10:
                return justification
            console.print(
                "[red]Justification must be at least 10 characters. Please provide more detail.[/red]"
            )

    def _prompt_mitigation(self, risk_level: str) -> str | None:
        """Prompt for mitigation strategy if needed."""
        if risk_level in ["ACCEPTED_MEDIUM", "CRITICAL"]:
            console.print(
                "\n[bold yellow]Mitigation Strategy[/bold yellow] (recommended for medium/critical risks)"
            )
            console.print("[dim]Describe compensating controls or remediation plans.[/dim]")

            mitigation = Prompt.ask("[cyan]Enter mitigation strategy[/cyan] (optional)", default="")
            return mitigation if mitigation else None

        return None

    def _create_default_deviation(self, result: ControlCheckResult) -> Deviation:
        """Create a basic deviation entry without prompting. Nobody rated its risk."""
        if result.status == CheckResult.ERROR:
            justification = result.error_summary
        else:
            justification = f"Automated validation detected non-compliance: {result.message}"

        return Deviation(
            id=result.control_id,
            requirement=self._requirement(result),
            status=deviation_status(result.status),
            justification=justification,
            risk_level=RiskLevel.UNASSESSED,
            mitigation=None,
            notes="Auto-generated deviation - review and update justification",
        )

    @staticmethod
    def _requirement(result: ControlCheckResult) -> str:
        """Text for Deviation.requirement.

        An ERROR message holds exception text, which can include local paths, so an
        ERROR uses the control title the engine stores in its details.
        """
        if result.status == CheckResult.ERROR:
            return result.details.get("title") or result.control_id
        return result.message

    def _create_auto_accepted_deviation(self, result: ControlCheckResult) -> Deviation:
        """Create deviation for auto-accepted manual checks."""
        return Deviation(
            id=result.control_id,
            requirement=result.message,
            status=DeviationStatus.UNVERIFIED,
            justification="Manual verification required - automated check not available",
            risk_level=RiskLevel.UNASSESSED,
            mitigation=None,
            notes="Manual attestation control - requires human review",
        )

    def _format_details(self, details: dict) -> str:
        """Format details dictionary for display."""
        # Limit detail display to avoid clutter
        relevant_keys = ["violations", "guidance", "recommendation", "current_setting"]
        formatted = []

        for key in relevant_keys:
            if key in details:
                value = details[key]
                if isinstance(value, list):
                    value = ", ".join(str(v) for v in value[:3])  # Limit to 3 items
                formatted.append(f"{key}: {value}")

        return "; ".join(formatted) if formatted else str(details)[:100]

    def display_summary(self) -> None:
        """Display a summary of collected deviations."""
        if not self.deviations:
            console.print("\n[green]No deviations collected.[/green]")
            return

        console.print(f"\n[bold green]✓ Collected {len(self.deviations)} deviation(s)[/bold green]")

        # Count by risk level
        risk_counts: dict[str, int] = {}
        for dev in self.deviations:
            risk = dev.risk_level.value if hasattr(dev.risk_level, "value") else str(dev.risk_level)
            risk_counts[risk] = risk_counts.get(risk, 0) + 1

        table = Table(show_header=True, header_style="bold cyan")
        table.add_column("Risk Level", width=20)
        table.add_column("Count", justify="right", width=10)

        for risk, count in sorted(risk_counts.items()):
            color = _RISK_COLORS.get(risk, "white")
            table.add_row(f"[{color}]{risk}[/{color}]", str(count))

        console.print(table)
