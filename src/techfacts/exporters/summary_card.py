# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
TechFacts Summary Card Generator

Generates a security transparency summary card for HTML labels showing:
- Product identity and version
- Baseline adherence (factual count)
- Vulnerability counts (by severity)
- Network ports (with grouping)
- Certificate status
- Industrial protocols (for ICS/OT)
- BOM transparency (multiple BOM types)

Philosophy: Provides factual security data without compliance scoring.
Organizations should use this transparency data to make their own
compliance and risk decisions.

Output: HTML div with inline CSS (embeddable) or standalone PNG.

Usage:
    from techfacts.exporters.summary_card import SummaryCardGenerator

    generator = SummaryCardGenerator(artifact_path)
    html = generator.generate_html_card()
    png = generator.generate_png_card()
"""

import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

from rich.console import Console

from techfacts.cli.terminal import safe_text
from techfacts.exporters.artifact_facts import (
    bom_types,
    certificate_status,
    profile,
    vulnerability_counts,
)
from techfacts.parsers.cbom_refs import curve_size, key_is_weak
from techfacts.reporting.label_generator import _esc, _esc_join
from techfacts.version import FORMAT_VERSION

console = Console()

# A key size label such as "2048-bit", in ASCII digits
_KEY_SIZE = re.compile(r"[0-9]+-bit")


def _tls_version(version: str) -> tuple[str, str]:
    """Display label and version number of a TLS version given as free text.

    "TLSv1.2", "TLS 1.2" and "1.2" all give ("TLS 1.2", "1.2"); "SSLv3" gives
    ("SSL 3", "3").
    """
    text = str(version).strip()
    match = re.match(r"(?i)^(tls|ssl)?\s*v?\s*(\d+(?:\.\d+)?)$", text)
    if not match:
        return text, ""
    protocol = (match.group(1) or "TLS").upper()
    return f"{protocol} {match.group(2)}", match.group(2)


class SummaryCardGenerator:
    """Generate security transparency summary cards for TechFacts artifacts.

    Provides factual security posture data without compliance scoring.
    Organizations should use this data to make their own compliance decisions.
    """

    def __init__(self, artifact_path: Path):
        """Initialize summary card generator.

        Args:
            artifact_path: Path to TechFacts artifact JSON
        """
        self.artifact_path = artifact_path
        with open(artifact_path) as f:
            self.artifact = json.load(f)

        self.product = self.artifact.get("product_identity", {})
        self.meta = self.artifact.get("meta", {})
        self.components = self.artifact.get("components", [])

    def generate_html_card(self) -> str:
        """Generate HTML summary card with inline CSS.

        Returns:
            HTML string for embedding in labels or standalone display
        """
        # Calculate metrics. None means the artifact does not carry the data.
        vuln_counts = vulnerability_counts(self.artifact)
        network_ports = self._get_network_ports()
        cert_status = certificate_status(self.artifact, expiring_within=timedelta(days=90))
        baselines = self._get_baselines()
        component_summary = self._get_component_summary()
        component_details = self._get_component_details()
        bom_stats = self._get_bom_statistics()
        bom_packages = self._get_bom_packages()
        crypto_summary = self._get_crypto_summary()
        industrial_protocols = self._get_industrial_protocols()

        # Security posture indicators (neutral, factual)
        baseline_count = len(baselines)
        total_ports = len(network_ports)
        if vuln_counts is None:
            total_vulns_html = '<span style="color: #999;">N/A</span>'
        else:
            total_color = "#d32f2f" if vuln_counts["critical"] > 0 else "#388e3c"
            total_vulns_html = (
                f'<span style="color: {total_color};">{sum(vuln_counts.values())}</span>'
            )

        # Build port list (top 5)
        port_list = "<br>".join(
            [f"{p['port']}/{_esc(p['protocol'])}: {_esc(p['purpose'])}" for p in network_ports[:5]]
        )
        if len(network_ports) > 5:
            port_list += f"<br><em>+{len(network_ports) - 5} more</em>"

        # Full port list with grouped purposes
        full_port_list = ""
        for p in network_ports:
            if len(p["purposes"]) == 1:
                # Single purpose
                purpose_text = p["purposes"][0][:80] + ("..." if len(p["purposes"][0]) > 80 else "")
                full_port_list += f"<div style='margin: 3px 0;'><strong>{p['port']}/{_esc(p['protocol'])}</strong> ({_esc(p['direction'])}): {_esc(purpose_text)}</div>"
            else:
                # Multiple purposes - show count and list them
                full_port_list += "<div style='margin: 3px 0; border-left: 3px solid #44cc11; padding-left: 8px;'>"
                full_port_list += f"<strong>{p['port']}/{_esc(p['protocol'])}</strong> ({_esc(p['direction'])}) - {len(p['purposes'])} uses:<br>"
                for idx, purpose in enumerate(p["purposes"][:3], 1):  # Show top 3 purposes
                    full_port_list += f"<span style='font-size: 9px; color: #666;'>  {idx}. {_esc(purpose[:60])}{'...' if len(purpose) > 60 else ''}</span><br>"
                if len(p["purposes"]) > 3:
                    full_port_list += f"<span style='font-size: 9px; color: #999; font-style: italic;'>  +{len(p['purposes']) - 3} more uses</span>"
                full_port_list += "</div>"

        if not full_port_list:
            full_port_list = (
                '<div style="font-size: 10px; color: #999; font-style: italic;">None declared</div>'
            )

        # Baseline list
        baseline_list = "<br>".join([f"✓ {_esc(b.replace('_', ' '))}" for b in baselines])

        # Component details
        components_detail_html = ""
        for comp in component_details[:10]:  # Top 10 components
            comp_type_icon = {
                "os": "🖥",
                "application": "📦",
                "library": "📚",
                "firmware": "⚙️",
                "ai_model": "🤖",
            }.get(comp["type"], "•")
            components_detail_html += f"<div style='font-size: 10px; margin: 3px 0; padding: 3px 0; border-bottom: 1px dotted #ddd;'>{comp_type_icon} <strong>{_esc(comp['name'][:40])}</strong></div>"

        if not components_detail_html:
            components_detail_html = '<div style="font-size: 10px; color: #999; font-style: italic;">No components cataloged</div>'

        # BOM packages with BOM type badges
        bom_packages_html = ""

        # Show BOM type badges first
        if bom_stats.get("bom_types"):
            bom_type_badges = " ".join(
                [
                    f"<span style='background: #44cc11; color: white; padding: 2px 6px; border-radius: 3px; font-size: 8px; margin-right: 4px;'>{_esc(bt)}</span>"
                    for bt in bom_stats["bom_types"]
                ]
            )
            bom_packages_html += f"<div style='margin-bottom: 8px;'>{bom_type_badges}</div>"

        if bom_packages:
            for pkg in bom_packages[:15]:  # Top 15 packages
                version_html = (
                    f" <span style='color: #666;'>v{_esc(pkg['version'])}</span>"
                    if pkg["version"]
                    else ""
                )
                bom_packages_html += f"<div style='font-size: 9px; margin: 2px 0;'>• {_esc(pkg['name'])}{version_html}</div>"
        elif bom_stats["total_packages"] > 0:
            bom_packages_html += f"<div style='font-size: 10px;'>📋 {bom_stats['total_packages']} total packages</div>"
        elif not bom_stats.get("bom_types"):
            bom_packages_html = '<div style="font-size: 10px; color: #999; font-style: italic;">No BOM available</div>'

        # Industrial protocols with enhanced details
        industrial_protocols_html = ""
        if industrial_protocols:
            for proto in industrial_protocols:
                role_display = (
                    f" [{_esc(proto['role'])}]"
                    if proto.get("role") and proto["role"] != "Unknown"
                    else ""
                )
                auth_display = (
                    f" Auth: {proto['auth']}"
                    if proto.get("auth") and proto["auth"] != "Unknown"
                    else ""
                )
                industrial_protocols_html += "<div style='font-size: 10px; margin: 4px 0; padding: 4px; background: #f8f9fa; border-left: 3px solid #44cc11;'>"
                industrial_protocols_html += (
                    f"🏭 <strong>{_esc(proto['name'])}</strong>{role_display}<br>"
                )
                industrial_protocols_html += f"<span style='font-size: 9px; color: #666;'>{proto['security']}{auth_display}</span>"
                if proto.get("notes"):
                    industrial_protocols_html += f"<br><span style='font-size: 8px; color: #999; font-style: italic;'>{_esc(proto['notes'])}</span>"
                industrial_protocols_html += "</div>"
        else:
            industrial_protocols_html = (
                '<div style="font-size: 10px; color: #999; font-style: italic;">None detected</div>'
            )

        # Vulnerability details
        if vuln_counts is None:
            vuln_detail_text = '<span style="color: #999;">Not reported</span>'
        else:
            vuln_detail = []
            if vuln_counts["critical"] > 0:
                vuln_detail.append(
                    f"<span style='color: #d32f2f;'>{vuln_counts['critical']} Critical</span>"
                )
            if vuln_counts["high"] > 0:
                vuln_detail.append(
                    f"<span style='color: #f57c00;'>{vuln_counts['high']} High</span>"
                )
            if vuln_counts["medium"] > 0:
                vuln_detail.append(
                    f"<span style='color: #fbc02d;'>{vuln_counts['medium']} Medium</span>"
                )
            if vuln_counts["low"] > 0:
                vuln_detail.append(f"<span style='color: #999;'>{vuln_counts['low']} Low</span>")
            vuln_detail_text = (
                ", ".join(vuln_detail)
                if vuln_detail
                else '<span style="color: #388e3c;">None</span>'
            )

        # Certificate details
        if cert_status is None:
            cert_detail_text = "<span style='color: #999;'>None listed</span>"
        else:
            cert_detail_text = f"<span style='color: #388e3c;'>{cert_status['valid']} Valid</span>"
            if cert_status["expiring_soon"] > 0:
                cert_detail_text += f", <span style='color: #f57c00;'>{cert_status['expiring_soon']} Expiring</span>"
            if cert_status["expired"] > 0:
                cert_detail_text += (
                    f", <span style='color: #d32f2f;'>{cert_status['expired']} Expired</span>"
                )
            if cert_status["undated"] > 0:
                cert_detail_text += (
                    f", <span style='color: #999;'>{cert_status['undated']} Undated</span>"
                )

        # Component breakdown
        components_html = ""
        for comp_type, count in component_summary.items():
            if count > 0:
                icon = {
                    "os": "🖥",
                    "application": "📦",
                    "library": "📚",
                    "firmware": "⚙️",
                    "ai_model": "🤖",
                }.get(comp_type, "•")
                components_html += f'<div style="font-size: 10px; margin: 2px 0;">{icon} {count} {comp_type.replace("_", " ").title()}</div>'

        # Crypto summary
        crypto_html = ""
        if crypto_summary["algorithms"]:
            crypto_html = f"""
            <div style="font-size: 10px; margin: 2px 0;">🔐 {_esc_join(crypto_summary["algorithms"][:3])}</div>
            <div style="font-size: 10px; margin: 2px 0;">🔑 Key sizes: {_esc_join(crypto_summary["key_sizes"][:3])}</div>
            """
            if crypto_summary["weak_found"]:
                crypto_html += '<div style="font-size: 10px; margin: 2px 0; color: #f57c00;">⚠ Weak algorithms detected</div>'
        else:
            crypto_html = '<div style="font-size: 10px; color: #999; font-style: italic;">No crypto analysis</div>'

        html = f"""
<div class="techfacts-nutrition-label" style="
    width: 500px;
    background: white;
    border: 3px solid black;
    padding: 0;
    font-family: 'Helvetica Neue', Helvetica, Arial, sans-serif;
    box-shadow: 0 8px 16px rgba(0,0,0,0.15);
    color: black;
">
    <!-- Header Bar (Black with gradient accent) -->
    <div style="
        background: linear-gradient(135deg, #1a1a1a 0%, #333 100%);
        color: white;
        padding: 15px;
        font-weight: bold;
        font-size: 22px;
        letter-spacing: 2px;
        border-bottom: 3px solid #44cc11;
    ">
        TECHFACTS
    </div>

    <!-- Product Identity -->
    <div style="padding: 12px 15px; border-bottom: 8px solid black;">
        <div style="font-size: 15px; font-weight: bold; margin-bottom: 4px; color: #1a1a1a;">
            {_esc(self.product.get("vendor", "Unknown"))}
        </div>
        <div style="font-size: 13px; color: #333;">
            {_esc(self.product.get("product_name", "Unknown Product"))}
        </div>
        <div style="font-size: 11px; color: #666; margin-top: 2px;">
            Version {_esc(self.product.get("version", "Unknown"))} • {_esc(self.meta.get("assurance_level", "Unknown").title())}
        </div>
    </div>

    <!-- Baseline Adherence (Neutral) -->
    <div style="
        padding: 15px;
        background: #f8f9fa;
        border-bottom: 3px solid black;
    ">
        <div style="font-size: 11px; font-weight: bold; letter-spacing: 1.5px; color: #1a1a1a; margin-bottom: 10px;">SECURITY BASELINE ADHERENCE</div>
        <div style="display: flex; justify-content: space-around; text-align: center;">
            <div>
                <div style="font-size: 28px; font-weight: bold; color: #1a1a1a;">{baseline_count}</div>
                <div style="font-size: 9px; color: #666; margin-top: 2px;">Baselines<br>Validated</div>
            </div>
            <div>
                <div style="font-size: 28px; font-weight: bold;">{total_vulns_html}</div>
                <div style="font-size: 9px; color: #666; margin-top: 2px;">Total<br>Vulnerabilities</div>
            </div>
            <div>
                <div style="font-size: 28px; font-weight: bold; color: #1a1a1a;">{total_ports}</div>
                <div style="font-size: 9px; color: #666; margin-top: 2px;">Network<br>Ports</div>
            </div>
        </div>
    </div>

    <!-- Component Analysis Section -->
    <div style="
        padding: 12px 15px;
        background: #f8f9fa;
        border-bottom: 2px solid black;
    ">
        <div style="font-weight: bold; font-size: 11px; margin-bottom: 8px; letter-spacing: 0.5px; color: #1a1a1a;">
            📦 COMPONENT ANALYSIS
        </div>
        <div style="color: #333;">
            {components_detail_html}
        </div>
    </div>

    <!-- BOM Statistics -->
    <div style="
        padding: 12px 15px;
        border-bottom: 2px solid #ddd;
    ">
        <div style="font-weight: bold; font-size: 11px; margin-bottom: 8px; letter-spacing: 0.5px; color: #1a1a1a;">
            📋 BILL OF MATERIALS (SBOM)
        </div>
        <div style="color: #333;">
            {bom_packages_html}
        </div>
    </div>

    <!-- Cryptographic Posture -->
    <div style="
        padding: 12px 15px;
        background: #f8f9fa;
        border-bottom: 2px solid #ddd;
    ">
        <div style="font-weight: bold; font-size: 11px; margin-bottom: 8px; letter-spacing: 0.5px; color: #1a1a1a;">
            🔐 CRYPTOGRAPHIC POSTURE
        </div>
        <div style="color: #333;">
            {crypto_html}
        </div>
    </div>

    <!-- Security Metrics Grid -->
    <div style="padding: 0; border-bottom: 4px solid black;">
        <!-- Vulnerabilities Row -->
        <div style="
            padding: 12px 15px;
            border-bottom: 1px solid #ddd;
            display: flex;
            justify-content: space-between;
            align-items: center;
        ">
            <div style="font-weight: bold; font-size: 12px;">⚠️ Vulnerabilities</div>
            <div style="font-size: 11px; text-align: right;">
                {vuln_detail_text}
            </div>
        </div>

        <!-- Certificates Row -->
        <div style="
            padding: 12px 15px;
            border-bottom: 1px solid #ddd;
            display: flex;
            justify-content: space-between;
            align-items: center;
        ">
            <div style="font-weight: bold; font-size: 12px;">🔒 Certificates</div>
            <div style="font-size: 11px; text-align: right;">
                {cert_detail_text}
            </div>
        </div>

        <!-- Network Ports Section (Full List) -->
        <div style="padding: 12px 15px; border-bottom: 1px solid #ddd;">
            <div style="font-weight: bold; font-size: 12px; margin-bottom: 8px;">🌐 Network Ports</div>
            <div style="font-size: 10px; line-height: 1.4; color: #333; max-height: 300px; overflow-y: auto;">
                {full_port_list}
            </div>
        </div>

        <!-- Industrial Protocols Section -->
        {'<div style="padding: 12px 15px;"><div style="font-weight: bold; font-size: 12px; margin-bottom: 8px;">🏭 Industrial Protocols</div><div style="font-size: 10px; line-height: 1.6; color: #333;">' + industrial_protocols_html + "</div></div>" if industrial_protocols else ""}
    </div>

    <!-- Validated Baselines Section -->
    <div style="padding: 12px 15px; background: #f8f9fa; border-bottom: 3px solid black;">
        <div style="font-weight: bold; font-size: 11px; margin-bottom: 8px; letter-spacing: 0.5px; color: #1a1a1a;">
            ✓ VALIDATED BASELINES
        </div>
        <div style="font-size: 10px; line-height: 1.8; color: #333;">
            {baseline_list if baseline_list else '<em style="color: #999;">None</em>'}
        </div>
    </div>

    <!-- Footer -->
    <div style="padding: 12px 15px; font-size: 9px; color: #666; background: #fafafa;">
        <div style="margin-bottom: 2px;">Generated: {_esc(self.meta.get("generated_at", "Unknown")[:10])}</div>
        <div style="margin-bottom: 4px;">Source: {_esc(self.meta.get("source_image", "Unknown")[:40])}</div>
        <div style="font-style: italic; color: #999;">
            TechFacts™ Security Nutrition Label, format v{FORMAT_VERSION}
        </div>
    </div>
</div>
"""
        return html

    def generate_png_card(self, output_path: Path) -> None:
        """Generate PNG image of summary card.

        Args:
            output_path: Path to save PNG file

        Note:
            Requires selenium and chromedriver for HTML→PNG rendering.
            Falls back to HTML-only if dependencies unavailable.
        """
        try:
            from selenium import webdriver
            from selenium.webdriver.chrome.options import Options

            # Generate HTML card
            html_content = self.generate_html_card()

            # Wrap in full HTML document
            full_html = f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <style>
        body {{
            margin: 0;
            padding: 20px;
            background: transparent;
        }}
    </style>
</head>
<body>
    {html_content}
</body>
</html>
"""

            # Set up headless Chrome
            chrome_options = Options()
            chrome_options.add_argument("--headless")
            chrome_options.add_argument("--window-size=400,700")
            chrome_options.add_argument("--hide-scrollbars")

            driver = webdriver.Chrome(options=chrome_options)

            # Load HTML and take screenshot
            driver.get(f"data:text/html;charset=utf-8,{full_html}")
            driver.save_screenshot(str(output_path))
            driver.quit()

            console.print(
                f"[green]✓[/green] Summary card PNG saved: [cyan]{safe_text(output_path)}[/cyan]"
            )

        except ImportError:
            console.print(
                "[yellow]Warning: selenium not installed. PNG generation requires: pip install selenium[/yellow]"
            )
            console.print("[yellow]Falling back to HTML output only.[/yellow]")

            # Save HTML instead
            html_path = output_path.with_suffix(".html")
            html_path.write_text(self.generate_html_card())
            console.print(f"[yellow]HTML card saved instead: {safe_text(html_path)}[/yellow]")

        except Exception as e:
            # The message can quote artifact text
            console.print(f"[red]Error generating PNG:[/red] {safe_text(e)}")
            console.print("[yellow]Tip: Ensure chromedriver is installed and in PATH[/yellow]")

    def _calculate_compliance_score(self) -> float:
        """Calculate overall compliance score from components[].baseline_compliance.

        Returns 0.0 when no component carries compliance scores (unvalidated).

        Returns:
            Compliance percentage (0-100)
        """
        if not self.components:
            return 0.0

        # First, try to use baseline_compliance scores if they exist
        compliance_scores = []
        has_baseline_compliance = False

        for component in self.components:
            baseline_compliance = component.get("baseline_compliance", {})
            if baseline_compliance:
                has_baseline_compliance = True
                # Calculate average of all baseline scores (including 0.0 values)
                scores = [
                    score
                    for score in baseline_compliance.values()
                    if isinstance(score, (int, float))
                ]
                if scores:
                    compliance_scores.append(sum(scores) / len(scores))

        # If we have baseline_compliance field (even with 0 values), use it
        # This indicates the artifact has been validated, and 0.0 is the actual score
        if has_baseline_compliance and compliance_scores:
            return sum(compliance_scores) / len(compliance_scores)

        # No compliance scores: the artifact is unvalidated
        return 0.0

    def _get_network_ports(self) -> list[dict[str, Any]]:
        """Get list of network ports from security profiles.
        Groups duplicate ports and combines their purposes.

        Returns:
            List of port dicts with port, protocol, purposes (list), directions (list)
        """
        port_map: dict[
            tuple[int, str], dict[str, Any]
        ] = {}  # Key: (port, protocol) -> Value: {purposes: [], directions: []}

        for component in self.components:
            # Try security_profiles structure first
            profiles = component.get("security_profiles", {})
            connectivity = profiles.get("connectivity", {})
            network_reqs = connectivity.get("network_requirements", [])

            for req in network_reqs:
                port_value = req.get("port_range", "0")
                try:
                    port_int = int(str(port_value).split("-")[0])  # Handle ranges like "8080-8090"
                except (ValueError, AttributeError):
                    port_int = 0

                protocol = req.get("protocol", "TCP").upper()
                purpose = req.get("purpose", "Unknown")
                direction = req.get("direction", "inbound")

                key = (port_int, protocol)
                if key not in port_map:
                    port_map[key] = {"purposes": [], "directions": set()}

                port_map[key]["purposes"].append(purpose)
                port_map[key]["directions"].add(direction)

        # Convert to list format
        ports = []
        for (port, protocol), data in sorted(port_map.items(), key=lambda x: x[0][0]):
            ports.append(
                {
                    "port": port,
                    "protocol": protocol,
                    "purposes": data["purposes"],
                    "directions": sorted(data["directions"]),
                    "purpose": data["purposes"][0]
                    if len(data["purposes"]) == 1
                    else f"{len(data['purposes'])} purposes",
                    "direction": ", ".join(sorted(data["directions"])),
                }
            )

        return ports

    def _get_baselines(self) -> list[str]:
        """Get list of validated baselines.

        Returns:
            List of baseline IDs (e.g., ['TF_CORE_V1', ...])
        """
        baselines: set[str] = set()
        for component in self.components:
            baselines.update(component.get("inheritance", []))
        return sorted(baselines)

    def _get_component_summary(self) -> dict[str, int]:
        """Get component breakdown by type.

        Returns:
            Dict with counts: {'os': 1, 'application': 3, 'library': 150, ...}
        """
        counts = {"os": 0, "application": 0, "library": 0, "firmware": 0, "ai_model": 0}

        for component in self.components:
            comp_type = component.get("type", "unknown").lower()
            # Handle variations like OPERATING_SYSTEM, operating-system, etc.
            if "operating" in comp_type or comp_type == "os":
                counts["os"] += 1
            elif "application" in comp_type or comp_type == "app":
                counts["application"] += 1
            elif "library" in comp_type or comp_type == "lib":
                counts["library"] += 1
            elif "firmware" in comp_type:
                counts["firmware"] += 1
            elif "ai" in comp_type or "model" in comp_type:
                counts["ai_model"] += 1

        return counts

    def _get_bom_statistics(self) -> dict[str, Any]:
        """BOM types the components reference and the SBOM package count.

        Returns:
            Dict with ``total_packages`` (the SBOM summary's component_count)
            and ``bom_types`` (BOM type names, one entry per reference).
        """
        stats: dict[str, Any] = {"total_packages": 0, "bom_types": []}

        for component in self.components:
            stats["bom_types"].extend(bom_types(component))
            sbom_data = profile(component, "lifecycle").get("sbom_data") or {}
            stats["total_packages"] += sbom_data.get("component_count", 0)

        return stats

    def _get_crypto_summary(self) -> dict[str, Any]:
        """Get cryptographic posture summary.

        Returns:
            Dict with: {'algorithms': [...], 'key_sizes': [...], 'weak_found': bool}
        """
        algorithms = set()
        key_sizes = set()
        weak_found = False

        # Known weak algorithms
        weak_algorithms = {"md5", "sha1", "des", "3des", "rc4", "md4", "tls1.0", "tls1.1"}

        for component in self.components:
            # Check security profiles
            profiles = component.get("security_profiles", {})

            # Security profile - TLS and ciphers
            security = profiles.get("security", {})

            # Crypto algorithms (real-world structure)
            crypto_algorithms = security.get("cryptoAlgorithms", [])
            for algo in crypto_algorithms:
                algo_name = algo.get("name", "")
                if algo_name:
                    algorithms.add(algo_name.upper())
                    if any(weak in algo_name.lower() for weak in weak_algorithms):
                        weak_found = True

                algo_key_size = algo.get("keySize")
                if algo_key_size:
                    key_sizes.add(f"{algo_key_size}-bit")

            # TLS versions: free text such as "TLSv1.2", "TLS 1.2" or "1.2"
            for version in security.get("tls_versions") or []:
                label, number = _tls_version(version)
                algorithms.add(label)
                if label.upper().startswith("SSL") or number in ("1.0", "1.1"):
                    weak_found = True

            # Certificates (in security profile)
            for cert in security.get("certificates") or []:
                sig_alg = cert.get("signatureAlgorithm") or ""
                if sig_alg:
                    algorithms.add(sig_alg)
                    compact = re.sub(r"[\s_-]", "", sig_alg.lower())
                    if "md5" in compact or "sha1" in compact:
                        weak_found = True

                # An EC key's size is its curve size; RSA rules do not apply to it
                key_size = cert.get("keySize")
                curve = cert.get("curve")
                bits = curve_size(curve) if curve else key_size
                if bits:
                    key_sizes.add(f"{bits}-bit")
                if key_is_weak(key_size, curve):
                    weak_found = True

        # A key size comes from the artifact as it was written; show only plain numbers
        numeric_sizes = [size for size in key_sizes if _KEY_SIZE.fullmatch(size)]
        return {
            "algorithms": sorted(algorithms)[:5],  # Top 5
            "key_sizes": sorted(numeric_sizes, key=lambda x: int(x.split("-")[0]), reverse=True)[
                :3
            ],  # Top 3
            "weak_found": weak_found,
        }

    def _get_component_details(self) -> list[dict[str, str]]:
        """Extract component name and type from the artifact for display."""
        details = []

        for component in self.components:
            comp_type = component.get("type", "").lower()
            comp_name = component.get("name", "Unknown Component")

            # Normalize component type for display
            normalized_type = "os"
            if "operating" in comp_type or comp_type == "os":
                normalized_type = "os"
            elif "application" in comp_type or comp_type == "app":
                normalized_type = "application"
            elif "library" in comp_type or comp_type == "lib":
                normalized_type = "library"
            elif "firmware" in comp_type:
                normalized_type = "firmware"
            elif "ai" in comp_type or "model" in comp_type:
                normalized_type = "ai_model"

            details.append({"name": comp_name, "type": normalized_type})

        return details

    def _get_bom_packages(self) -> list[dict[str, str]]:
        """SBOM packages (name and version) from each component's SBOM summary."""
        packages = []

        for component in self.components:
            sbom_data = profile(component, "lifecycle").get("sbom_data") or {}
            for pkg in sbom_data.get("components") or []:
                if pkg.get("name"):
                    packages.append({"name": pkg["name"], "version": pkg.get("version") or ""})

        # Sort by name and deduplicate
        seen = set()
        unique_packages = []
        for pkg in sorted(packages, key=lambda x: x["name"]):
            key = f"{pkg['name']}:{pkg['version']}"
            if key not in seen:
                seen.add(key)
                unique_packages.append(pkg)

        return unique_packages

    def _get_industrial_protocols(self) -> list[dict[str, str]]:
        """Industrial protocols from each component's connectivity profile.

        The artifact records no port per protocol; the network ports section
        lists the ports the vendor declared.

        Returns:
            List of dicts with protocol name, role, security and notes.
        """
        protocols = []

        for component in self.components:
            for proto in profile(component, "connectivity").get("industrial_protocols") or []:
                notes = proto.get("notes") or ""
                protocols.append(
                    {
                        "name": proto.get("protocol", "").upper(),
                        "role": proto.get("role"),
                        "security": "🔒 Secure" if proto.get("security_enabled") else "⚠️ Insecure",
                        "auth": "Yes" if proto.get("authentication_required") else "No",
                        "notes": notes[:60] + "..." if len(notes) > 60 else notes,
                    }
                )

        return protocols
