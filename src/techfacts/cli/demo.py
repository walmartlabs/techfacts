# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Zero-Config Demo Mode - Generate sample TechFacts artifact

This command provides a "Hello World" experience for new users:
- No external SBOM tools required
- No configuration needed
- Instant artifact generation from embedded sample data
- Shows expected output format before investing in setup

Usage:
    tf-demo                              # Generate in ./techfacts-demo/
    tf-demo --output ./my-demo/          # Custom output directory
    tf-demo --baseline TF_CRYPTO_ASSURANCE_V1  # Different baseline
"""

import json
import shutil
from pathlib import Path

import click
from rich.console import Console
from rich.markdown import Markdown
from rich.panel import Panel

from techfacts.cli.options import HomePath
from techfacts.cli.terminal import install_safe_diagnostics
from techfacts.version import DOCS_URL, REPO_URL, __version__

# Embedded sample SBOM (simplified Siemens S7-1500 PLC)
SAMPLE_SBOM = {
    "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "serialNumber": "urn:uuid:demo-sample-sbom",
    "version": 1,
    "metadata": {
        "timestamp": "2026-01-27T00:00:00Z",
        "tools": [{"vendor": "TechFacts Demo", "name": "tf-demo", "version": __version__}],
        "component": {
            "type": "device",
            "bom-ref": "demo-iot-device",
            "name": "Demo IoT Gateway",
            "version": "1.0.0",
            "description": "Sample IoT gateway device for TechFacts demonstration",
        },
    },
    "components": [
        {
            "type": "operating-system",
            "bom-ref": "linux-kernel",
            "name": "Linux",
            "version": "5.15.0",
            "licenses": [{"license": {"id": "GPL-2.0"}}],
        },
        {
            "type": "library",
            "bom-ref": "openssl",
            "name": "OpenSSL",
            "version": "3.0.2",
            "purl": "pkg:generic/openssl@3.0.2",
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        {
            "type": "library",
            "bom-ref": "curl",
            "name": "curl",
            "version": "8.1.2",
            "purl": "pkg:generic/curl@8.1.2",
            "licenses": [{"license": {"id": "MIT"}}],
        },
        {
            "type": "application",
            "bom-ref": "mqtt-client",
            "name": "mosquitto",
            "version": "2.0.15",
            "purl": "pkg:generic/mosquitto@2.0.15",
            "licenses": [{"license": {"id": "EPL-2.0"}}],
        },
    ],
}

# Embedded sample vendor template
SAMPLE_VENDOR_TEMPLATE = {
    "product_identity": {
        "vendor": "Demo Vendor Inc.",
        "product_name": "Demo IoT Gateway",
        "version": "1.0.0",
        "serial": "DEMO-001",
        "product_type": "iot_gateway",
    },
    "vendor_governance": {
        "certifications": ["ISO 27001", "SOC 2 Type II"],
        "privacy_policy": "https://demovendor.example.com/privacy",
        "sdlc_attestation": True,
        "background_checks": True,
    },
    "security_profiles": {
        "compliance": {
            "security_contact": "security@demovendor.example.com",
            "vulnerability_disclosure_policy_url": "https://demovendor.example.com/security-policy",
        },
    },
    "network_intent": {
        "required_ports": [
            {
                "port": 443,
                "protocol": "tcp",
                "direction": "outbound",
                "purpose": "Cloud telemetry upload (HTTPS)",
                "destination": "telemetry.demovendor.example.com",
            },
            {
                "port": 8883,
                "protocol": "tcp",
                "direction": "outbound",
                "purpose": "MQTT over TLS to cloud broker",
                "destination": "mqtt.demovendor.example.com",
            },
            {
                "port": 22,
                "protocol": "tcp",
                "direction": "inbound",
                "purpose": "SSH management (disabled by default)",
                "justification": "Administrative access - must be explicitly enabled",
            },
        ]
    },
    "hardening": {
        "default_credentials_changed": True,
        "unnecessary_services_disabled": True,
        "firewall_enabled": True,
        "automatic_updates_available": True,
    },
}


@click.command()
@click.option(
    "--output",
    "-o",
    type=HomePath(),
    default="./techfacts-demo",
    help="Output directory for demo artifacts (default: ./techfacts-demo)",
)
@click.option(
    "--baseline",
    "-b",
    default="TF_CORE_V1",
    help="Baseline to validate against (default: TF_CORE_V1)",
)
@click.option("--clean", is_flag=True, help="Remove existing demo directory before generating")
def main(output: str, baseline: str, clean: bool) -> None:
    """
    Generate a sample TechFacts artifact with zero configuration.

    Perfect for first-time users to see TechFacts output without
    installing external SBOM tools or preparing data.

    The demo creates:
    - Sample SBOM (embedded CycloneDX format)
    - Sample vendor template
    - Complete TechFacts artifact
    - HTML label for visual inspection

    Example:
        tf-demo                    # Quick start
        tf-demo --output ./demo    # Custom location
        tf-demo --baseline TF_CRYPTO_ASSURANCE_V1  # Different baseline
    """
    install_safe_diagnostics()
    console = Console()
    output_dir = Path(output)

    # Banner
    console.print(
        Panel.fit(
            "[bold cyan]TechFacts Demo Mode[/bold cyan]\nZero-config artifact generation",
            border_style="cyan",
        )
    )

    # Clean existing directory if requested
    if clean and output_dir.exists():
        console.print(f"🧹 Cleaning existing directory: {output_dir}")
        shutil.rmtree(output_dir)

    # Create output directory
    output_dir.mkdir(parents=True, exist_ok=True)
    console.print(f"📁 Creating demo workspace: [cyan]{output_dir}[/cyan]")

    # Write sample SBOM
    sbom_path = output_dir / "demo-sbom.json"
    with open(sbom_path, "w") as f:
        json.dump(SAMPLE_SBOM, f, indent=2)
    console.print(f"✅ Generated sample SBOM: [green]{sbom_path}[/green]")

    # Write sample vendor template
    template_path = output_dir / "demo-vendor-template.json"
    with open(template_path, "w") as f:
        json.dump(SAMPLE_VENDOR_TEMPLATE, f, indent=2)
    console.print(f"✅ Generated vendor template: [green]{template_path}[/green]")

    # Generate TechFacts artifact using the generate command
    console.print(f"\n🚀 Generating TechFacts artifact with baseline [cyan]{baseline}[/cyan]...")

    from techfacts.cli.commands.generate_cmd import default_key_paths, generate

    # tf-generate signs with the default key unless told otherwise
    public_key = default_key_paths()[1]
    artifact_output = output_dir / "demo-techfacts-artifact.json"
    label_output = output_dir / "demo-label.html"
    generate_args = [
        "--sbom",
        str(sbom_path),
        "--input",
        str(template_path),
        "--baseline",
        baseline,
        "--output",
        str(artifact_output),
        "--export-label",
        str(label_output),
        "--no-interactive",
    ]

    try:
        # In standalone mode Click ends a successful run with sys.exit(0), which
        # would skip the summary below. A failed run still raises SystemExit(1).
        generate.main(args=generate_args, prog_name="tf-generate", standalone_mode=False)
    except Exception as e:
        console.print(f"\n[red]❌ Error generating artifact: {e}[/red]")
        raise

    console.print(f"\n✅ Demo artifact generated: [green]{artifact_output}[/green]")
    console.print(f"✅ HTML label generated: [green]{label_output}[/green]")

    # Success message with next steps
    console.print("\n" + "=" * 70)
    console.print(
        Panel(
            Markdown(_summary(output_dir, artifact_output, label_output, public_key, baseline)),
            title="[bold green]Success![/bold green]",
            border_style="green",
        )
    )


def _summary(
    output_dir: Path, artifact_output: Path, label_output: Path, public_key: Path, baseline: str
) -> str:
    """The Markdown text of the closing panel: what the demo wrote and what to run next."""
    return f"""
# 🎉 Demo Complete!

Your demo TechFacts workspace is ready at: `{output_dir}`

## What was generated:

- **demo-sbom.json** - Sample Software Bill of Materials (CycloneDX format)
- **demo-vendor-template.json** - Vendor declarations (disclosure contact, network intent, hardening)
- **demo-techfacts-artifact.json** - Complete TechFacts artifact
- **demo-label.html** - HTML visualization (open in browser!)

## Next Steps:

1. **View the HTML label:**
   ```bash
   open {label_output}  # macOS
   xdg-open {label_output}  # Linux
   start {label_output}  # Windows
   ```

2. **Inspect the artifact:**
   ```bash
   cat {artifact_output} | jq .
   ```

3. **Validate the artifact and its signature:**
   ```bash
   tf-validate {artifact_output} --public-key {public_key}
   ```

4. **Generate your own artifact:**
   - Install syft: `brew install syft`
   - Generate SBOM: `syft scan dir:. -o cyclonedx-json > sbom.json`
   - Run: `tf-generate --sbom sbom.json --baseline {baseline}`

## Learn More:

- Documentation: {DOCS_URL}
- Examples: {REPO_URL}/tree/main/examples
- Baselines: `tf-baselines list`
        """


if __name__ == "__main__":
    main()
