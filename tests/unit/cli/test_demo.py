# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for tf-demo command (zero-config demo mode)."""

import json
import re
import shlex
import tomllib
from pathlib import Path
from unittest.mock import patch

import pytest
from click.testing import CliRunner

from techfacts.cli.baselines import baselines_group
from techfacts.cli.commands.generate_cmd import generate
from techfacts.cli.demo import SAMPLE_SBOM, SAMPLE_VENDOR_TEMPLATE, _summary, main
from techfacts.cli.validate import main as validate_main
from techfacts.version import REPO_URL

_REPO = Path(__file__).resolve().parents[3]
# The click commands behind the console scripts that the closing panel names
_CLI = {"tf-baselines": baselines_group, "tf-generate": generate, "tf-validate": validate_main}
# A tf-* command in inline code, or on a line of its own in a code block
_TF_COMMAND = re.compile(r"`(tf-[^`]+)`|^[ \t]*(tf-\S.*)$", re.MULTILINE)


class TestDemoCommand:
    """Test suite for tf-demo command."""

    @pytest.fixture
    def runner(self):
        """Create Click test runner."""
        return CliRunner()

    def test_demo_imports(self):
        """Test that demo module can be imported."""
        from techfacts.cli import demo

        assert demo is not None
        assert hasattr(demo, "main")

    def test_sample_sbom_structure(self):
        """Test that embedded sample SBOM has correct structure."""
        assert SAMPLE_SBOM is not None
        assert SAMPLE_SBOM["bomFormat"] == "CycloneDX"
        assert SAMPLE_SBOM["specVersion"] == "1.5"
        assert "metadata" in SAMPLE_SBOM
        assert "components" in SAMPLE_SBOM
        assert len(SAMPLE_SBOM["components"]) > 0

    def test_sample_sbom_components(self):
        """Test that sample SBOM has expected components."""
        component_names = [c["name"] for c in SAMPLE_SBOM["components"]]
        assert "Linux" in component_names
        assert "OpenSSL" in component_names
        assert "curl" in component_names
        assert "mosquitto" in component_names

    def test_sample_vendor_template_structure(self):
        """Test that embedded vendor template has required fields."""
        assert SAMPLE_VENDOR_TEMPLATE is not None
        assert "product_identity" in SAMPLE_VENDOR_TEMPLATE
        assert "vendor_governance" in SAMPLE_VENDOR_TEMPLATE
        assert "compliance" in SAMPLE_VENDOR_TEMPLATE["security_profiles"]
        assert "network_intent" in SAMPLE_VENDOR_TEMPLATE
        assert "hardening" in SAMPLE_VENDOR_TEMPLATE

    def test_vendor_template_product_identity(self):
        """Test product identity fields."""
        product_id = SAMPLE_VENDOR_TEMPLATE["product_identity"]
        assert product_id["vendor"] == "Demo Vendor Inc."
        assert product_id["product_name"] == "Demo IoT Gateway"
        assert product_id["version"] == "1.0.0"
        assert product_id["product_type"] == "iot_gateway"

    def test_vendor_template_vulnerability_disclosure(self):
        """The demo disclosure fields are ComplianceProfile fields, so none get dropped."""
        from techfacts.models.artifact import ComplianceProfile

        declared = SAMPLE_VENDOR_TEMPLATE["security_profiles"]["compliance"]
        assert set(declared) <= set(ComplianceProfile.model_fields)
        compliance = ComplianceProfile(**declared)
        assert compliance.security_contact == "security@demovendor.example.com"
        assert str(compliance.vulnerability_disclosure_policy_url) == (
            "https://demovendor.example.com/security-policy"
        )

    def test_vendor_template_network_intent(self):
        """Test network intent has required ports."""
        network = SAMPLE_VENDOR_TEMPLATE["network_intent"]
        assert "required_ports" in network
        assert len(network["required_ports"]) > 0

        # Check for expected ports
        ports = [p["port"] for p in network["required_ports"]]
        assert 443 in ports  # HTTPS
        assert 8883 in ports  # MQTT over TLS

    def test_demo_command_help(self, runner):
        """Test demo command --help output."""
        result = runner.invoke(main, ["--help"])
        assert result.exit_code == 0
        assert "Generate a sample TechFacts artifact" in result.output
        assert "--output" in result.output
        assert "--baseline" in result.output
        assert "--clean" in result.output

    def test_demo_creates_files(self, runner):
        """Test that demo command creates expected files."""
        # Mock tf-generate to avoid full integration. demo.main imports it at
        # call time, so patching the module attribute works.
        with patch("techfacts.cli.commands.generate_cmd.generate"):
            with runner.isolated_filesystem():
                result = runner.invoke(main, ["--output", "./test-demo"])

                # Debug output if test fails
                if result.exit_code != 0 or not Path("./test-demo/demo-sbom.json").exists():
                    print(f"\nExit code: {result.exit_code}")
                    print(f"Output:\n{result.output}")
                    if result.exception:
                        import traceback

                        print(
                            f"Exception: {''.join(traceback.format_exception(type(result.exception), result.exception, result.exception.__traceback__))}"
                        )

                # Check that files were created
                assert Path("./test-demo/demo-sbom.json").exists(), "demo-sbom.json not created"
                assert Path("./test-demo/demo-vendor-template.json").exists(), (
                    "demo-vendor-template.json not created"
                )

                # Verify SBOM content
                with open("./test-demo/demo-sbom.json") as f:
                    sbom = json.load(f)
                    assert sbom["bomFormat"] == "CycloneDX"

                # Verify vendor template content
                with open("./test-demo/demo-vendor-template.json") as f:
                    template = json.load(f)
                    assert "product_identity" in template

    def test_demo_with_custom_baseline(self, runner):
        """Test demo command with custom baseline."""
        with patch("techfacts.cli.commands.generate_cmd.generate"):
            with runner.isolated_filesystem():
                runner.invoke(
                    main, ["--output", "./test-demo", "--baseline", "TF_CRYPTO_ASSURANCE_V1"]
                )

                # Should create files successfully
                assert Path("./test-demo/demo-sbom.json").exists()
                assert Path("./test-demo/demo-vendor-template.json").exists()

    def test_demo_clean_flag(self, runner):
        """Test demo command with --clean flag."""
        with patch("techfacts.cli.commands.generate_cmd.generate"):
            with runner.isolated_filesystem():
                # Create directory first
                Path("./test-demo").mkdir()
                Path("./test-demo/old-file.txt").write_text("old")

                # Run with --clean
                runner.invoke(main, ["--output", "./test-demo", "--clean"])

                # Old file should be gone
                assert not Path("./test-demo/old-file.txt").exists()
                # New files should exist
                assert Path("./test-demo/demo-sbom.json").exists()

    def test_demo_default_output_directory(self, runner):
        """Test demo command uses default output directory."""
        with patch("techfacts.cli.commands.generate_cmd.generate"):
            with runner.isolated_filesystem():
                runner.invoke(main)
                # Default is ./techfacts-demo
                assert Path("./techfacts-demo/demo-sbom.json").exists()


class TestDemoIntegration:
    """Integration tests for demo command."""

    def test_demo_artifact_passes_strict_validation(self, tmp_path, monkeypatch):
        """The demo runs tf-generate for real and prints its summary."""
        home = tmp_path / "home"
        home.mkdir()
        # tf-generate creates the default signing key under ~/.techfacts/keys
        monkeypatch.setenv("HOME", str(home))
        out = tmp_path / "demo"

        result = CliRunner().invoke(main, ["--output", str(out)])

        assert result.exit_code == 0, result.output
        assert "Demo Complete" in result.output
        artifact = out / "demo-techfacts-artifact.json"
        assert artifact.is_file()
        assert (out / "demo-label.html").is_file()

        public_key = home / ".techfacts" / "keys" / "ed25519-public.pem"
        check = CliRunner().invoke(
            validate_main, [str(artifact), "--public-key", str(public_key), "--json"]
        )

        assert check.exit_code == 0, check.output
        report = json.loads(check.output)
        assert report["valid"] is True
        statuses = {item["name"]: item["status"] for item in report["checks"]}
        assert statuses["Signature 1 (vendor)"] == "pass"
        assert statuses["Vulnerability Disclosure"] == "pass"


def _demo_summary(folder: Path) -> str:
    return _summary(
        folder,
        folder / "demo-techfacts-artifact.json",
        folder / "demo-label.html",
        folder / "ed25519-public.pem",
        "TF_CORE_V1",
    )


class TestDemoSummary:
    """The closing panel works for a PyPI install, which has no clone of the repository."""

    def test_each_command_in_the_summary_runs(self, tmp_path):
        scripts = tomllib.loads((_REPO / "pyproject.toml").read_text(encoding="utf-8"))
        found = _TF_COMMAND.finditer(_demo_summary(tmp_path))
        commands = [match.group(1) or match.group(2) for match in found]

        for command in commands:
            argv = shlex.split(command, comments=True)
            assert argv[0] in scripts["project"]["scripts"], command
            assert argv[0] in _CLI, f"{command}: add the click command behind it to _CLI"
            result = CliRunner().invoke(_CLI[argv[0]], [*argv[1:], "--help"])
            assert result.exit_code == 0, f"{command}\n{result.output}"
        assert [command.split()[0] for command in commands] == [
            "tf-validate",
            "tf-generate",
            "tf-baselines",
        ]

    def test_the_summary_links_the_examples_on_github(self, tmp_path):
        """A PyPI install has no examples/ folder to list."""
        summary = _demo_summary(tmp_path)

        assert f"{REPO_URL}/tree/main/examples" in summary
        assert "ls examples" not in summary

    def test_each_install_command_in_the_summary_is_one_the_bom_quickstart_gives(self, tmp_path):
        """PyPI has no cdxgen package, so pip cannot install it."""
        quickstart = (_REPO / "docs" / "BOM_QUICKSTART.md").read_text(encoding="utf-8")
        summary = _demo_summary(tmp_path)
        installs = re.findall(r"`([^`]* install [^`]*)`", summary)

        assert installs
        assert [command for command in installs if command not in quickstart] == []
        assert "pip install cdxgen" not in summary
