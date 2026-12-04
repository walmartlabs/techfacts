# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-convert writes Markdown that tf-generate reads as the JSON template it came from."""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.convert import main
from techfacts.cli.md_parser import parse_markdown_template
from techfacts.models.artifact import ComplianceProfile
from techfacts.validation.file_loaders import is_unfilled

ROOT = Path(__file__).resolve().parents[3]

_IDENTITY = {"product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"}}

# List items hold no commas, since the Markdown form joins a list with ", "
_COMPLIANCE = {
    "security_contact": "psirt@acme.example.com",
    "vulnerability_disclosure_policy_url": "https://acme.example.com/security.txt",
    "pgp_key_id": "7F3A9B2C1D4E6F80",
    "iso_29147_compliant": True,
    "cve_publication_process": "Acme is a CNA and publishes CVE records within 7 days",
    "coordinated_disclosure_window_days": 90,
    "security_standards_compliance": ["iec_62443", "nist_csf"],
    "regulatory_certifications": ["UL 2900-2-2"],
    "assurance_level": "third_party_audited",
    "incident_response_plan_url": "https://acme.example.com/incident-response",
    "incident_notification_hours": 24,
    "patch_sla_critical_hours": 48,
    "patch_sla_high_hours": 168,
    "third_party_attestations": ["SOC 2 Type II", "ISO 27001"],
}

_NOTICE = (
    "tf-convert left out these keys: no Markdown section holds them, or they are not "
    "objects of fields:"
)


def _convert(tmp_path, template):
    """Run tf-convert on a JSON template; return its output, Markdown and what it reads as."""
    source = tmp_path / "template.json"
    source.write_text(json.dumps(template), encoding="utf-8")
    target = tmp_path / "template.md"

    result = CliRunner().invoke(main, [str(source), "--output", str(target)])

    assert result.exit_code == 0, result.output
    markdown = target.read_text(encoding="utf-8")
    return " ".join(result.output.split()), markdown, parse_markdown_template(target)


@pytest.mark.parametrize(
    "rel",
    [
        *(
            p.relative_to(ROOT).as_posix()
            for p in sorted((ROOT / "examples/templates").glob("*.json"))
        ),
        "techfacts-template.json",
        "techfacts-minimal-template.json",
    ],
)
def test_shipped_template_reads_back_the_same(tmp_path, rel):
    """Every answer survives; blank and TODO answers and _comment keys drop out."""
    template = json.loads((ROOT / rel).read_text(encoding="utf-8"))

    output, _, data = _convert(tmp_path, template)

    def answered(value):
        if isinstance(value, dict):
            kept = {k: answered(v) for k, v in value.items() if not k.startswith("_")}
            return {k: v for k, v in kept.items() if v not in (None, "", [], {})}
        if isinstance(value, list):
            return [v for v in map(answered, value) if v not in (None, "", [], {})]
        return None if is_unfilled(value) else value

    assert data == answered(template)
    assert "left out" not in output


def test_compliance_profile_survives_the_round_trip(tmp_path):
    assert set(_COMPLIANCE) == set(ComplianceProfile.model_fields)
    template = {**_IDENTITY, "security_profiles": {"compliance": _COMPLIANCE}}

    _, _, data = _convert(tmp_path, template)

    assert data["security_profiles"]["compliance"] == _COMPLIANCE


def test_wireless_notes_and_physical_tpm_survive_the_round_trip(tmp_path):
    wireless = {
        "technology": "Wi-Fi",
        "enabled": True,
        "frequency_bands": ["2.4GHz"],
        "security_modes": ["WPA3-Enterprise"],
        "notes": "Commissioning only",
    }
    physical = {"has_tamper_detection": True, "has_tpm": True, "form_factor": "DIN rail"}
    template = {
        **_IDENTITY,
        "security_profiles": {
            "connectivity": {"wireless_capabilities": [wireless]},
            "physical": physical,
        },
    }

    _, markdown, data = _convert(tmp_path, template)

    profiles = data["security_profiles"]
    assert profiles["connectivity"]["wireless_capabilities"] == [wireless]
    assert profiles["physical"] == physical
    assert "| Wi-Fi | Yes | 2.4GHz | WPA3-Enterprise | Commissioning only |" in markdown
    assert "- **Has TPM:** Yes" in markdown


def test_missing_answers_stay_missing(tmp_path):
    """A yes/no the JSON leaves out must not become "No" (the old converter wrote
    SDLC Attestation, Remote Logging and Cloud Required as No, and wireless as enabled)."""
    template = {
        **_IDENTITY,
        "vendor_governance": {"privacy_policy": "https://acme.example.com/privacy"},
        "security_profiles": {
            "observability": {"time_sync_config": {"protocol": "NTP"}},
            "cloud": {"cloud_providers": ["aws"]},
            "connectivity": {"wireless_capabilities": [{"technology": "Wi-Fi"}]},
        },
    }

    _, markdown, data = _convert(tmp_path, template)

    assert data == template
    for label in ("SDLC Attestation", "Background Checks", "Supports Remote Logging"):
        assert label not in markdown
    assert "Cloud Required" not in markdown
    assert "Required for Operation" not in markdown


def test_blank_and_todo_answers_are_left_out(tmp_path):
    template = {
        **_IDENTITY,
        "security_profiles": {
            "security": {
                "tls_enforced": True,
                "session_timeout_minutes": None,
                "mfa_supported": "",
            },
            "compliance": {"security_contact": "TODO: PSIRT email", "pgp_key_id": "TBD"},
        },
    }

    _, markdown, data = _convert(tmp_path, template)

    assert data == {**_IDENTITY, "security_profiles": {"security": {"tls_enforced": True}}}
    assert "TODO" not in markdown


def test_values_markdown_would_change_go_in_a_json_block(tmp_path):
    """Keys with no label, nested objects and text md_parser would read as a yes/no
    or that spans lines keep their JSON form."""
    security = {
        "tls_enforced": True,
        "sso_supported": True,
        "default_credentials_details": "First boot asks for a password",
    }
    compliance = {
        "cve_publication_process": "Advisories on the portal\nCVE records within 7 days",
        "security_contact": "psirt@acme.example.com",
    }
    template = {
        **_IDENTITY,
        "security_profiles": {
            "security": security,
            "compliance": compliance,
            "observability": {"time_sync_config": {"protocol": "PTP", "ptp_profile": "IEEE 1588"}},
        },
    }

    _, markdown, data = _convert(tmp_path, template)

    assert data == template
    assert "- **TLS Enforced:** Yes" in markdown
    assert "- **Security Contact:** psirt@acme.example.com" in markdown
    assert '"sso_supported": true' in markdown
    assert '"ptp_profile": "IEEE 1588"' in markdown
    assert "- **Time Sync Protocol:**" not in markdown


def test_disclosures_survive_the_round_trip(tmp_path):
    disclosures = [
        {
            "field": "default_credentials_present",
            "reason": "Factory password for first login",
            "mitigation": "Setup forces a change",
        },
        {"field": "secure_boot_enabled", "reason": "Hardware lacks it", "mitigation": None},
    ]
    _, markdown, data = _convert(tmp_path, {**_IDENTITY, "disclosures": disclosures})

    assert data["disclosures"] == disclosures
    assert "- **secure_boot_enabled:** Hardware lacks it |" in markdown

    # A label for a field and a "|" in the reason would read back differently
    odd = [{"field": "Default Credentials", "reason": "a | b", "mitigation": None}]
    _, markdown, data = _convert(tmp_path, {**_IDENTITY, "disclosures": odd})
    assert data["disclosures"] == [{"field": "Default Credentials", "reason": "a | b"}]
    assert "```json" in markdown


def test_profiles_at_the_top_level_are_converted(tmp_path):
    template = {**_IDENTITY, "compliance": {"security_contact": "psirt@acme.example.com"}}

    _, _, data = _convert(tmp_path, template)

    assert data["security_profiles"]["compliance"] == {"security_contact": "psirt@acme.example.com"}


def test_unknown_keys_are_named(tmp_path):
    template = {
        **_IDENTITY,
        "_metadata": {"note": "instructions"},
        "schema_version": "0.9",
        "security_profiles": {"network_policy": {"zone": "ot"}},
    }

    output, _, data = _convert(tmp_path, template)

    assert f"{_NOTICE} security_profiles.network_policy, schema_version" in output
    assert data == _IDENTITY


def test_removed_section_moves_into_compliance(tmp_path):
    template = {
        **_IDENTITY,
        "vulnerability_disclosure": {
            "contact_email": "psirt@acme.example.com",
            "policy_url": "https://acme.example.com/security.txt",
            "bug_bounty_url": "https://acme.example.com/bounty",
        },
        "security_profiles": {"compliance": {"assurance_level": "vendor_self_assessed"}},
    }

    output, _, data = _convert(tmp_path, template)

    assert data["security_profiles"]["compliance"] == {
        "security_contact": "psirt@acme.example.com",
        "vulnerability_disclosure_policy_url": "https://acme.example.com/security.txt",
        "assurance_level": "vendor_self_assessed",
    }
    assert "vulnerability_disclosure" not in data
    assert "removed vulnerability_disclosure section moved into Compliance" in output
    assert "left out these keys" in output
    assert "bug_bounty_url" in output


def test_removed_section_reports_conflicts_and_a_section_that_is_not_an_object(tmp_path):
    output, _, data = _convert(
        tmp_path,
        {
            **_IDENTITY,
            "vulnerability_disclosure": {"contact": "old@acme.example.com"},
            "security_profiles": {"compliance": {"security_contact": "psirt@acme.example.com"}},
        },
    )
    assert data["security_profiles"]["compliance"] == {"security_contact": "psirt@acme.example.com"}
    assert "different values for security_contact" in output

    output, _, _ = _convert(tmp_path, {**_IDENTITY, "vulnerability_disclosure": "see security.txt"})
    assert "left out the removed vulnerability_disclosure section" in output


_PROFILES = ("compliance", "connectivity", "security", "cloud", "network_infrastructure")


@pytest.mark.parametrize("value", [None, "n/a", ["sbom.json"]], ids=["null", "text", "list"])
def test_section_that_is_not_an_object_converts(tmp_path, value):
    """Each of these sections used to crash tf-convert with AttributeError."""
    template = {
        "product_identity": value,
        "vendor_governance": value,
        "security_profiles": {
            **dict.fromkeys(_PROFILES, value),
            "observability": {"supports_remote_logging": True},
            "lifecycle": {"update_mechanism": "signed_ota"},
        },
    }

    output, _, data = _convert(tmp_path, template)

    profiles = data["security_profiles"]
    assert not set(_PROFILES) & set(profiles)
    assert profiles["observability"] == {"supports_remote_logging": True}
    assert profiles["lifecycle"] == {"update_mechanism": "signed_ota"}
    if value is None:
        assert "left out" not in output
    else:
        assert (
            f"{_NOTICE} product_identity, vendor_governance, security_profiles.connectivity, "
            "security_profiles.security, security_profiles.cloud, security_profiles.compliance, "
            "security_profiles.network_infrastructure"
        ) in output


@pytest.mark.parametrize("rows", ["see the MUD file", [{"port_range": "443"}, "SSH"]])
def test_table_that_is_not_a_list_of_rows_converts(tmp_path, rows):
    """A text table used to crash tf-convert; a text row is left out with the rest kept."""
    tables = ("wireless_capabilities", "industrial_protocols", "network_requirements")
    template = {**_IDENTITY, "security_profiles": {"connectivity": dict.fromkeys(tables, rows)}}

    output, markdown, data = _convert(tmp_path, template)

    if isinstance(rows, str):
        assert (
            f"{_NOTICE} security_profiles.connectivity.wireless_capabilities, "
            "security_profiles.connectivity.industrial_protocols, "
            "security_profiles.connectivity.network_requirements"
        ) in output
        assert "connectivity" not in data.get("security_profiles", {})
    else:
        assert "network_requirements (rows that are not objects)" in output
        assert data["security_profiles"]["connectivity"]["network_requirements"] == rows[:1]
    assert "SSH" not in markdown


def test_profiles_section_that_is_not_an_object_is_noted(tmp_path):
    output, _, _ = _convert(tmp_path, {**_IDENTITY, "security_profiles": "n/a"})
    assert f"{_NOTICE} security_profiles" in output


@pytest.mark.parametrize("template", [[_IDENTITY], None, "Acme"])
def test_json_that_is_not_an_object_is_rejected(tmp_path, template):
    source = tmp_path / "template.json"
    source.write_text(json.dumps(template), encoding="utf-8")

    result = CliRunner().invoke(main, [str(source)])

    assert result.exit_code == 1
    assert result.exception is None or isinstance(result.exception, SystemExit)
    assert "the top level is not an object" in " ".join(result.output.split())


def test_invalid_json_is_rejected(tmp_path):
    source = tmp_path / "template.json"
    source.write_text("{not json", encoding="utf-8")

    result = CliRunner().invoke(main, [str(source)])

    assert result.exit_code == 1
    assert "Invalid JSON in" in " ".join(result.output.split())


def test_markdown_converts_to_json(tmp_path):
    source = ROOT / "examples/templates/ot-siemens-s7-1500-plc-intent-only.md"
    target = tmp_path / "out.json"

    result = CliRunner().invoke(main, [str(source), "-o", str(target)])

    assert result.exit_code == 0, result.output
    assert json.loads(target.read_text(encoding="utf-8")) == parse_markdown_template(source)
    assert "fields parsed" in result.output


def test_markdown_without_sections_is_rejected(tmp_path):
    source = tmp_path / "notes.md"
    source.write_text("Just some notes\n", encoding="utf-8")

    result = CliRunner().invoke(main, [str(source)])

    assert result.exit_code == 1
    assert "Failed to parse Markdown template" in " ".join(result.output.split())
    assert not (tmp_path / "notes.json").exists()


def test_unknown_extension_is_rejected(tmp_path):
    source = tmp_path / "template.yaml"
    source.write_text("vendor: Acme\n", encoding="utf-8")

    result = CliRunner().invoke(main, [str(source)])

    assert result.exit_code == 1
    assert "Unknown file extension: .yaml" in result.output
