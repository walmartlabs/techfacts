# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Markdown template parser for TechFacts vendor templates.

Parses a structured Markdown document into a dict that matches the JSON
template schema. Vendors write Markdown (readable, commentable, GitHub-
renderable), and the CLI converts it to the internal JSON representation
before passing it to ``tf-generate``.

Supported Markdown constructs:
- ``## Section`` headers map to top-level JSON keys
- ``- **Key:** Value`` list items map to flat key-value pairs
- ``| col | col |`` pipe tables map to arrays of objects
- Fenced code blocks (```json) for backward compatibility with legacy templates
- Lines starting with ``>`` are treated as comments/instructions (ignored)

The parser is intentionally lenient: extra whitespace, missing pipes at
line edges, and inconsistent header casing are tolerated.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from techfacts.cli.legacy_template import disclosure_fields
from techfacts.exceptions import TemplateError
from techfacts.validation.file_loaders import is_unfilled, split_answers

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Section name mapping: Markdown heading -> JSON key path
# ---------------------------------------------------------------------------
_SECTION_MAP: dict[str, str] = {
    # Top-level sections
    "product identity": "product_identity",
    "governance": "vendor_governance",
    "vendor governance": "vendor_governance",
    # Disclosure fields belong to the compliance profile; both headings fill it
    "vulnerability disclosure": "security_profiles.compliance",
    # Connectivity profile and sub-sections
    "connectivity": "security_profiles.connectivity",
    "network rules": "security_profiles.connectivity.network_requirements",
    "network requirements": "security_profiles.connectivity.network_requirements",
    "wireless capabilities": "security_profiles.connectivity.wireless_capabilities",
    "industrial protocols": "security_profiles.connectivity.industrial_protocols",
    # Security profile and sub-sections
    "security": "security_profiles.security",
    "security settings": "security_profiles.security",
    "authentication methods": "security_profiles.security.authentication_methods",
    "certificate policies": "security_profiles.security.certificate_policies",
    "encryption capabilities": "security_profiles.security.encryption_capabilities",
    "kernel hardening": "security_profiles.security.kernel_hardening_flags",
    "kernel hardening flags": "security_profiles.security.kernel_hardening_flags",
    # Physical profile and sub-sections
    "physical": "security_profiles.physical",
    "power requirements": "security_profiles.physical.power_requirements",
    "environmental specs": "security_profiles.physical.environmental_specs",
    "environmental specifications": "security_profiles.physical.environmental_specs",
    "regulatory certifications": "security_profiles.physical.regulatory_certifications",
    # Observability profile and sub-sections
    "observability": "security_profiles.observability",
    "log destinations": "security_profiles.observability.log_destinations",
    "management interfaces": "security_profiles.observability.management_interfaces",
    # Other profiles
    "lifecycle": "security_profiles.lifecycle",
    "cloud": "security_profiles.cloud",
    "ai transparency": "security_profiles.ai_transparency",
    "ai/ml transparency": "security_profiles.ai_transparency",
    "compliance": "security_profiles.compliance",
    # Network infrastructure and sub-sections
    "network infrastructure": "security_profiles.network_infrastructure",
    "dhcp options": "security_profiles.network_infrastructure.dhcp_options",
    "dns requirements": "security_profiles.network_infrastructure.dns_requirements",
    "qos requirements": "security_profiles.network_infrastructure.qos_requirements",
    # Standalone BOM references section
    "bom references": "security_profiles.lifecycle.bom_references",
    # Disclosures section
    "disclosures": "disclosures",
}

# Column name normalization for table headers
_COLUMN_ALIASES: dict[str, str] = {
    # Network rules table
    "dir": "direction",
    "proto": "protocol",
    "endpoint": "remote_endpoint",
    "remote endpoint": "remote_endpoint",
    "to": "remote_endpoint",
    "from": "remote_endpoint",
    "port": "port_range",
    "port range": "port_range",
    "enc": "encryption_method",
    "encryption": "encryption_method",
    "type": "behavior_type",
    "auth": "authentication_method",
    "authentication": "authentication_method",
    "classification": "data_classification",
    "data class": "data_classification",
    "critical": "business_critical",
    "freq": "frequency",
    "max conn": "max_connections",
    "max connections": "max_connections",
    "bandwidth": "bandwidth_requirement",
    "fallback": "fallback_behavior",
    # Wireless capabilities table
    "tech": "technology",
    "security modes": "security_modes",
    "bands": "frequency_bands",
    "regulatory domain": "regulatory_domain",
    # Industrial protocols table
    "security": "security_enabled",
    "auth required": "authentication_required",
    "role": "role",
    "notes": "notes",
    "enabled": "enabled",
    # Certificate policies table
    "use case": "use_case",
    "validation mode": "validation_mode",
    "rotation days": "rotation_policy_days",
    "key algorithm": "key_algorithm",
    "key algo": "key_algorithm",
    "signature algorithm": "signature_algorithm",
    "sig algo": "signature_algorithm",
    # Log destinations table
    "destination": "destination_type",
    "destination type": "destination_type",
    "log format": "log_format",
    "log sources": "log_sources",
    "tamper proof": "tamper_proof",
    "retention days": "retention_days",
    "tls required": "tls_required",
    # Power requirements table
    "input type": "input_type",
    "voltage range": "voltage_range",
    "max power (w)": "max_power_watts",
    "typical power (w)": "typical_power_watts",
    "poe standard": "poe_standard",
    "poe watts": "poe_watts_required",
    # Regulatory certifications table
    "certification type": "certification_type",
    "cert type": "certification_type",
    "certification id": "certification_id",
    "cert id": "certification_id",
    "region": "region",
    "compliant": "compliant",
    # Authentication methods table
    "external service": "requires_external_service",
    "external ports": "external_service_ports",
    "mfa compatible": "mfa_compatible",
    "default enabled": "default_enabled",
    "config example": "configuration_example",
    # Encryption capabilities table
    "key storage": "key_storage_method",
    "key rotation": "key_rotation_supported",
    "fips 140": "fips_140_validated",
    "key generation": "key_generation_method",
    "key destruction": "key_destruction_method",
    "byok": "byok_supported",
    # Management interfaces table
    "interface": "interface_type",
    "listen port": "port",
    "requires auth": "requires_authentication",
    "rbac": "supports_rbac",
    "api docs": "api_documentation_url",
    "data models": "data_models",
    # Shared columns
    "required": "required",
    "version": "version",
}

# Labels whose key is not the label in snake_case. Other labels become
# snake_case keys.
_KEY_MAP: dict[str, str] = {
    # Product identity
    "vendor": "vendor",
    "product name": "product_name",
    "product": "product_name",
    "version": "version",
    "cpe": "cpe",
    "swid": "swid",
    # Governance
    "certifications": "certifications",
    "privacy policy": "privacy_policy",
    "sdlc attestation": "sdlc_attestation",
    "background checks": "background_checks",
    "sdlc practices": "sdlc_practices",
    # Vulnerability disclosure (compliance profile). The short labels are
    # the ones the separate Vulnerability Disclosure section used.
    "security contact": "security_contact",
    "contact email": "security_contact",
    "policy url": "vulnerability_disclosure_policy_url",
    "disclosure policy": "vulnerability_disclosure_policy_url",
    "vdp url": "vulnerability_disclosure_policy_url",
    "pgp key": "pgp_key_id",
    "pgp key id": "pgp_key_id",
    "iso 29147": "iso_29147_compliant",
    "cve publication process": "cve_publication_process",
    "coordinated disclosure window (days)": "coordinated_disclosure_window_days",
    # Connectivity
    "network required": "network_required",
    "allows unrestricted outbound": "allows_unrestricted_outbound",
    "ipv6 supported": "ipv6_supported",
    "vpn required": "vpn_required",
    "remote access methods": "remote_access_methods",
    "network segmentation required": "network_segmentation_required",
    "multicast required": "multicast_required",
    "multicast purpose": "multicast_purpose",
    "nat compatible": "nat_compatible",
    "firewall zone recommendation": "firewall_zone_recommendation",
    # Security (basic)
    "authentication required": "authentication_required",
    "default credentials": "default_credentials_present",
    "default credentials details": "default_credentials_details",
    "session timeout": "session_timeout_minutes",
    "session timeout (min)": "session_timeout_minutes",
    "tls enforced": "tls_enforced",
    "tls versions": "tls_versions",
    "firewall enabled": "firewall_enabled",
    "secure boot": "secure_boot_enabled",
    # Security (extended)
    "mfa supported": "mfa_supported",
    "mfa enforced by default": "mfa_enforced_by_default",
    "sso supported": "sso_supported",
    "rbac supported": "rbac_supported",
    "verified boot": "verified_boot_enabled",
    "debug interfaces disabled": "debug_interfaces_disabled",
    "security modules": "security_modules",
    "secure erase supported": "secure_erase_supported",
    "encrypted backups": "encrypted_backups",
    "fips 140 compliance": "fips_140_compliance",
    "identity provisioning": "identity_provisioning_method",
    "identity deprovisioning": "identity_deprovisioning_supported",
    "access review frequency": "access_review_frequency",
    "privileged access management": "privileged_access_management",
    "service account supported": "service_account_supported",
    "waf enabled": "waf_enabled",
    "ddos protection": "ddos_protection",
    "data masking supported": "data_masking_supported",
    "third party security tools": "third_party_security_tools",
    # Physical
    "tpm": "has_tpm",
    "has tpm": "has_tpm",
    "tamper detection": "has_tamper_detection",
    "has tamper detection": "has_tamper_detection",
    "tamper response actions": "tamper_response_actions",
    "tamper evident packaging": "tamper_evident_packaging",
    "requires physical key": "requires_physical_key",
    "has hardware root of trust": "has_hardware_root_of_trust",
    "secure enclave technology": "secure_enclave_technology",
    "supports sleep mode": "supports_sleep_mode",
    "sleep power (mw)": "sleep_power_consumption_mw",
    "supports wake on lan": "supports_wake_on_lan",
    "form factor": "form_factor",
    "deployment environment": "deployment_environment",
    "intended deployment regions": "intended_deployment_regions",
    "hazardous location rated": "hazardous_location_rated",
    "hardware certifications": "hardware_certifications",
    "hazloc classification": "hazloc_classification",
    "meets cra": "meets_cyber_resilience_act",
    "has hsm": "has_hsm",
    "fips 140 level": "fips_140_level",
    # Physical / Environmental
    "operating temp min (c)": "operating_temp_min_celsius",
    "operating temp max (c)": "operating_temp_max_celsius",
    "humidity min (%)": "operating_humidity_min_percent",
    "humidity max (%)": "operating_humidity_max_percent",
    "ip rating": "ip_rating",
    "shock rating (g)": "shock_rating_g",
    "vibration rating": "vibration_rating",
    # Observability
    "remote logging": "supports_remote_logging",
    "supports remote logging": "supports_remote_logging",
    "time sync protocol": "protocol",
    "time source": "external_time_source",
    "required for operation": "required_for_operation",
    "log retention": "log_retention_policy",
    "log retention policy": "log_retention_policy",
    "default management disabled": "default_management_disabled",
    "supports automation": "supports_automation",
    "read only monitoring mode": "read_only_monitoring_mode",
    "time zone configurable": "time_zone_configurable",
    "clock drift tolerance (ppm)": "clock_drift_tolerance_ppm",
    "health check endpoint": "health_check_endpoint",
    "metrics export formats": "metrics_export_formats",
    "supports distributed tracing": "supports_distributed_tracing",
    "alerting mechanisms": "alerting_mechanisms",
    # Lifecycle
    "update mechanism": "update_mechanism",
    "rollback supported": "rollback_supported",
    "eol date": "eol_date",
    "end of life": "eol_date",
    "update frequency": "update_frequency",
    "patch frequency": "update_frequency",
    # Cloud
    "backup supported": "backup_supported",
    "backup frequency": "backup_frequency",
    "backup encrypted": "backup_encrypted",
    "backup storage": "backup_storage_location",
    "rto (hours)": "rto_hours",
    "rpo (hours)": "rpo_hours",
    "dr plan url": "dr_plan_url",
    "cloud required": "requires_cloud_connectivity",
    "requires cloud": "requires_cloud_connectivity",
    "cloud provider": "cloud_providers",
    "cloud providers": "cloud_providers",
    "data residency": "data_residency_regions",
    "offline operation": "offline_graceful_degradation",
    # AI Transparency
    "contains ai/ml": "contains_ai_ml",
    "model purpose": "model_purpose",
    "model card": "model_card_ref",
    "model card url": "model_card_ref",
    "training data source": "training_data_source",
    "privacy preserving": "privacy_preserving",
    "bias testing performed": "bias_testing_performed",
    "adversarial robustness tested": "adversarial_robustness_tested",
    "model update mechanism": "model_update_mechanism",
    # Compliance
    "security standards": "security_standards_compliance",
    "assurance level": "assurance_level",
    "incident notification sla (hours)": "incident_notification_hours",
    "critical patch sla (hours)": "patch_sla_critical_hours",
    "high patch sla (hours)": "patch_sla_high_hours",
    "third party attestations": "third_party_attestations",
    # Network infrastructure
    "ip assignment": "ip_assignment_method",
    "ip protocol": "ip_protocol_support",
    "mtu": "mtu_requirement",
    "multicast": "multicast_requirement",
    "vlan capable": "vlan_capable",
    "native vlan id": "native_vlan_id",
    "nat compatibility": "nat_compatibility",
    "dhcp client identifier": "dhcp_client_identifier",
    "infrastructure notes": "infrastructure_notes",
    "option 42 ntp": "option_42_ntp_servers",
    "option 6 dns": "option_6_dns_servers",
    "option 66 tftp": "option_66_tftp_server",
    "option 67 bootfile": "option_67_bootfile_name",
    "dns servers": "custom_dns_servers",
    "requires dns": "requires_dns",
    "requires reverse dns": "requires_reverse_dns",
    "dnssec required": "dnssec_required",
    "dns search domains": "dns_search_domains",
    "dscp marking required": "dscp_marking_required",
    "latency sensitive": "latency_sensitive",
    "jitter tolerance (ms)": "jitter_tolerance_ms",
    # BOM types
    "802.1x": "supports_802_1x",
    "supports 802.1x": "supports_802_1x",
    "macsec": "supports_macsec",
    "supports macsec": "supports_macsec",
    "ipsec": "supports_ipsec",
    "supports ipsec": "supports_ipsec",
    "sbom": "sbom",
    "cbom": "cbom",
    "hbom": "hbom",
    "mbom": "mbom",
    "obom": "obom",
    "saasbom": "saasbom",
    "vex": "vex",
}

# A "- " or "* " list item: a key-value line
_LIST_ITEM = re.compile(r"^\s*[-*]\s")

# The BOM types a bom_references entry can name, with the names messages use
_BOM_LABELS = {
    "sbom": "SBOM",
    "cbom": "CBOM",
    "hbom": "HBOM",
    "mbom": "MBOM",
    "obom": "OBOM",
    "saasbom": "SaaSBOM",
    "vex": "VEX",
}

# The sections whose key-value lines name BOM files
_BOM_REFERENCE_PATHS = frozenset(
    {"security_profiles.lifecycle", "security_profiles.lifecycle.bom_references"}
)

# Values that should be parsed as booleans
_BOOL_TRUE = {"yes", "true", "enabled", "supported", "required"}
_BOOL_FALSE = {"no", "false", "disabled", "not supported", "none"}

# Values that should remain as strings (not coerced to int)
_STRING_FIELDS = {
    # Product identity
    "port_range",
    "version",
    "cpe",
    "swid",
    "vendor",
    "product_name",
    # Network rules
    "remote_endpoint",
    "purpose",
    "notes",
    "direction",
    "protocol",
    "encryption_method",
    "authentication_method",
    "data_classification",
    "bandwidth_requirement",
    "fallback_behavior",
    "behavior_type",
    "frequency",
    "technology",
    "path",
    "format",
    # Connectivity
    "ip_assignment_method",
    "ip_protocol_support",
    "multicast_requirement",
    "multicast_purpose",
    "firewall_zone_recommendation",
    "nat_compatibility",
    # Governance and vulnerability disclosure
    "privacy_policy",
    "security_contact",
    "pgp_key_id",
    "cve_publication_process",
    "incident_response_plan_url",
    # Security
    "default_credentials_details",
    "fips_140_compliance",
    "identity_provisioning_method",
    "access_review_frequency",
    "secure_enclave_technology",
    # Physical
    "form_factor",
    "hazloc_classification",
    "fips_140_level",
    "ip_rating",
    "vibration_rating",
    "voltage_range",
    "poe_standard",
    # Observability
    "external_time_source",
    "log_retention_policy",
    "health_check_endpoint",
    # Lifecycle
    "eol_date",
    "update_frequency",
    # Cloud
    "backup_frequency",
    "backup_storage_location",
    "dr_plan_url",
    # AI
    "model_purpose",
    "model_card_ref",
    "training_data_source",
    "model_update_mechanism",
    # Compliance
    "assurance_level",
    "vulnerability_disclosure_policy_url",
    # Network infrastructure
    "dhcp_client_identifier",
    "infrastructure_notes",
    "option_15_domain_name",
    "option_66_tftp_server",
    "option_67_bootfile_name",
    # Certificate policies
    "use_case",
    "validation_mode",
    "key_algorithm",
    "signature_algorithm",
    # Log destinations
    "destination_type",
    "log_format",
    # Power requirements
    "input_type",
    # Regulatory certifications
    "certification_type",
    "certification_id",
    "region",
    # Authentication methods
    "method",
    "configuration_example",
    # Encryption capabilities
    "encryption_type",
    "algorithm",
    "key_storage_method",
    "key_generation_method",
    "key_destruction_method",
    # Management interfaces
    "interface_type",
    "api_documentation_url",
}


def parse_markdown_template(filepath: str | Path) -> dict[str, Any]:
    """Parse a Markdown vendor template into a dict matching JSON schema.

    Args:
        filepath: Path to the ``.md`` file.

    Returns:
        Dictionary compatible with the TechFacts JSON template schema,
        ready to be passed to ``tf-generate`` or serialized as JSON.

    Raises:
        FileNotFoundError: If the file does not exist.
        ValueError: If the file contains no parseable sections.
    """
    path = Path(filepath)
    text = path.read_text(encoding="utf-8")
    return parse_markdown_string(text)


def parse_markdown_string(text: str) -> dict[str, Any]:
    """Parse a Markdown template string into a dict.

    This is the core parsing function. It processes the document
    line-by-line, tracking the current section and accumulating
    key-value pairs and table rows.
    """
    result: dict[str, Any] = {}
    current_section: str | None = None
    current_heading = ""
    current_json_path: str | None = None
    table_headers: list[str] | None = None
    table_rows: list[dict[str, Any]] = []
    in_code_block = False
    in_json_code_block = False
    code_block_lines: list[str] = []
    code_block_start_line: int = 0
    kv_pairs: dict[str, Any] = {}
    disclosures: list[dict[str, str | None]] = []
    # Each BOM file a key-value line names, by type, with its section heading
    bom_lines: dict[str, tuple[str, str]] = {}

    lines = text.split("\n")

    for i, raw_line in enumerate(lines):
        line = raw_line.rstrip()

        # Track fenced code blocks (only parse ```json blocks)
        if line.strip().startswith("```"):
            fence = line.strip().lower()
            if in_code_block:
                in_code_block = False
                if in_json_code_block:
                    code_text = "\n".join(code_block_lines)
                    try:
                        parsed = json.loads(code_text)
                        if current_json_path == "security_profiles.compliance" and not isinstance(
                            parsed, dict
                        ):
                            # A list here would replace the whole compliance profile,
                            # including fields from the other heading that maps to it
                            logger.warning(
                                "JSON code block in '%s' (line %d) is not an object of "
                                "compliance fields. Data from this block was skipped.",
                                current_section,
                                code_block_start_line + 1,
                            )
                        elif current_json_path:
                            if current_section == "vulnerability disclosure":
                                # Blocks under this heading may use the removed section's keys
                                parsed, ignored = disclosure_fields(parsed)
                                if ignored:
                                    logger.warning(
                                        "JSON code block in '%s' (line %d): the parser skipped "
                                        "%s, which match no compliance field.",
                                        current_section,
                                        code_block_start_line + 1,
                                        ", ".join(ignored),
                                    )
                            _store_json_block(result, current_json_path, parsed)
                    except json.JSONDecodeError as exc:
                        section_label = current_section or "unknown"
                        logger.warning(
                            "JSON code block in '%s' (line %d) failed to parse: %s. "
                            "Data from this block was skipped.",
                            section_label,
                            code_block_start_line + 1,
                            exc,
                        )
                code_block_lines = []
                in_json_code_block = False
            else:
                in_code_block = True
                in_json_code_block = fence.startswith("```json")
                code_block_lines = []
                code_block_start_line = i
            continue

        if in_code_block:
            code_block_lines.append(line)
            continue

        # Skip blockquotes (instructions/comments)
        if line.strip().startswith(">"):
            continue

        # Skip horizontal rules
        if re.match(r"^-{3,}$", line.strip()):
            continue

        # Detect section headers (## Level 2 or ### Level 3)
        header_match = re.match(r"^#{2,3}\s+(.+)$", line)
        if header_match:
            # Flush previous section. Its table rows replace its key-value
            # lines, and neither carries into the next section.
            if current_json_path and table_rows:
                _set_nested(result, current_json_path, table_rows)
            elif current_json_path and kv_pairs:
                _merge_kv_into_result(result, current_json_path, kv_pairs)
            table_rows = []
            kv_pairs = {}

            current_heading = _section_heading(header_match.group(1))
            heading_lower = current_heading.lower()
            current_section = heading_lower
            current_json_path = _SECTION_MAP.get(heading_lower)
            table_headers = None
            continue

        # A list item is a key-value line, never a table row, even when its
        # value holds a "|"
        list_item = _LIST_ITEM.match(line) is not None

        # Detect table header row (skip for disclosures section which uses | as separator)
        if (
            "|" in line
            and not list_item
            and table_headers is None
            and current_json_path
            and current_json_path != "disclosures"
        ):
            cells = _parse_table_row(line)
            if cells and not all(c.strip("-: ") == "" for c in cells):
                # This looks like a header row (not a separator)
                table_headers = [_normalize_column(c) for c in cells]
                continue

        # Detect table separator row (|---|---|)
        if table_headers and re.match(r"^\s*\|[\s\-:|]+\|\s*$", line):
            continue

        # Detect table data row
        if table_headers and "|" in line and not list_item:
            cells = _parse_table_row(line)
            if cells and len(cells) >= 2:
                row = _build_row(table_headers, cells)
                if row:
                    table_rows.append(row)
            continue

        # Detect key-value list items: - **Key:** Value
        kv_match = re.match(r"^\s*[-*]\s+\*\*(.+?)\*\*:?\s*(.*)$", line)
        if kv_match and current_json_path:
            # Intercept disclosure lines before normal KV processing
            if current_json_path == "disclosures":
                raw_field = kv_match.group(1).strip().rstrip(":")
                field = re.sub(r"[\s-]+", "_", raw_field.strip().lower())
                raw_value = kv_match.group(2).strip()
                if "|" in raw_value:
                    parts = raw_value.split("|", 1)
                    reason = parts[0].strip() or None
                    mitigation = parts[1].strip() or None
                else:
                    reason = raw_value or None
                    mitigation = None
                disclosures.append({"field": field, "reason": reason, "mitigation": mitigation})
                continue
            key = _normalize_key(kv_match.group(1).strip().rstrip(":"))
            value = kv_match.group(2).strip()
            if value:
                coerced = _coerce_value(key, value)
                if coerced is not None:
                    _refuse_second_bom_file(
                        bom_lines, current_json_path, current_heading, key, coerced
                    )
                    kv_pairs[key] = coerced
            continue

        # Detect simple key-value: - Key: Value (without bold)
        simple_kv = re.match(r"^\s*[-*]\s+([^*:]+):\s*(.+)$", line)
        if simple_kv and current_json_path:
            key = _normalize_key(simple_kv.group(1).strip())
            value = simple_kv.group(2).strip()
            if value:
                coerced = _coerce_value(key, value)
                if coerced is not None:
                    _refuse_second_bom_file(
                        bom_lines, current_json_path, current_heading, key, coerced
                    )
                    kv_pairs[key] = coerced
            continue

    # Flush final section
    if current_json_path and table_rows:
        _set_nested(result, current_json_path, table_rows)
    elif current_json_path and kv_pairs:
        _merge_kv_into_result(result, current_json_path, kv_pairs)

    if disclosures:
        result["disclosures"] = disclosures

    if not result:
        raise ValueError("No parseable sections found in Markdown template")

    return result


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _section_heading(text: str) -> str:
    """The section name in a heading's text.

    Drops trailing emoji and a trailing note such as "(if applicable)",
    so "Cloud (if applicable)" names the Cloud section.
    """
    heading = re.sub(r"\s*[🔌🔒📡🔧☁️🤖📋🏭⚡🔍]*$", "", text.strip())
    return re.sub(r"\s*\([^)]*\)\s*$", "", heading)


def _refuse_second_bom_file(
    bom_lines: dict[str, tuple[str, str]],
    json_path: str | None,
    heading: str,
    key: str,
    value: Any,
) -> None:
    """Raise TemplateError when a line names a second file of one BOM type.

    An artifact's bom_references names one file of each BOM type, and the
    Lifecycle and BOM References sections both fill it. The parser used to
    keep the last line, so the artifact named one file and the run never
    read the other. bom_lines holds the file each earlier line named, by
    type, with its heading. A line that repeats a path is no conflict.
    """
    label = _BOM_LABELS.get(key)
    if json_path not in _BOM_REFERENCE_PATHS or label is None or not isinstance(value, str):
        return
    first, first_heading = bom_lines.setdefault(key, (value, heading))
    if first == value:
        return
    if first_heading.lower() == heading.lower():
        where = f"The {heading} section names"
    else:
        where = f"The {first_heading} and {heading} sections name"
    raise TemplateError(
        f"{where} two {label} files ({first}, {value}). An artifact reads one file of "
        "each BOM type: keep one line, or generate a separate artifact for each file."
    )


def _parse_table_row(line: str) -> list[str]:
    """Split a pipe-delimited table row into cell values."""
    # Strip leading/trailing pipes and split
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def _normalize_column(raw: str) -> str:
    """Normalize a table column header to a JSON field name."""
    clean = raw.strip().lower()
    if clean in _COLUMN_ALIASES:
        return _COLUMN_ALIASES[clean]
    # Convert spaces/hyphens to underscores
    return re.sub(r"[\s-]+", "_", clean)


def _normalize_key(raw: str) -> str:
    """Normalize a key-value key to snake_case."""
    clean = raw.strip().lower()
    if clean in _KEY_MAP:
        return _KEY_MAP[clean]
    return re.sub(r"[\s-]+", "_", clean)


def _coerce_value(key: str, raw: str) -> Any:
    """Coerce a string value to the appropriate Python type."""
    if not raw or raw.lower() in ("n/a", "-", "—"):
        return None

    # "TODO: Your company name" and "TBD" mark an unanswered field. The text
    # after TODO is a hint from the template, never the vendor's answer.
    raw = raw.strip()
    if is_unfilled(raw):
        return None

    low = raw.lower().strip()

    # String fields bypass boolean/numeric coercion (e.g., "none" stays
    # the string "none" for encryption_method, not boolean False).
    if key in _STRING_FIELDS:
        return raw

    # Boolean detection
    if low in _BOOL_TRUE:
        return True
    if low in _BOOL_FALSE:
        return False

    # Comma-separated lists
    _LIST_FIELDS = {
        "certifications",
        "tls_versions",
        "security_modes",
        "frequency_bands",
        # Governance
        "sdlc_practices",
        # Connectivity
        "remote_access_methods",
        # Security
        "security_modules",
        "third_party_security_tools",
        # Physical
        "tamper_response_actions",
        "deployment_environment",
        "hardware_certifications",
        "intended_deployment_regions",
        # Observability
        "metrics_export_formats",
        "alerting_mechanisms",
        "log_sources",
        # Cloud
        "cloud_providers",
        "data_residency_regions",
        # Compliance
        "security_standards_compliance",
        "regulatory_certifications",
        "third_party_attestations",
        # Network infrastructure
        "dns_search_domains",
        "custom_dns_servers",
        "option_42_ntp_servers",
        "option_6_dns_servers",
        # Authentication methods
        "external_service_ports",
        # Management interfaces
        "data_models",
    }
    # Fields whose list items should be coerced to int
    _INT_LIST_FIELDS = {"external_service_ports"}
    if key in _LIST_FIELDS:
        # Items such as "TBD" hold no answer; a list of them is no answer
        clean = split_answers(raw)
        if not clean:
            return None
        if key in _INT_LIST_FIELDS:
            result_list: list[Any] = []
            for item in clean:
                try:
                    result_list.append(int(item))
                except ValueError:
                    result_list.append(item)
            return result_list
        return clean

    # Integer fields
    _INT_FIELDS = {
        "session_timeout_minutes",
        "max_connections",
        "mtu_requirement",
        "coordinated_disclosure_window_days",
        "native_vlan_id",
        "rto_hours",
        "rpo_hours",
        "incident_notification_hours",
        "patch_sla_critical_hours",
        "patch_sla_high_hours",
        "dscp_marking_required",
        "jitter_tolerance_ms",
        "rotation_policy_days",
        "retention_days",
        "public_key_size",
        # Management interfaces
        "port",
    }
    if key in _INT_FIELDS:
        try:
            return int(raw)
        except ValueError:
            return raw

    # String fields stay as strings
    if key in _STRING_FIELDS:
        return raw

    # Try int, then float, then keep as string
    try:
        return int(raw)
    except ValueError:
        try:
            return float(raw)
        except ValueError:
            return raw


def _build_row(headers: list[str], cells: list[str]) -> dict[str, Any] | None:
    """Build a dict from table headers and cell values."""
    row: dict[str, Any] = {}
    for j, header in enumerate(headers):
        if j < len(cells):
            val = cells[j].strip()
            if val and val != "-" and val != "—":
                coerced = _coerce_value(header, val)
                if coerced is not None:
                    row[header] = coerced
    return row if row else None


def _set_nested(d: dict, dotted_path: str, value: Any) -> None:
    """Set a value at a dotted path (e.g., 'security_profiles.connectivity.network_requirements')."""
    keys = dotted_path.split(".")
    current = d
    for key in keys[:-1]:
        if key not in current or not isinstance(current[key], dict):
            current[key] = {}
        current = current[key]
    current[keys[-1]] = value


def _get_nested(d: dict, dotted_path: str) -> Any:
    """Return the value at a dotted path, or None when any part is missing."""
    current: Any = d
    for key in dotted_path.split("."):
        current = current.get(key) if isinstance(current, dict) else None
    return current


def _store_json_block(result: dict, json_path: str, value: Any) -> None:
    """Store a parsed JSON code block at the given path.

    An object joins any object already at the path, as key-value lists do,
    so a block under one of two headings that map to the same profile keeps
    the other heading's fields.
    """
    existing = _get_nested(result, json_path)
    if isinstance(value, dict) and isinstance(existing, dict):
        existing.update(value)
    else:
        _set_nested(result, json_path, value)


def _merge_kv_into_result(result: dict, json_path: str, kv_pairs: dict[str, Any]) -> None:
    """Merge key-value pairs into the result dict at the given path.

    Handles special cases:
    - Observability time_sync_config is nested
    - BOM references are nested dicts holding the path. The parser records
      no format: a path does not say whether the file is CycloneDX, SPDX or
      CSAF.

    The pairs join any dict already at the path, so two headings that map
    to one profile (Vulnerability Disclosure and Compliance), or a section's
    JSON block and its key-value list, keep each other's fields.
    """
    # Special handling for observability (has nested time_sync_config)
    if json_path == "security_profiles.observability":
        obs: dict[str, Any] = {}
        time_sync: dict[str, Any] = {}
        for k, v in kv_pairs.items():
            if k in ("protocol", "external_time_source", "required_for_operation"):
                time_sync[k] = v
            else:
                obs[k] = v
        if time_sync:
            obs["time_sync_config"] = time_sync
        _merge_at(result, json_path, obs)
        return

    # Special handling for BOM references. The entries join those the
    # Lifecycle section names, whichever section comes first.
    if json_path == "security_profiles.lifecycle.bom_references":
        bom_refs: dict[str, Any] = {}
        for k, v in kv_pairs.items():
            if isinstance(v, str) and ("/" in v or "." in v):
                # Looks like a path
                bom_refs[k] = {"path": v}
        _merge_at(result, json_path, bom_refs or kv_pairs)
        return

    # Special handling for lifecycle (may contain bom_references)
    if json_path == "security_profiles.lifecycle":
        lifecycle: dict[str, Any] = {}
        bom_refs_kv: dict[str, str] = {}
        for k, v in kv_pairs.items():
            if k in _BOM_LABELS and isinstance(v, str):
                bom_refs_kv[k] = v
            else:
                lifecycle[k] = v
        _merge_at(result, json_path, lifecycle)
        if bom_refs_kv:
            _merge_at(
                result,
                f"{json_path}.bom_references",
                {bt: {"path": p} for bt, p in bom_refs_kv.items()},
            )
        return

    _merge_at(result, json_path, kv_pairs)


def _merge_at(result: dict, json_path: str, fields: dict[str, Any]) -> None:
    """Add fields to the dict already at the path, if any.

    A JSON block in the same section stores its object before the section's
    key-value pairs, so the pairs must join that object, not replace it.
    """
    existing = _get_nested(result, json_path)
    if isinstance(existing, dict):
        existing.update(fields)
    else:
        _set_nested(result, json_path, fields)


def validate_markdown_template(text: str) -> list[str]:
    """Scan a Markdown template for common problems.

    Returns a list of human-readable warning strings. An empty list
    means no issues were detected.

    Checks performed:
    - Required fields left blank (no value after the colon)
    - Fields still containing TODO placeholder text
    - Sections with headings but no data
    - JSON code blocks that fail to parse
    - TODO placeholders inside JSON code blocks
    """
    warnings: list[str] = []
    current_section: str | None = None
    section_has_data = False
    in_code_block = False
    code_block_lines: list[str] = []
    code_block_start: int = 0

    # Fields that must have a value for a valid artifact
    _REQUIRED_FIELDS = {
        "vendor",
        "product name",
        "version",
    }

    for i, raw_line in enumerate(text.split("\n")):
        line = raw_line.rstrip()

        if line.strip().startswith("```"):
            if in_code_block:
                in_code_block = False
                code_text = "\n".join(code_block_lines)
                code_block_lines = []
                try:
                    json.loads(code_text)
                    section_has_data = True
                except json.JSONDecodeError as exc:
                    warnings.append(
                        f"Line {code_block_start + 1}: JSON block in "
                        f"'{current_section or 'unknown'}' is invalid: {exc}"
                    )
            else:
                in_code_block = True
                code_block_lines = []
                code_block_start = i
            continue

        if in_code_block:
            code_block_lines.append(line)
            if "TODO" in line:
                warnings.append(
                    f"Line {i + 1}: TODO placeholder inside JSON code block "
                    f"in '{current_section or 'unknown'}' "
                    f"(will cause parse failure)"
                )
            continue

        if line.strip().startswith(">"):
            continue

        header_match = re.match(r"^#{2,3}\s+(.+)$", line)
        if header_match:
            if current_section and not section_has_data:
                warnings.append(f"Section '{current_section}' has a heading but no data")
            current_section = _section_heading(header_match.group(1))
            section_has_data = False
            continue

        # Check KV pairs for TODO and empty values
        kv_match = re.match(r"^\s*[-*]\s+\*\*(.+?)\*\*:?\s*(.*)$", line)
        if kv_match:
            key_label = kv_match.group(1).strip().rstrip(":")
            value = kv_match.group(2).strip()
            section_has_data = True

            # Check for empty required fields
            if not value and key_label.lower() in _REQUIRED_FIELDS:
                warnings.append(f"Line {i + 1}: '{key_label}' is required but empty")
            elif value and is_unfilled(value):
                warnings.append(f"Line {i + 1}: '{key_label}' still holds a placeholder")
            continue

        # Tables count as data
        if "|" in line and not re.match(r"^\s*\|[\s\-:|]+\|\s*$", line):
            section_has_data = True

    return warnings


def markdown_to_json(md_path: str | Path, json_path: str | Path | None = None) -> dict[str, Any]:
    """Convert a Markdown template to JSON, optionally writing to a file.

    Args:
        md_path: Path to the Markdown template.
        json_path: If provided, write the JSON output to this file.

    Returns:
        The parsed template as a dict.
    """
    data = parse_markdown_template(md_path)
    if json_path:
        out = Path(json_path)
        with open(out, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
    return data
