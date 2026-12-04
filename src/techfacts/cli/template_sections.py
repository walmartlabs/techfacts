# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Template section definitions with per-product-type applicability.

Single source of truth for which sections appear in each product-type
template. Used by tf-init --type to generate subset templates
and by the HTML wizard to show/hide sections based on product class.

Section coverage matrix from the design spec:
- SaaS/Cloud API: ~14 sections (~150 lines)
- Software Package: ~10 sections (~100 lines)
- Network Appliance: ~19 sections (~280 lines)
- IoT/OT Device: ~21 sections (~400 lines, the full template)
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ProductType(str, Enum):
    """Product type for template generation."""

    SAAS = "saas"
    IOT = "iot"
    SOFTWARE = "software"
    APPLIANCE = "appliance"
    FULL = "full"


@dataclass(frozen=True)
class FieldDef:
    """Typed field definition for key-value sections.

    Replaces the old (label, placeholder, is_bool) tuple with rich metadata
    that drives HTML wizard rendering, validation, and help text.

    Attributes:
        label: Display label (e.g., "Session Timeout (min)").
        field_type: UI type — text, bool, select, multi_select,
            number, date, or select_or_text.
        placeholder: Hint text shown when field is empty.
        required: Whether the field blocks export when empty.
        options: Valid choices for select, multi_select,
            and select_or_text fields.
        default: Pre-filled value.
        help_text: Inline tooltip explaining the field.
        validation: Named validation rule (cpe, url, email,
            cidr, port_range, date_iso).
        min_value: Minimum for number fields.
        max_value: Maximum for number fields.
    """

    label: str
    field_type: str
    placeholder: str = ""
    required: bool = False
    options: tuple[str, ...] | None = None
    default: str | None = None
    help_text: str | None = None
    validation: str | None = None
    min_value: int | None = None
    max_value: int | None = None


@dataclass(frozen=True)
class ColumnDef:
    """Typed column definition for table sections.

    Replaces plain string column headers with typed metadata that drives
    HTML wizard rendering (dropdowns, checkboxes) inside table cells.

    Attributes:
        label: Column header text.
        col_type: UI type — text, select, bool, or number.
        options: Valid choices for select columns.
        help_text: Tooltip shown on column header hover.
    """

    label: str
    col_type: str = "text"
    options: tuple[str, ...] | None = None
    help_text: str | None = None


@dataclass(frozen=True)
class TemplateSection:
    """A template section with metadata and applicability flags.

    Attributes:
        heading: Markdown heading text (e.g., "Product Identity").
        json_path: Dot-notation path in the parsed JSON dict
            (matches md_parser._SECTION_MAP values).
        helper_text: Blockquote guidance shown in the template.
        applies_to: Set of product types this section appears in.
        fields: Ordered FieldDef instances for key-value sections,
            or None for table sections.
        table_columns: Ordered ColumnDef instances for table sections,
            or None for key-value sections.
        disclosure_triggers: Fields in this section that can trigger
            a disclosure prompt when set to a non-compliant value.
    """

    heading: str
    json_path: str
    helper_text: str
    applies_to: frozenset[ProductType]
    fields: tuple[FieldDef, ...] | None = None
    table_columns: tuple[ColumnDef, ...] | None = None
    disclosure_triggers: tuple[tuple[str, str], ...] = ()


# Convenience aliases for readability.
# FULL is a generation mode, not a product class -- it is handled by the
# short-circuit in get_sections_for_type() and excluded from applies_to sets.
_ALL = frozenset({ProductType.SAAS, ProductType.IOT, ProductType.SOFTWARE, ProductType.APPLIANCE})
_CONN = frozenset({ProductType.SAAS, ProductType.IOT, ProductType.APPLIANCE})
_HW = frozenset({ProductType.IOT, ProductType.APPLIANCE})
_NOT_SW = frozenset({ProductType.SAAS, ProductType.IOT, ProductType.APPLIANCE})
_OPT_SAAS_IOT_SW = frozenset({ProductType.SAAS, ProductType.IOT, ProductType.SOFTWARE})

ALL_SECTIONS: list[TemplateSection] = [
    TemplateSection(
        heading="Product Identity",
        json_path="product_identity",
        helper_text="Identify the product. CPE and SWID are optional but strengthen the artifact.",
        applies_to=_ALL,
        fields=(
            FieldDef(
                "Vendor",
                "text",
                required=True,
                help_text="Legal entity name of the product manufacturer.",
            ),
            FieldDef(
                "Product Name",
                "text",
                required=True,
                help_text="Commercial product name as it appears on packaging or marketing.",
            ),
            FieldDef(
                "Version",
                "text",
                required=True,
                help_text="Firmware or software version string, e.g., 3.2.1 or 2026.04.",
            ),
            FieldDef(
                "CPE",
                "text",
                placeholder="cpe:2.3:a:vendor:product:version",
                validation="cpe",
                help_text="Common Platform Enumeration URI. Lookup at nvd.nist.gov/products/cpe.",
            ),
            FieldDef(
                "SWID",
                "text",
                help_text="ISO 19770-2 Software Identification tag ID, if available.",
            ),
        ),
    ),
    TemplateSection(
        heading="Governance",
        json_path="vendor_governance",
        helper_text="Certifications, SDLC practices, and background check policies.",
        applies_to=_ALL,
        fields=(
            FieldDef(
                "Certifications",
                "multi_select",
                options=(
                    "ISO 27001",
                    "SOC 2 Type I",
                    "SOC 2 Type II",
                    "IEC 62443-4-1",
                    "IEC 62443-4-2",
                    "ISO 9001",
                    "CMMC L2",
                    "FedRAMP",
                    "PCI-DSS",
                    "HIPAA",
                    "Other",
                ),
                help_text="Select all security and quality certifications the vendor holds.",
            ),
            FieldDef(
                "Privacy Policy",
                "text",
                validation="url",
                help_text="Public URL to the vendor's privacy policy.",
            ),
            FieldDef(
                "SDLC Attestation",
                "bool",
                help_text="Does the vendor formally attest to a secure development lifecycle?",
            ),
            FieldDef(
                "Background Checks",
                "bool",
                help_text="Does the vendor perform background checks on development staff?",
            ),
            FieldDef(
                "SDLC Practices",
                "multi_select",
                options=(
                    "Threat Modeling",
                    "Code Review",
                    "Static Analysis",
                    "Dynamic Analysis",
                    "Pen Testing",
                    "Fuzz Testing",
                    "Dependency Scanning",
                    "Other",
                ),
                help_text="Select all secure development practices the vendor follows.",
            ),
        ),
    ),
    TemplateSection(
        heading="Connectivity",
        json_path="security_profiles.connectivity",
        helper_text="Network connectivity flags. Does the product need a network?",
        applies_to=_CONN,
        fields=(
            FieldDef(
                "Network Required",
                "bool",
                default="Yes",
                help_text="Does the product require network connectivity to function?",
            ),
            FieldDef(
                "Supports 802.1x",
                "bool",
                help_text="Can the device authenticate via IEEE 802.1X port-based NAC?",
            ),
            FieldDef(
                "Supports MACsec",
                "bool",
                help_text="Does the device support IEEE 802.1AE (MACsec) link-layer encryption?",
            ),
            FieldDef(
                "Supports IPsec",
                "bool",
                help_text="Does the device support IPsec for network-layer encryption?",
            ),
            FieldDef(
                "Allows Unrestricted Outbound",
                "bool",
                help_text="Can the device initiate arbitrary outbound connections? 'Yes' triggers disclosure.",
            ),
            FieldDef(
                "IPv6 Supported",
                "bool",
                help_text="Does the product support IPv6 addressing and routing?",
            ),
        ),
        disclosure_triggers=(("Allows Unrestricted Outbound", "Yes"),),
    ),
    TemplateSection(
        heading="Wireless Capabilities",
        json_path="security_profiles.connectivity.wireless_capabilities",
        helper_text="Wireless radios and protocols the device supports.",
        applies_to=_HW,
        table_columns=(
            ColumnDef(
                "Technology",
                "select",
                options=(
                    "Wi-Fi 5 (802.11ac)",
                    "Wi-Fi 6 (802.11ax)",
                    "Wi-Fi 6E",
                    "Bluetooth 4.2",
                    "Bluetooth 5.x",
                    "BLE",
                    "Zigbee",
                    "Z-Wave",
                    "LoRa",
                    "Cellular (4G/LTE)",
                    "Cellular (5G)",
                    "Thread",
                    "NFC",
                ),
                help_text="Wireless standard or protocol.",
            ),
            ColumnDef("Enabled", "bool", help_text="Is this radio active by default?"),
            ColumnDef("Bands", help_text="e.g., 2.4 GHz, 5 GHz, Sub-GHz"),
            ColumnDef(
                "Security Modes",
                "select",
                options=(
                    "WPA2-Personal",
                    "WPA2-Enterprise",
                    "WPA3-Personal",
                    "WPA3-Enterprise",
                    "Open",
                    "BLE Secure",
                    "Zigbee 3.0",
                    "None",
                ),
                help_text="Wireless authentication/encryption mode.",
            ),
            ColumnDef(
                "Notes",
                help_text="What the radio is used for, e.g., data backhaul, device pairing.",
            ),
        ),
    ),
    TemplateSection(
        heading="Industrial Protocols",
        json_path="security_profiles.connectivity.industrial_protocols",
        helper_text="OT/ICS protocols the device speaks (Modbus, OPC UA, MQTT, etc.).",
        applies_to=_HW,
        table_columns=(
            ColumnDef(
                "Protocol",
                "select",
                options=(
                    "Modbus TCP",
                    "Modbus RTU",
                    "OPC UA",
                    "MQTT",
                    "MQTT-SN",
                    "EtherNet/IP",
                    "PROFINET",
                    "BACnet/IP",
                    "DNP3",
                    "IEC 61850",
                    "CAN bus",
                    "EtherCAT",
                    "AMQP",
                    "CoAP",
                ),
                help_text="OT/ICS communication protocol.",
            ),
            ColumnDef("Enabled", "bool", help_text="Is this protocol active by default?"),
            ColumnDef(
                "Role",
                "select",
                options=("Client", "Server", "Both", "Gateway"),
                help_text="Device role in the protocol exchange.",
            ),
            ColumnDef(
                "Security",
                "bool",
                help_text="Is the protocol's secure mode (TLS, DTLS, Secure Authentication) on?",
            ),
            ColumnDef(
                "Auth Required", "bool", help_text="Does the protocol require authentication?"
            ),
            ColumnDef("Notes", help_text="Additional context, e.g., version or config notes."),
        ),
    ),
    TemplateSection(
        heading="Network Rules",
        json_path="security_profiles.connectivity.network_requirements",
        helper_text=(
            "One row per port opened (inbound) or endpoint contacted (outbound). "
            "Common types: WEB_SERVICE, INDUSTRIAL_PROTOCOL, TELEMETRY, "
            "TIME_SYNC, REMOTE_MANAGEMENT, SOFTWARE_UPDATE, AUTHENTICATION, DNS_LOOKUP."
        ),
        applies_to=_CONN,
        table_columns=(
            ColumnDef(
                "Direction",
                "select",
                options=("inbound", "outbound"),
                help_text="Traffic direction relative to the device.",
            ),
            ColumnDef("Port", help_text="e.g., 443, 1024-2048, 8883"),
            ColumnDef(
                "Protocol",
                "select",
                options=("TCP", "UDP", "ICMP", "TCP/UDP", "SCTP"),
                help_text="Transport-layer protocol.",
            ),
            ColumnDef("Endpoint", help_text="FQDN or IP, e.g., updates.example.com"),
            ColumnDef("Purpose", help_text="Brief description of traffic"),
            ColumnDef(
                "Critical",
                "bool",
                help_text="Is this connection required for core device operation?",
            ),
            ColumnDef(
                "Freq",
                "select",
                options=("Continuous", "Periodic", "On-demand", "Startup-only"),
                help_text="How often the connection is established.",
            ),
            ColumnDef(
                "Type",
                "select",
                options=(
                    "WEB_SERVICE",
                    "INDUSTRIAL_PROTOCOL",
                    "TELEMETRY",
                    "TIME_SYNC",
                    "REMOTE_MANAGEMENT",
                    "SOFTWARE_UPDATE",
                    "AUTHENTICATION",
                    "DNS_LOOKUP",
                    "OTHER",
                ),
                help_text="Functional category for firewall rule grouping.",
            ),
            ColumnDef(
                "Auth",
                "select",
                options=(
                    "None",
                    "mTLS",
                    "API Key",
                    "OAuth2",
                    "Certificate",
                    "Basic",
                    "Kerberos",
                ),
                help_text="Authentication method protecting this connection.",
            ),
            ColumnDef(
                "Encryption",
                "select",
                options=("TLS 1.2", "TLS 1.3", "DTLS", "IPsec", "None"),
                help_text="Encryption protocol for data in transit.",
            ),
            ColumnDef(
                "Classification",
                "select",
                options=("Management", "Data", "Control", "Monitoring"),
                help_text="Network segmentation zone for this traffic.",
            ),
            ColumnDef("Max Conn", "number", help_text="Max concurrent connections"),
            ColumnDef("Bandwidth", help_text="e.g., <1 Mbps, 10 Mbps"),
            ColumnDef("Fallback", help_text="Behavior if connection fails"),
        ),
    ),
    TemplateSection(
        heading="Security",
        json_path="security_profiles.security",
        helper_text="Core security posture: authentication, TLS, secure boot, host firewall.",
        applies_to=_ALL,
        fields=(
            FieldDef(
                "Authentication Required",
                "bool",
                default="Yes",
                help_text="Does the product require authentication before access? 'No' triggers disclosure.",
            ),
            FieldDef(
                "Default Credentials",
                "bool",
                required=True,
                help_text="Does the product ship with default credentials? 'Yes' triggers disclosure.",
            ),
            FieldDef(
                "MFA Supported",
                "bool",
                required=True,
                help_text="Does the product support multi-factor authentication?",
            ),
            FieldDef(
                "Session Timeout (min)",
                "number",
                default="30",
                required=True,
                min_value=1,
                max_value=480,
                help_text="Max idle session duration. NIS2 recommends \u2264 30 min.",
            ),
            FieldDef(
                "TLS Enforced",
                "bool",
                default="Yes",
                help_text="Is TLS required for all management and data connections? 'No' triggers disclosure.",
            ),
            FieldDef(
                "Firewall Enabled",
                "bool",
                help_text="Does the device run a host-based firewall? 'No' triggers disclosure.",
            ),
            FieldDef(
                "Secure Boot",
                "bool",
                help_text="Does the device verify firmware integrity at boot? 'No' triggers disclosure.",
            ),
            FieldDef(
                "TLS Versions",
                "multi_select",
                options=("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"),
                default="TLS 1.2, TLS 1.3",
                help_text="Supported TLS protocol versions. TLS 1.0 and 1.1 are deprecated.",
            ),
            FieldDef(
                "Debug Interfaces Disabled",
                "bool",
                default="Yes",
                help_text="Are JTAG, serial console, and debug ports disabled in production? 'No' triggers disclosure.",
            ),
            FieldDef(
                "Encrypted Backups",
                "bool",
                help_text="Are backups encrypted at rest? Required by TF-LIFE-002.",
            ),
        ),
        disclosure_triggers=(
            ("Default Credentials", "Yes"),
            ("Authentication Required", "No"),
            ("TLS Enforced", "No"),
            ("Secure Boot", "No"),
            ("Firewall Enabled", "No"),
            ("Debug Interfaces Disabled", "No"),
        ),
    ),
    TemplateSection(
        heading="Authentication Methods",
        json_path="security_profiles.security.authentication_methods",
        helper_text="Supported authentication mechanisms.",
        applies_to=_ALL,
        table_columns=(
            ColumnDef(
                "Method",
                "select",
                options=(
                    "Local Password",
                    "LDAP",
                    "RADIUS",
                    "SAML",
                    "OAuth2/OIDC",
                    "X509 Certificate",
                    "API Key",
                    "Kerberos",
                    "SSH Key",
                    "802.1X",
                ),
                help_text="Authentication mechanism supported by the product.",
            ),
            ColumnDef(
                "MFA Compatible",
                "bool",
                help_text="Does this method support multi-factor authentication?",
            ),
            ColumnDef("Default Enabled", "bool", help_text="Is this method on out of the box?"),
            ColumnDef(
                "Config Example",
                help_text="Configuration details, e.g., minimum password length.",
            ),
        ),
    ),
    TemplateSection(
        heading="Certificate Policies",
        json_path="security_profiles.security.certificate_policies",
        helper_text="X.509 certificate handling and policies.",
        applies_to=_NOT_SW,
        table_columns=(
            ColumnDef(
                "Use Case",
                "select",
                options=(
                    "TLS Server",
                    "TLS Client",
                    "mTLS Client",
                    "API Client",
                    "Code Signing",
                    "Secure Boot",
                    "802.1X Auth",
                    "Data Encryption",
                    "SAML Signing",
                    "VPN",
                ),
                help_text="What the certificate is used for.",
            ),
            ColumnDef(
                "Key Algorithm",
                "select",
                options=("RSA", "ECDSA", "Ed25519"),
                help_text="Cryptographic algorithm for the key pair.",
            ),
            ColumnDef(
                "Public Key Size",
                "select",
                options=("2048", "3072", "4096", "256", "384", "521"),
                help_text="Key length in bits: 2048+ for RSA, 256+ for ECDSA.",
            ),
            ColumnDef(
                "Rotation Days",
                "number",
                help_text="Days between certificate renewals, e.g., 90.",
            ),
            ColumnDef("Notes", help_text="CA name, renewal method (ACME, EST), or chain details."),
        ),
    ),
    TemplateSection(
        heading="Encryption Capabilities",
        json_path="security_profiles.security.encryption_capabilities",
        helper_text="Encryption at rest, in transit, and for backups.",
        applies_to=_ALL,
        table_columns=(
            ColumnDef(
                "Encryption Type",
                "select",
                options=("At Rest", "In Transit", "End to End", "Memory", "Backup"),
                help_text="What data state or channel is encrypted.",
            ),
            ColumnDef(
                "Algorithm",
                "select",
                options=(
                    "AES-128-GCM",
                    "AES-256-GCM",
                    "AES-128-CBC",
                    "AES-256-CBC",
                    "ChaCha20-Poly1305",
                    "RSA-OAEP",
                    "3DES (legacy)",
                    "None",
                ),
                help_text="Cipher algorithm, key length and mode. GCM modes are preferred.",
            ),
            ColumnDef(
                "Key Storage",
                "select",
                options=(
                    "HSM",
                    "TPM",
                    "Software Keystore",
                    "Cloud KMS (AWS)",
                    "Cloud KMS (Azure)",
                    "Cloud KMS (GCP)",
                    "Manual",
                ),
                help_text="Where encryption keys are stored and managed.",
            ),
            ColumnDef("Key Rotation", "bool", help_text="Does the product rotate these keys?"),
        ),
    ),
    TemplateSection(
        heading="Kernel Hardening",
        json_path="security_profiles.security.kernel_hardening_flags",
        helper_text="Linux kernel hardening flags (hardware products running Linux).",
        applies_to=_HW,
        table_columns=(
            ColumnDef(
                "Flag",
                "select",
                options=(
                    "ASLR",
                    "Stack Canaries",
                    "NX/DEP",
                    "RELRO",
                    "FORTIFY_SOURCE",
                    "PIE",
                    "Seccomp",
                    "AppArmor",
                    "SELinux",
                    "Yama ptrace",
                    "Kernel Lockdown",
                    "SMEP/SMAP",
                ),
                help_text="Linux kernel hardening flag or security module.",
            ),
            ColumnDef("Enabled", "bool", help_text="Is this flag active in the production image?"),
            ColumnDef("Notes", help_text="Kernel version, config path, or exceptions."),
        ),
    ),
    TemplateSection(
        heading="Physical",
        json_path="security_profiles.physical",
        helper_text="Physical security: tamper detection, TPM, form factor.",
        applies_to=_HW,
        fields=(
            FieldDef(
                "Has Tamper Detection",
                "bool",
                help_text="Does the device detect or resist physical tampering?",
            ),
            FieldDef(
                "Has TPM",
                "bool",
                help_text="Does the device include a Trusted Platform Module for key storage?",
            ),
            FieldDef(
                "Form Factor",
                "select_or_text",
                options=(
                    "IP67 Sealed",
                    "IP65 Sealed",
                    "NEMA 4X",
                    "DIN Rail",
                    "Rack-mount 1U",
                    "Rack-mount 2U",
                    "Desktop",
                    "Panel-mount",
                ),
                help_text="Physical form factor.",
            ),
        ),
    ),
    TemplateSection(
        heading="Power Requirements",
        json_path="security_profiles.physical.power_requirements",
        helper_text="One row per power input the device accepts.",
        applies_to=_HW,
        table_columns=(
            ColumnDef(
                "Input Type",
                "select",
                options=("DC Supply", "AC Mains", "PoE", "Battery", "Solar", "USB Power"),
                help_text="Kind of power input.",
            ),
            ColumnDef("Voltage Range", help_text="e.g., 12-48V DC, 100-240V AC"),
            ColumnDef(
                "Max Power (W)",
                "number",
                help_text="Maximum power consumption in watts under full load.",
            ),
            ColumnDef("PoE Standard", help_text="e.g., 802.3at, if the input is PoE."),
        ),
    ),
    TemplateSection(
        heading="Environmental Specs",
        json_path="security_profiles.physical.environmental_specs",
        helper_text="Operating temperature, humidity and ingress protection.",
        applies_to=_HW,
        fields=(
            FieldDef(
                "Operating Temp Min (C)",
                "number",
                help_text="Lowest safe operating temperature from the datasheet.",
                min_value=-100,
                max_value=200,
            ),
            FieldDef(
                "Operating Temp Max (C)",
                "number",
                help_text="Highest safe operating temperature from the datasheet.",
                min_value=-100,
                max_value=200,
            ),
            FieldDef(
                "Humidity Min (%)",
                "number",
                help_text="Lowest relative humidity.",
                min_value=0,
                max_value=100,
            ),
            FieldDef(
                "Humidity Max (%)",
                "number",
                help_text="Highest relative humidity, non-condensing.",
                min_value=0,
                max_value=100,
            ),
            FieldDef(
                "IP Rating", "text", placeholder="e.g., IP40", help_text="Ingress protection."
            ),
        ),
    ),
    TemplateSection(
        heading="Regulatory Certifications",
        json_path="security_profiles.physical.regulatory_certifications",
        helper_text="FCC, CE, UL, ATEX, and other regulatory certifications.",
        applies_to=_HW,
        table_columns=(
            ColumnDef(
                "Certification Type",
                "select",
                options=(
                    "Radio FCC",
                    "Radio CE RED",
                    "Radio IC",
                    "Safety UL",
                    "Safety IEC 62368",
                    "Safety IEC 60601",
                    "Hazloc ATEX",
                    "Hazloc IECEx",
                    "Hazloc Class I Div 2",
                    "Environmental RoHS",
                    "Environmental REACH",
                    "Environmental WEEE",
                    "Cyber IEC 62443",
                    "Cyber UL 2900",
                    "Cyber ETSI 303 645",
                ),
                help_text="Regulatory or safety certification.",
            ),
            ColumnDef("Compliant", "bool", help_text="Does the product hold this certification?"),
            ColumnDef(
                "Certification ID", help_text="Certificate or filing number for verification."
            ),
            ColumnDef("Region", help_text="e.g., US, EU, Global"),
        ),
    ),
    TemplateSection(
        heading="Observability",
        json_path="security_profiles.observability",
        helper_text="Logging, time sync, and monitoring capabilities.",
        applies_to=_NOT_SW,
        fields=(
            FieldDef(
                "Supports Remote Logging",
                "bool",
                default="Yes",
                help_text="Can the device send logs to a remote collector (syslog, MQTT, etc.)?",
            ),
            FieldDef(
                "Time Sync Protocol",
                "select_or_text",
                options=("NTP", "NTP Authenticated", "PTP (IEEE 1588)", "SNTP", "GPS", "None"),
                default="NTP",
                help_text="Protocol used to synchronize the device clock.",
            ),
            FieldDef(
                "Time Source",
                "text",
                placeholder="e.g., pool.ntp.org",
                help_text="FQDN or IP of the time server the device contacts.",
            ),
            FieldDef(
                "Required for Operation",
                "bool",
                help_text="Does the device require time sync to function correctly?",
            ),
            FieldDef(
                "Log Retention Policy",
                "text",
                placeholder="e.g., 90 days, 1 year",
                help_text="How long logs are retained. Minimum 30 days required by TF-LIFE-003.",
            ),
        ),
    ),
    TemplateSection(
        heading="Log Destinations",
        json_path="security_profiles.observability.log_destinations",
        helper_text="Where the device can send logs (syslog, MQTT, cloud, etc.).",
        applies_to=_NOT_SW,
        table_columns=(
            ColumnDef(
                "Destination",
                "select",
                options=(
                    "Remote Syslog",
                    "Remote SIEM",
                    "Local File",
                    "Journal",
                    "Event Log",
                    "Stdout",
                ),
                help_text="Where the device sends log data.",
            ),
            ColumnDef(
                "Log Format",
                "select",
                options=("Syslog", "JSON", "CEF", "LEEF", "Plain Text"),
                help_text="Log message format. Syslog covers RFC 5424 and RFC 3164.",
            ),
            ColumnDef("TLS Required", "bool", help_text="Is the log transport encrypted with TLS?"),
            ColumnDef("Retention Days", "number", help_text="Days the destination keeps logs."),
        ),
    ),
    TemplateSection(
        heading="Management Interfaces",
        json_path="security_profiles.observability.management_interfaces",
        helper_text="Web UI, CLI, SNMP, API, and other management interfaces.",
        applies_to=_NOT_SW,
        table_columns=(
            ColumnDef(
                "Interface",
                "select",
                options=(
                    "Web UI",
                    "CLI (SSH)",
                    "CLI (Serial)",
                    "REST API",
                    "SNMP",
                    "NETCONF",
                    "RESTCONF",
                    "gRPC API",
                    "GraphQL API",
                    "BIOS Firmware",
                ),
                help_text="Management access method.",
            ),
            ColumnDef("Listen Port", "number", help_text="Listening port, e.g., 443, 22, 161."),
            ColumnDef(
                "Enabled by Default",
                "bool",
                help_text="Is the interface on out of the box?",
            ),
            ColumnDef(
                "Requires Auth",
                "bool",
                help_text="Must users authenticate to this interface?",
            ),
            ColumnDef("RBAC", "bool", help_text="Does the interface enforce role-based access?"),
        ),
    ),
    TemplateSection(
        heading="Lifecycle",
        json_path="security_profiles.lifecycle",
        helper_text="Update mechanism, rollback, EOL date, and BOM references.",
        applies_to=_ALL,
        fields=(
            FieldDef(
                "Update Mechanism",
                "select_or_text",
                options=(
                    "Automatic Update",
                    "Automatic Check",
                    "OTA Encrypted",
                    "Firmware Update",
                    "Signed Package",
                    "Manual Download",
                    "Container Image",
                    "Enterprise Managed",
                    "Airgap USB",
                    "None",
                ),
                help_text="How the product receives security patches and updates.",
            ),
            FieldDef(
                "Rollback Supported",
                "bool",
                help_text="Can the product revert to a previous version after a failed update? 'No' triggers disclosure.",
            ),
            FieldDef(
                "EOL Date",
                "date",
                required=True,
                validation="date_iso",
                help_text="End of support date. Must be \u2265 18 months from now per CRA.",
            ),
            FieldDef(
                "SBOM",
                "text",
                default="./bom/product-sbom.json",
                help_text="Path to the CycloneDX or SPDX software bill of materials.",
            ),
            FieldDef(
                "CBOM",
                "text",
                help_text="Path to the cryptographic bill of materials (CycloneDX CBOM).",
            ),
            FieldDef(
                "VEX",
                "text",
                help_text="Path to the Vulnerability Exploitability eXchange document.",
            ),
            FieldDef("HBOM", "text", help_text="Path to the hardware bill of materials."),
            FieldDef("MBOM", "text", help_text="Path to the manufacturing bill of materials."),
            FieldDef(
                "SaaSBOM",
                "text",
                help_text="Path to the SaaS bill of materials (CycloneDX services).",
            ),
            FieldDef("OBOM", "text", help_text="Path to the operations bill of materials."),
        ),
        disclosure_triggers=(("Rollback Supported", "No"),),
    ),
    TemplateSection(
        heading="Cloud",
        json_path="security_profiles.cloud",
        helper_text="Cloud connectivity requirements and dependencies.",
        applies_to=_OPT_SAAS_IOT_SW,
        fields=(
            FieldDef(
                "Cloud Required",
                "bool",
                help_text="Does the product require cloud connectivity to function?",
            ),
            FieldDef(
                "Cloud Providers",
                "multi_select",
                options=(
                    "AWS",
                    "Azure",
                    "GCP",
                    "IBM Cloud",
                    "Oracle Cloud",
                    "Private Cloud",
                    "N/A",
                ),
                help_text="Cloud providers hosting the backend services.",
            ),
            FieldDef(
                "Data Residency",
                "multi_select",
                options=(
                    "US",
                    "EU",
                    "UK",
                    "Canada",
                    "Australia",
                    "Japan",
                    "Singapore",
                    "Brazil",
                    "Any",
                    "N/A",
                ),
                help_text="Regions where customer data may be stored or processed.",
            ),
        ),
    ),
    TemplateSection(
        heading="AI Transparency",
        json_path="security_profiles.ai_transparency",
        helper_text="If the product contains ML/AI components, describe their purpose and training data.",
        applies_to=_OPT_SAAS_IOT_SW,
        fields=(
            FieldDef(
                "Contains AI/ML",
                "bool",
                help_text="Does the product include machine learning or AI components?",
            ),
            FieldDef(
                "Model Purpose",
                "select_or_text",
                options=(
                    "Anomaly Detection",
                    "Predictive Maintenance",
                    "Image Recognition",
                    "NLP",
                    "Recommendation",
                    "Classification",
                ),
                help_text="Primary function of the AI/ML component. Required by EU AI Act.",
            ),
            FieldDef(
                "Training Data Source",
                "select",
                options=(
                    "Vendor Proprietary",
                    "Public Dataset",
                    "Customer Data",
                    "Synthetic",
                    "Mixed",
                ),
                help_text="Where the training data comes from.",
            ),
        ),
    ),
    TemplateSection(
        heading="Compliance",
        json_path="security_profiles.compliance",
        helper_text=(
            "How security researchers report vulnerabilities to you, compliance "
            "framework mappings and incident response SLAs."
        ),
        applies_to=_ALL,
        fields=(
            FieldDef(
                "Security Contact",
                "text",
                validation="email",
                help_text="PSIRT or security team email for vulnerability reports, e.g., security@example.com.",
            ),
            FieldDef(
                "Vulnerability Disclosure Policy URL",
                "text",
                validation="url",
                help_text="Public URL of the coordinated vulnerability disclosure policy or security.txt.",
            ),
            FieldDef(
                "PGP Key ID",
                "text",
                help_text="PGP/GPG key ID for encrypted vulnerability reports.",
            ),
            FieldDef(
                "ISO 29147 Compliant",
                "bool",
                help_text="Does the disclosure process follow ISO/IEC 29147 (vulnerability disclosure)?",
            ),
            FieldDef(
                "CVE Publication Process",
                "text",
                help_text="How you publish CVEs and advisories for this product.",
            ),
            FieldDef(
                "Coordinated Disclosure Window (days)",
                "number",
                min_value=0,
                max_value=365,
                help_text="Days a reporter waits before public disclosure, e.g., 90.",
            ),
            FieldDef(
                "Security Standards",
                "multi_select",
                options=(
                    "iec_62443",
                    "nist_800_53",
                    "nist_csf",
                    "iso_27001",
                    "iso_27002",
                    "cis_benchmarks",
                    "pci_dss",
                    "hipaa",
                    "gdpr",
                    "nerc_cip",
                    "ul_2900",
                    "owasp_top_10",
                    "owasp_asvs",
                    "soc2",
                    "common_criteria",
                    "etsi_303_645",
                ),
                help_text="Frameworks the product is designed to comply with.",
            ),
            FieldDef(
                "Assurance Level",
                "select",
                options=(
                    "vendor_self_assessed",
                    "vendor_declared",
                    "self_attested",
                    "third_party_audited",
                    "certified",
                    "none",
                ),
                default="vendor_self_assessed",
                help_text="Level of external validation for security claims.",
            ),
            FieldDef(
                "Incident Notification Hours",
                "number",
                default="72",
                required=True,
                min_value=1,
                max_value=720,
                help_text="Hours to notify authorities. GDPR/NIS2 require \u2264 72h.",
            ),
            FieldDef(
                "Incident Response Plan URL",
                "text",
                help_text="URL of, or reference to, the incident response plan or runbook.",
            ),
            FieldDef(
                "Critical Patch SLA (hours)",
                "number",
                min_value=1,
                max_value=8760,
                help_text="Hours from disclosure of a critical vulnerability to a patch.",
            ),
            FieldDef(
                "High Patch SLA (hours)",
                "number",
                min_value=1,
                max_value=8760,
                help_text="Hours from disclosure of a high-severity vulnerability to a patch.",
            ),
            FieldDef(
                "Third Party Attestations",
                "text",
                help_text="Independent audits or attestations, comma-separated, e.g., SOC 2 Type II.",
            ),
        ),
    ),
    TemplateSection(
        heading="Network Infrastructure",
        json_path="security_profiles.network_infrastructure",
        helper_text="Day-0 network requirements: IP assignment, DHCP, MTU, multicast, DNS.",
        applies_to=_HW,
        fields=(
            FieldDef(
                "IP Assignment",
                "select",
                options=(
                    "DHCP",
                    "STATIC_REQUIRED",
                    "DHCP_WITH_STATIC_FALLBACK",
                    "BOOTP",
                    "AUTOIP",
                    "SLAAC",
                ),
                default="DHCP",
                help_text="How the device obtains its IP address on the network.",
            ),
            FieldDef(
                "IP Protocol Support",
                "select",
                options=("IPV4_ONLY", "IPV6_ONLY", "DUAL_STACK"),
                default="IPV4_ONLY",
                help_text="IP protocol versions supported by the device.",
            ),
            FieldDef(
                "MTU Requirement",
                "number",
                default="1500",
                min_value=68,
                max_value=9000,
                help_text="Maximum transmission unit. Standard Ethernet is 1500.",
            ),
            FieldDef(
                "Multicast Requirement",
                "select",
                options=("NOT_REQUIRED", "MDNS", "SSDP", "IGMP_GENERAL", "BROADCAST_REQUIRED"),
                default="NOT_REQUIRED",
                help_text="Multicast or broadcast traffic the device needs, if any.",
            ),
        ),
    ),
    TemplateSection(
        heading="DHCP Options",
        json_path="security_profiles.network_infrastructure.dhcp_options",
        helper_text="Non-standard DHCP options required by the device.",
        applies_to=_HW,
        fields=(
            FieldDef(
                "Option 42 NTP Servers",
                "text",
                placeholder="e.g., 10.0.0.1, 10.0.0.2",
                help_text="NTP servers the device expects from DHCP option 42.",
            ),
            FieldDef(
                "Option 6 DNS Servers",
                "text",
                placeholder="e.g., 10.0.0.53",
                help_text="DNS servers the device expects from DHCP option 6.",
            ),
            FieldDef(
                "Option 66 TFTP Server",
                "text",
                help_text="TFTP server for provisioning, from DHCP option 66.",
            ),
            FieldDef(
                "Option 67 Bootfile Name",
                "text",
                help_text="Boot or configuration file name, from DHCP option 67.",
            ),
        ),
    ),
    TemplateSection(
        heading="DNS Requirements",
        json_path="security_profiles.network_infrastructure.dns_requirements",
        helper_text="DNS dependencies: forward, reverse, DNSSEC, split-horizon.",
        applies_to=_HW,
        fields=(
            FieldDef(
                "Requires DNS",
                "bool",
                default="Yes",
                help_text="Does the device need DNS resolution to operate?",
            ),
            FieldDef(
                "Custom DNS Servers",
                "text",
                placeholder="e.g., 10.0.0.1, 10.0.0.2",
                help_text="Preferred DNS server IPs. Leave blank if DHCP-assigned.",
            ),
            FieldDef(
                "DNSSEC Required",
                "bool",
                help_text="Does the device validate DNS responses using DNSSEC?",
            ),
        ),
    ),
    TemplateSection(
        heading="QoS Requirements",
        json_path="security_profiles.network_infrastructure.qos_requirements",
        helper_text="DSCP markings and latency/jitter requirements.",
        applies_to=_HW,
        fields=(
            FieldDef(
                "DSCP Marking Required",
                "number",
                min_value=0,
                max_value=63,
                help_text="DSCP value the device stamps on its packets: 46 for EF, 26 for AF31, 0 for best effort.",
            ),
            FieldDef(
                "Latency Sensitive",
                "bool",
                help_text="Does the device need low network latency to operate correctly?",
            ),
            FieldDef(
                "Jitter Tolerance (ms)",
                "number",
                help_text="Largest jitter the device tolerates, in milliseconds.",
                min_value=0,
                max_value=10000,
            ),
        ),
    ),
]


def get_sections_for_type(product_type: ProductType) -> list[TemplateSection]:
    """Return sections applicable to a product type, preserving order.

    FULL returns every section. Other types filter by ``applies_to``.
    """
    if product_type == ProductType.FULL:
        return list(ALL_SECTIONS)
    return [s for s in ALL_SECTIONS if product_type in s.applies_to]
