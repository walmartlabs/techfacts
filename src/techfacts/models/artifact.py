# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Pydantic models for TechFacts artifacts."""

from datetime import UTC, date, datetime
from enum import Enum
from typing import Any, Literal
from uuid import UUID, uuid4

from pydantic import (
    AliasChoices,
    BaseModel,
    ConfigDict,
    Field,
    HttpUrl,
    field_validator,
    model_validator,
)

from techfacts.exceptions import ComponentCountError
from techfacts.models.sl_capability import IEC62443SLScore
from techfacts.version import SCHEMA_URL


class AssuranceLevel(str, Enum):
    """Level of verification rigor applied to the artifact."""

    SELF_ATTESTED = "SELF_ATTESTED"
    LAB_VERIFIED = "LAB_VERIFIED"
    THIRD_PARTY_AUDITED = "THIRD_PARTY_AUDITED"


class SignatureAlgorithm(str, Enum):
    """Signature algorithms for meta.signatures (see techfacts.crypto.signer)."""

    ED25519 = "Ed25519"  # RFC 8032
    RSA_4096 = "RSA-4096"  # RSASSA-PSS, SHA-256, 32-byte salt


class SignerRole(str, Enum):
    """Role of the entity signing the artifact."""

    VENDOR = "vendor"  # Original equipment manufacturer/software vendor
    AUDITOR = "auditor"  # Third-party security auditor
    BUYER = "buyer"  # Procurement team or enterprise approver
    INTEGRATOR = "integrator"  # System integrator or VAR
    THIRD_PARTY = "third_party"  # Other trusted party


class ComponentType(str, Enum):
    """Types of system components."""

    OPERATING_SYSTEM = "OPERATING_SYSTEM"
    APPLICATION = "APPLICATION"
    FIRMWARE = "FIRMWARE"
    HARDWARE = "HARDWARE"
    AI_MODEL = "AI_MODEL"


class ComplianceStatus(str, Enum):
    """Compliance status for security profiles."""

    COMPLIANT = "COMPLIANT"
    PARTIAL = "PARTIAL"
    NON_COMPLIANT = "NON_COMPLIANT"


class DeviationStatus(str, Enum):
    """Status of a baseline deviation.

    NON_COMPLIANT: the check ran and the control failed.
    PARTIAL: the vendor states the product meets part of the control.
    UNVERIFIED: nobody confirmed the control. The check needs a human
    (MANUAL) or it raised (ERROR).
    """

    NON_COMPLIANT = "NON_COMPLIANT"
    PARTIAL = "PARTIAL"
    UNVERIFIED = "UNVERIFIED"


class RiskLevel(str, Enum):
    """Risk level assessment for deviations.

    UNASSESSED: nobody rated the risk. tf-generate writes it for every deviation
    a person did not rate, so an unreviewed deviation claims neither a low risk
    nor an acceptance.
    """

    INFO = "INFO"
    ACCEPTED_LOW = "ACCEPTED_LOW"
    ACCEPTED_MEDIUM = "ACCEPTED_MEDIUM"
    CRITICAL = "CRITICAL"
    UNASSESSED = "UNASSESSED"


class Protocol(str, Enum):
    """Network protocols."""

    TCP = "TCP"
    UDP = "UDP"
    ICMP = "ICMP"


class BehaviorFrequency(str, Enum):
    """Frequency of network behavior patterns."""

    CONTINUOUS = "CONTINUOUS"  # Always active (e.g., listening port)
    ON_DEMAND = "ON_DEMAND"  # Triggered by user/event
    PERIODIC = "PERIODIC"  # Scheduled/recurring
    STARTUP_ONLY = "STARTUP_ONLY"  # During initialization only


class BehaviorType(str, Enum):
    """Types of network behavior patterns."""

    TELEMETRY = "TELEMETRY"  # Metrics/logs reporting to central endpoint
    HEALTH_CHECK = "HEALTH_CHECK"  # Component availability checks (ping, HTTP GET)
    HEARTBEAT = "HEARTBEAT"  # Keepalive signals
    TIME_SYNC = "TIME_SYNC"  # NTP synchronization
    CONFIG_FETCH = "CONFIG_FETCH"  # Pull configuration updates
    SOFTWARE_UPDATE = "SOFTWARE_UPDATE"  # Check for/download updates
    LICENSE_CHECK = "LICENSE_CHECK"  # License validation
    DNS_LOOKUP = "DNS_LOOKUP"  # Name resolution
    API_CALL = "API_CALL"  # External API integration
    BROADCAST = "BROADCAST"  # Network discovery (mDNS, SSDP)
    OTHER = "OTHER"  # Other behavior (describe in purpose)


class NetworkRestriction(str, Enum):
    """Simplified network access restrictions for firewall guidance (Tier 2)."""

    PUBLIC_INTERNET_OK = "PUBLIC_INTERNET_OK"  # 0.0.0.0/0 allowed
    PRIVATE_NETWORKS_ONLY = "PRIVATE_NETWORKS_ONLY"  # RFC1918 only
    ADMIN_SUBNET_ONLY = "ADMIN_SUBNET_ONLY"  # Management network only
    LOCALHOST_ONLY = "LOCALHOST_ONLY"  # 127.0.0.1 only
    INTERNAL_ONLY = "INTERNAL_ONLY"  # Within same network segment


class EgressRequirement(str, Enum):
    """Egress connectivity requirement for firewall guidance (Tier 2)."""

    INTERNET_REQUIRED = "INTERNET_REQUIRED"  # Must reach public internet
    INTERNAL_ONLY = "INTERNAL_ONLY"  # No internet access needed
    OPTIONAL = "OPTIONAL"  # Nice to have, degrades gracefully


class FirewallZone(str, Enum):
    """Recommended firewall zones for device placement (Tier 2)."""

    DMZ = "DMZ"  # Demilitarized zone (semi-trusted)
    INTERNAL = "INTERNAL"  # Trusted internal network
    MGMT = "MGMT"  # Management/admin network
    OT = "OT"  # Operational Technology zone
    GUEST = "GUEST"  # Guest/untrusted network
    CRITICAL = "CRITICAL"  # Critical infrastructure zone


class IPAssignmentMethod(str, Enum):
    """How device obtains IP address (Tier 2 - Network Infrastructure)."""

    DHCP = "DHCP"  # Dynamic via DHCP/DHCPv6
    STATIC_REQUIRED = "STATIC_REQUIRED"  # Must be statically configured
    BOOTP = "BOOTP"  # Legacy BOOTP protocol
    AUTOIP = "AUTOIP"  # Link-local (169.254.x.x)
    SLAAC = "SLAAC"  # IPv6 Stateless Address Autoconfiguration
    DHCP_WITH_STATIC_FALLBACK = "DHCP_WITH_STATIC_FALLBACK"  # Tries DHCP, falls back to static


class IPProtocolSupport(str, Enum):
    """IP protocol version support (Tier 2 - Network Infrastructure)."""

    IPV4_ONLY = "IPV4_ONLY"
    IPV6_ONLY = "IPV6_ONLY"
    DUAL_STACK = "DUAL_STACK"  # Supports both IPv4 and IPv6
    IPV6_PREFERRED = "IPV6_PREFERRED"  # Dual-stack with IPv6 preference


class MulticastRequirement(str, Enum):
    """Multicast/broadcast usage (Tier 2 - Network Infrastructure)."""

    NOT_REQUIRED = "NOT_REQUIRED"
    MDNS = "MDNS"  # Multicast DNS (224.0.0.251)
    SSDP = "SSDP"  # UPnP discovery (239.255.255.250)
    IGMP_GENERAL = "IGMP_GENERAL"  # Generic multicast group membership
    BROADCAST_REQUIRED = "BROADCAST_REQUIRED"  # Requires subnet broadcast


class NATCompatibility(str, Enum):
    """NAT traversal capability (Tier 2 - Network Infrastructure)."""

    NAT_COMPATIBLE = "NAT_COMPATIBLE"  # Works behind NAT
    NAT_INCOMPATIBLE = "NAT_INCOMPATIBLE"  # Requires public IP
    NAT_WITH_PORT_FORWARDING = "NAT_WITH_PORT_FORWARDING"  # NAT OK if ports forwarded
    STUN_TURN_REQUIRED = "STUN_TURN_REQUIRED"  # WebRTC-style NAT traversal


class LogFormat(str, Enum):
    """Common log formats for SIEM integration (Tier 2)."""

    SYSLOG_RFC5424 = "SYSLOG_RFC5424"  # RFC 5424 syslog
    SYSLOG_RFC3164 = "SYSLOG_RFC3164"  # Legacy syslog
    JSON = "JSON"  # JSON structured logs
    CEF = "CEF"  # Common Event Format
    LEEF = "LEEF"  # Log Event Extended Format
    PLAIN_TEXT = "PLAIN_TEXT"  # Unstructured text


# ============================================================================
# Tier 3 Enums (Advanced - Optional, Expert/Tool-Generated)
# ============================================================================


class IDSSignatureType(str, Enum):
    """IDS/IPS signature formats (Tier 3)."""

    SNORT = "SNORT"  # Snort 2.x/3.x signatures
    SURICATA = "SURICATA"  # Suricata rules
    ZEEK = "ZEEK"  # Zeek (Bro) scripts
    YARA = "YARA"  # YARA rules for file/memory analysis


class SIEMPlatform(str, Enum):
    """SIEM platforms for correlation rules (Tier 3)."""

    SPLUNK = "SPLUNK"  # Splunk Enterprise/Cloud
    SENTINEL = "SENTINEL"  # Microsoft Sentinel
    ELASTIC = "ELASTIC"  # Elastic Security
    QRADAR = "QRADAR"  # IBM QRadar
    ARCSIGHT = "ARCSIGHT"  # Micro Focus ArcSight ESM
    CHRONICLE = "CHRONICLE"  # Google Chronicle SIEM


class RunbookTrigger(str, Enum):
    """Event triggers for SOC runbooks (Tier 4)."""

    FAILED_AUTH = "FAILED_AUTH"  # Authentication failures
    UNAUTHORIZED_ACCESS = "UNAUTHORIZED_ACCESS"  # Access control violations
    CONFIG_CHANGE = "CONFIG_CHANGE"  # Configuration modifications
    ANOMALOUS_TRAFFIC = "ANOMALOUS_TRAFFIC"  # Unusual network patterns
    DEVICE_OFFLINE = "DEVICE_OFFLINE"  # Device unreachable
    FIRMWARE_MISMATCH = "FIRMWARE_MISMATCH"  # Version mismatch detected
    RESOURCE_EXHAUSTION = "RESOURCE_EXHAUSTION"  # CPU/memory/disk exhaustion
    VULNERABILITY_DETECTED = "VULNERABILITY_DETECTED"  # Security scan findings
    MALWARE_DETECTED = "MALWARE_DETECTED"  # Malware/virus detected
    DATA_EXFILTRATION = "DATA_EXFILTRATION"  # Suspicious data transfer


class Signature(BaseModel):
    """
    One party's signature in meta.signatures.

    Vendors, auditors, buyers and other parties each add an independent
    signature. Each one covers the RFC 8785 canonical JSON of the artifact
    (without meta.signatures) together with every field of this entry except
    ``value``, under the context string ``techfacts-artifact-signature-v1``.
    ``techfacts.crypto.signer`` documents the exact signing input.
    """

    algorithm: SignatureAlgorithm = Field(
        ..., description="Cryptographic algorithm used for signature"
    )
    value: str = Field(..., description="Base64-encoded signature (RFC 4648, with padding)")
    public_key_ref: str = Field(
        ...,
        description="Where to get the signer's public key: a URL "
        "(e.g., .well-known/techfacts/pubkey.pem) or sha256:<fingerprint>",
    )
    role: SignerRole = Field(
        ...,
        description="Role of the signing party (vendor, auditor, buyer, integrator, third_party)",
    )
    signer_identity: str = Field(
        ..., description="Email address, DID, or organization identifier of signer"
    )
    timestamp: datetime = Field(..., description="When this signature was created (UTC)")
    public_key_fingerprint: str | None = Field(
        None,
        pattern=r"^[0-9a-fA-F]{64}$",
        description="Hex SHA-256 of the signer's DER SubjectPublicKeyInfo (lowercase when "
        "TechFacts writes it); verifiers use it to pick the matching public key",
    )


class Meta(BaseModel):
    """Metadata and verification information for the artifact."""

    report_uuid: UUID = Field(
        default_factory=uuid4, description="Unique identifier for this TechFacts artifact"
    )
    generated_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC),
        description="Timestamp when this artifact was generated (UTC)",
    )
    assurance_level: AssuranceLevel = Field(
        ...,
        description="Level of verification rigor applied to this artifact",
        json_schema_extra={
            "tier": "core",
            "example": "LAB_VERIFIED",
            "valid_values": ["SELF_ATTESTED", "LAB_VERIFIED", "THIRD_PARTY_AUDITED"],
            "why_we_need_this": "Buyers need to know if security claims are self-assessed or independently verified",
        },
    )
    baseline_standards: list[str] = Field(
        ...,
        min_length=1,
        description="IDs of every baseline this artifact was validated against "
        "(e.g., ['TF_CORE_V1', 'TF_CRYPTO_ASSURANCE_V1'])",
    )
    signatures: list[Signature] = Field(
        default_factory=list,
        description="Independent signatures from the vendor, auditors, buyers and other parties",
    )

    source_image: str | None = Field(
        None, description="Source container image (e.g., 'nginx:latest', 'node:20-alpine')"
    )

    @field_validator("generated_at", mode="before")
    @classmethod
    def parse_datetime(cls, v: Any) -> Any:
        """Parse datetime from string if needed."""
        if isinstance(v, str):
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        return v


def product_display_name(vendor: Any, product_name: Any, version: Any) -> str:
    """Return "Siemens AG S7-1500 v2.9.4" for version "2.9.4" or "V2.9.4".

    A version that starts with neither a digit nor "v" and a digit, such as
    "Rev C", stays as the vendor wrote it.
    """
    version = str(version)
    if version[:1] in ("v", "V") and version[1:2].isdigit():
        version = f"v{version[1:]}"
    elif version[:1].isdigit():
        version = f"v{version}"
    return f"{vendor} {product_name} {version}"


class ProductIdentity(BaseModel):
    """Product identification information."""

    vendor: str = Field(..., min_length=1, description="Vendor/manufacturer name")
    product_name: str = Field(..., min_length=1, description="Product model name or identifier")
    version: str = Field(..., min_length=1, description="Software/firmware version")
    cpe: str | None = Field(None, description="Common Platform Enumeration identifier")
    swid: str | None = Field(None, description="Software Identification (SWID) tag reference")

    def display_name(self) -> str:
        """Vendor, product name and version for reports, with one "v" before the version."""
        return product_display_name(self.vendor, self.product_name, self.version)


class VendorGovernance(BaseModel):
    """Vendor governance and certification information."""

    certifications: list[str] = Field(
        default_factory=list,
        description="Security and compliance certifications (ISO 27001, SOC 2, etc.)",
    )
    privacy_policy: str | None = Field(None, description="Link to GDPR/CCPA privacy policy")
    sdlc_attestation: bool = Field(
        ..., description="Confirms use of secure development lifecycle (SAST/DAST)"
    )
    background_checks: bool | None = Field(
        None, description="Personnel screening for sensitive roles"
    )

    sdlc_practices: list[str] | None = Field(
        None,
        description="Specific SDLC security practices. Example: ['threat_modeling', 'code_review', 'dependency_scanning']",
        json_schema_extra={
            "tier": "extended",
            "examples": [
                "threat_modeling",
                "peer_code_review",
                "sast_in_ci",
                "dependency_scanning",
                "security_training",
                "bug_bounty",
                "red_team_exercises",
            ],
            "why_we_need_this": "Buyers evaluate vendor development security maturity beyond simple attestation",
        },
    )


class Mitigation(BaseModel):
    """Compensating control for a deviation."""

    control: str = Field(
        ..., min_length=1, description="Baseline control ID that failed (e.g., 'TF-CORE-013')"
    )
    description: str = Field(..., min_length=1)


class Deviation(BaseModel):
    """Represents a deviation from baseline requirements.

    Exception-based reporting: only controls that are non-compliant or require
    manual verification are documented as deviations. Silence implies compliance.
    """

    id: str = Field(
        ...,
        pattern=r"^([A-Z_0-9]+-)*[A-Z]+-[A-Z0-9]+-[A-Z0-9.]+$",
        description="Control ID (e.g., TF-CORE-013, TF_CORE_V1-TF-CORE-013, or TF-SL-FR1-CR1.1)",
    )
    requirement: str = Field(
        ..., min_length=1, description="The baseline requirement text that was not met"
    )
    status: DeviationStatus
    justification: str = Field(
        ...,
        min_length=10,
        description="Why this deviation exists (technical or business constraint)",
    )
    mitigation: Mitigation | str | None = Field(
        None,
        description="Compensating control or mitigation strategy. "
        "Can be a structured Mitigation object or a free-text description.",
    )
    risk_level: RiskLevel = Field(
        ...,
        description="Risk severity level for this deviation",
        json_schema_extra={
            "tier": "core",
            "example": "ACCEPTED_LOW",
            "valid_values": ["INFO", "ACCEPTED_LOW", "ACCEPTED_MEDIUM", "CRITICAL", "UNASSESSED"],
            "why_we_need_this": "Risk assessment helps buyers prioritize which deviations matter most",
        },
    )
    notes: str | None = Field(
        None, description="Additional context, reviewer notes, or follow-up actions"
    )

    @model_validator(mode="after")
    def validate_justification(self) -> "Deviation":
        """Ensure every deviation carries a justification that is not blank."""
        if not self.justification.strip():
            raise ValueError("Deviations must include a non-empty justification")
        return self


class TemplateDisclosure(BaseModel):
    """Vendor-provided disclosure for a non-compliant template field.

    Lighter than a Deviation: no strict control ID pattern, no risk_level.
    Used during template parsing to capture vendor explanations before
    the validation engine maps them to specific baseline controls.
    """

    field: str = Field(
        ...,
        min_length=1,
        description="Snake_case field name that was disclosed (e.g., default_credentials_present)",
    )
    section: str = Field(
        default="",
        description="Template section where the field lives (e.g., security, connectivity)",
    )
    reason: str = Field(
        ...,
        min_length=5,
        description="Why this field deviates from best practice",
    )
    mitigation: str | None = Field(
        None,
        description="Compensating control or mitigation strategy",
    )
    control_id: str | None = Field(
        None,
        description="Baseline control ID, populated by the validation engine when matched",
    )


# ============================================================================
# v1.0 SIMPLIFIED HELPER MODELS
# Vendor-friendly, progressive disclosure, tier-based
# ============================================================================


class WirelessCapability(BaseModel):
    """Single wireless technology capability (Tier 1/2 - Simplified).

    Replaces 30+ wifi_*/bluetooth_*/cellular_* fields with unified model.
    Vendors specify as they write marketing specs: "WiFi 6E", "Bluetooth 5.4", etc.
    """

    model_config = ConfigDict(extra="ignore")

    technology: str = Field(
        ...,
        description="Wireless technology type",
        json_schema_extra={
            "tier": "core",
            "examples": ["wifi", "bluetooth", "cellular", "zigbee", "lorawan", "nfc", "uwb"],
            "why_we_need_this": "NetOps needs to know what wireless tech to provision for",
            "common_mistakes": "Don't use technical names like '802.11ax' here - use 'wifi' and put version in version field",
        },
    )

    enabled: bool = Field(
        default=True,
        description="Whether this wireless capability is enabled/present",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Disabled radios don't need spectrum allocation",
        },
    )

    version: str = Field(
        ...,
        description="Human-readable version/standard. Match marketing specs.",
        json_schema_extra={
            "tier": "core",
            "examples": [
                "WiFi 6E (802.11ax)",
                "WiFi 7 (802.11be)",
                "Bluetooth 5.4 LE",
                "5G NR Sub-6GHz",
                "LTE-M Cat-M1",
                "Zigbee 3.0",
                "LoRaWAN 1.0.4",
            ],
            "why_we_need_this": "Procurement teams need to match vendor specs to requirements",
        },
    )

    security_modes: list[str] = Field(
        default_factory=list,
        description="Supported security/encryption modes",
        json_schema_extra={
            "tier": "extended",
            "examples": [
                ["WPA3-SAE", "WPA2-Enterprise"],  # WiFi
                ["Secure Connections", "LESC Pairing"],  # Bluetooth
                ["AES-128-GCM", "ChaCha20-Poly1305"],  # General
            ],
            "why_we_need_this": "Security teams validate minimum encryption standards (WPA3, not WPA2-PSK)",
            "common_mistakes": "Don't list weak modes like WEP or WPA-PSK unless required for legacy compatibility",
        },
    )

    frequency_bands: list[str] = Field(
        default_factory=list,
        description="Supported frequency bands (for RF planning)",
        json_schema_extra={
            "tier": "extended",
            "examples": [
                ["2.4GHz", "5GHz", "6GHz"],  # WiFi
                ["2.4GHz"],  # Bluetooth/Zigbee
                ["Sub-6GHz", "mmWave"],  # 5G
                ["US915", "EU868"],  # LoRaWAN
            ],
            "why_we_need_this": "NetOps needs this for channel planning and interference analysis",
        },
    )

    regulatory_domain: str | None = Field(
        None,
        description="Regional regulatory certification required",
        json_schema_extra={
            "tier": "extended",
            "examples": ["US (FCC)", "EU (CE)", "Japan (MIC)", "China (SRRC)"],
            "why_we_need_this": "Determines if device can legally operate in deployment region",
        },
    )

    notes: str | None = Field(
        None,
        description="Free-text for edge cases, special requirements, or clarifications",
        json_schema_extra={
            "tier": "advanced",
            "examples": [
                "Requires external antenna for industrial environments",
                "WiFi 6E only works in countries with 6GHz allocation",
                "Cellular module requires carrier-specific firmware",
            ],
        },
    )


#: Remote endpoint values that name every address
ANY_ADDRESS = frozenset({"*", "any", "0.0.0.0/0", "::/0", "internet"})


def is_any_address(endpoint: object) -> bool:
    """True when a network rule's remote endpoint allows every address.

    Letter case and surrounding spaces do not matter, so "Any" and " * "
    count. A rule without an endpoint counts too: NetworkRequirement records
    "*" for it.
    """
    if endpoint is None:
        return True
    text = str(endpoint).strip().lower()
    return not text or text in ANY_ADDRESS


def covers_direction(direction: object, wanted: str) -> bool:
    """True when a network rule with this direction carries ``wanted`` traffic.

    ``wanted`` is "inbound" or "outbound". A "both" rule carries each. Letter
    case and surrounding spaces do not matter.
    """
    return str(direction or "").strip().lower() in (wanted, "both")


class NetworkRequirement(BaseModel):
    """Single network connectivity requirement (Tier 1/2 - Intent-focused).

    Replaces IngressRule/EgressRule complex nested objects.
    Vendors describe "what the device needs to talk to" not firewall ACLs.
    """

    model_config = ConfigDict(extra="ignore")

    direction: str = Field(
        ...,
        description="Traffic direction from device perspective",
        json_schema_extra={
            "tier": "core",
            "examples": ["inbound", "outbound", "both"],
            "why_we_need_this": "Firewall teams need to know if device accepts connections or initiates them",
            "common_mistakes": "'inbound' means OTHER devices connect TO this device",
        },
    )

    port_range: str = Field(
        ...,
        description="Port or port range. Use 'any' for variable ports.",
        json_schema_extra={
            "tier": "core",
            "examples": ["443", "8000-8100", "1024-65535", "any"],
            "why_we_need_this": "Firewall ACL generation",
            "pattern": r"^(\d+(-\d+)?|any)$",
        },
    )

    protocol: str = Field(
        default="TCP",
        description="Network protocol",
        json_schema_extra={
            "tier": "core",
            "examples": ["TCP", "UDP", "ICMP", "SCTP"],
            "why_we_need_this": "Firewall rules are protocol-specific",
        },
    )

    remote_endpoint: str = Field(
        default="*",
        description=(
            "Source of an inbound rule, destination of an outbound rule: an IP, CIDR "
            "or hostname. '*' (the default) means any address"
        ),
        json_schema_extra={
            "tier": "extended",
            "examples": [
                "10.0.0.0/8",  # Private network only
                "192.168.1.10",  # Specific device
                "api.example.com",  # Cloud endpoint
                "pool.ntp.org",  # Public service
            ],
            "why_we_need_this": "Determines if device needs internet access or stays on local network",
            "validation_baseline": "TF_NETWORK_INTENT_V1",
            "if_value_is": {
                "*, any, 0.0.0.0/0, ::/0 or internet": (
                    "Any address: TF-NET-002 fails an inbound management port open to it, "
                    "and TF-NET-003 fails an outbound rule to it"
                )
            },
        },
    )

    purpose: str = Field(
        ...,
        description="Business purpose of this network requirement",
        json_schema_extra={
            "tier": "core",
            "examples": [
                "HTTPS management interface",
                "Modbus TCP to PLC master",
                "NTP time synchronization",
                "MQTT telemetry to AWS IoT Core",
                "DNS resolution",
            ],
            "why_we_need_this": "Security teams need to understand intent to approve firewall changes",
            "common_mistakes": "Don't just say 'communication' - be specific about WHAT communicates",
        },
    )

    business_critical: bool = Field(
        default=True,
        description="If false, degraded operation acceptable if blocked",
        json_schema_extra={
            "tier": "extended",
            "examples": [True, False],
            "why_we_need_this": "Helps prioritize firewall rule implementation and troubleshooting",
        },
    )

    frequency: str | None = Field(
        None,
        description="How often this connection is used",
        json_schema_extra={
            "tier": "advanced",
            "examples": ["continuous", "on-demand", "periodic (every 5 min)", "startup-only"],
            "why_we_need_this": "Helps SOC teams distinguish normal behavior from anomalies",
        },
    )

    behavior_type: str | None = Field(
        None,
        description="Network behavior category for SOC analysis",
        json_schema_extra={
            "tier": "advanced",
            "examples": [
                "WEB_SERVICE",
                "INDUSTRIAL_PROTOCOL",
                "TIME_SYNC",
                "UPDATE_SERVICE",
                "DATABASE",
                "FILE_TRANSFER",
                "REMOTE_MANAGEMENT",
                "AUTHENTICATION",
                "LOG_SHIPPING",
                "MONITORING",
                "OTHER",
            ],
            "why_we_need_this": "Enables behavioral anomaly detection - SOC can identify unexpected protocol usage",
            "common_mistakes": "Don't confuse with 'purpose' - this is HOW it behaves, purpose is WHY",
        },
    )

    authentication_method: str | None = Field(
        None,
        description="How this connection authenticates",
        json_schema_extra={
            "tier": "advanced",
            "examples": ["certificate", "password", "token", "none", "api_key"],
            "why_we_need_this": "Security teams validate authentication strength",
        },
    )

    encryption_method: str | None = Field(
        None,
        description="Encryption used for this connection",
        json_schema_extra={
            "tier": "advanced",
            "examples": ["TLS 1.3", "TLS 1.2", "IPsec", "none", "proprietary"],
            "why_we_need_this": "Identifies unencrypted connections that need protection (TF-NET-008)",
        },
    )

    # Phase 4: Extended Metadata Fields
    data_classification: str | None = Field(
        None,
        description="Sensitivity level of data transmitted over this connection",
        json_schema_extra={
            "tier": "advanced",
            "examples": ["public", "internal", "confidential", "restricted"],
            "why_we_need_this": "Ensures encryption strength matches data sensitivity (TF-NET-008)",
            "validation_baseline": "TF_NETWORK_INTENT_V1",
        },
    )

    max_connections: int | None = Field(
        None,
        description="Expected maximum concurrent connections for this network requirement",
        json_schema_extra={
            "tier": "advanced",
            "examples": [1, 10, 100, 1000],
            "why_we_need_this": "Resource planning, DDoS risk assessment, and capacity validation (TF-NET-009)",
        },
    )

    bandwidth_requirement: str | None = Field(
        None,
        description="Expected bandwidth usage for this connection",
        json_schema_extra={
            "tier": "advanced",
            "examples": [
                "low (<1Mbps)",
                "medium (1-10Mbps)",
                "high (10-100Mbps)",
                "very-high (>100Mbps)",
            ],
            "why_we_need_this": "Network capacity planning and traffic engineering",
        },
    )

    fallback_behavior: str | None = Field(
        None,
        description="System behavior if this connection is blocked or unavailable",
        json_schema_extra={
            "tier": "advanced",
            "examples": ["degrade", "fail-closed", "fail-open", "retry", "alert-only"],
            "why_we_need_this": "Understanding resilience and graceful degradation capabilities",
        },
    )

    @field_validator("direction", mode="before")
    @classmethod
    def _lower_case_direction(cls, value: Any) -> Any:
        """Record "Inbound" as "inbound", so every reader of the artifact matches it."""
        return value.strip().lower() if isinstance(value, str) else value


class IndustrialProtocol(BaseModel):
    """Single industrial/OT protocol capability (Tier 2/3 - ICS/SCADA).

    Simplified from IndustrialProtocolsProfile with less granularity.
    """

    model_config = ConfigDict(extra="ignore")

    protocol: str = Field(
        ...,
        description="Industrial protocol name",
        json_schema_extra={
            "tier": "extended",
            "examples": [
                "Modbus TCP",
                "Modbus RTU",
                "BACnet/IP",
                "BACnet MS/TP",
                "PROFINET",
                "EtherNet/IP",
                "OPC UA",
                "DNP3",
                "IEC 61850",
                "MQTT (industrial)",
                "CoAP",
            ],
            "why_we_need_this": "ICS security teams need to know what OT protocols are exposed",
        },
    )

    enabled: bool = Field(default=True, description="Whether this protocol is enabled")

    role: str = Field(
        ...,
        description="Device role in protocol communication",
        json_schema_extra={
            "tier": "extended",
            "examples": ["master", "slave", "client", "server", "both", "gateway"],
            "why_we_need_this": "Determines attack surface (servers are targets, clients less so)",
        },
    )

    security_enabled: bool = Field(
        default=False,
        description="Whether security/encryption is enabled for this protocol",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Many industrial protocols transmit unencrypted (Modbus, BACnet)",
            "if_false_expect": "Deviation required with mitigation (network segmentation, VPN)",
        },
    )

    authentication_required: bool = Field(
        default=False,
        description="Whether authentication is required for protocol access",
        json_schema_extra={
            "tier": "extended",
            "if_false_expect": "High risk - anonymous industrial protocol access",
        },
    )

    notes: str | None = Field(
        None, description="Protocol-specific details (certificate policies, security mode, etc.)"
    )


class IngressRule(BaseModel):
    """Network ingress (listening port) rule."""

    port: int = Field(
        ..., ge=1, le=65535, description="TCP/UDP port number that the system listens on (1-65535)"
    )
    proto: Protocol = Field(
        ...,
        description="Network protocol (TCP, UDP, or ICMP)",
        json_schema_extra={"tier": "core", "valid_values": ["TCP", "UDP", "ICMP"]},
    )
    source: str | None = None
    purpose: str = Field(
        ...,
        min_length=1,
        description="Business purpose for this listening port (e.g., 'HTTPS API', 'OPC UA Server')",
    )


class EgressRule(BaseModel):
    """Network egress (outbound connection) rule."""

    dest: str = Field(..., min_length=1, description="Destination IP, CIDR, or hostname")
    port: int = Field(..., ge=1, le=65535, description="TCP/UDP port number (1-65535)")
    proto: Protocol = Field(
        ...,
        description="Network protocol (TCP, UDP, or ICMP)",
        json_schema_extra={"tier": "core", "valid_values": ["TCP", "UDP", "ICMP"]},
    )
    purpose: str = Field(
        ..., min_length=1, description="Business purpose of this outbound connection"
    )

    @field_validator("dest")
    @classmethod
    def no_wildcard_dest(cls, v: str) -> str:
        """Ensure destination is not a wildcard (violates TF-NET-003 control)."""
        wildcards = ["*", "0.0.0.0/0", "::/0", "any"]
        if v.lower() in wildcards:
            raise ValueError(
                f"Wildcard destination '{v}' not allowed. Specify explicit FQDN or IP range."
            )
        return v


class NetworkBehavior(BaseModel):
    """Runtime network behavior pattern - captures periodic/scheduled communications.

    Example: Device sends telemetry to cloud every 5 minutes, health checks every 30 seconds.
    This is critical for firewall rule optimization and understanding actual network posture.
    """

    behavior_type: BehaviorType = Field(..., description="Category of network behavior")
    dest: str = Field(
        ..., min_length=1, description="Destination endpoint (FQDN, IP, or service identifier)"
    )
    port: int = Field(..., ge=1, le=65535, description="Destination port")
    proto: Protocol
    frequency: BehaviorFrequency = Field(..., description="How often this behavior occurs")
    interval_seconds: int | None = Field(
        None,
        ge=1,
        description="For PERIODIC behaviors: interval in seconds (e.g., 300 for 5min, 30 for 30sec)",
    )
    data_volume_per_event: str | None = Field(
        None, description="Approximate data transferred per event (e.g., '50KB', '2MB')"
    )
    purpose: str = Field(
        ...,
        min_length=1,
        description="Business purpose of this behavior (e.g., 'Send metrics to CloudWatch', 'Check Redis health')",
    )
    can_be_disabled: bool = Field(
        default=False, description="Can this behavior be disabled via configuration?"
    )
    required_for_operation: bool = Field(
        default=True, description="Is this behavior required for core functionality?"
    )

    @field_validator("dest")
    @classmethod
    def no_wildcard_dest(cls, v: str) -> str:
        """Ensure destination is not a wildcard."""
        wildcards = ["*", "0.0.0.0/0", "::/0", "any"]
        if v.lower() in wildcards:
            raise ValueError(
                f"Wildcard destination '{v}' not allowed. Specify explicit FQDN or IP range."
            )
        return v

    @model_validator(mode="after")
    def validate_periodic_interval(self) -> "NetworkBehavior":
        """Ensure PERIODIC behaviors have interval specified."""
        if self.frequency == BehaviorFrequency.PERIODIC and self.interval_seconds is None:
            raise ValueError(
                "PERIODIC behaviors must specify interval_seconds (e.g., 300 for 5 minutes)"
            )
        if self.frequency != BehaviorFrequency.PERIODIC and self.interval_seconds is not None:
            raise ValueError(
                f"interval_seconds only valid for PERIODIC behaviors, not {self.frequency}"
            )
        return self


class FirewallGuidance(BaseModel):
    """Simplified firewall configuration guidance (Tier 2 - vendor-friendly).

    Vendors answer simple questions (allow public internet? admin only?).
    Security teams use this to generate full firewall rules.
    """

    ingress_restrictions: dict[str, NetworkRestriction] | None = Field(
        None,
        description="Source restrictions per port (e.g., {'port_8883': 'PRIVATE_NETWORKS_ONLY'})",
    )
    egress_restrictions: dict[str, EgressRequirement] | None = Field(
        None,
        description="Egress requirements per behavior (e.g., {'telemetry': 'INTERNET_REQUIRED'})",
    )
    recommended_zones: dict[str, FirewallZone] | None = Field(
        None, description="Recommended firewall zones (e.g., {'device': 'DMZ', 'admin': 'MGMT'})"
    )


class DHCPOptions(BaseModel):
    """DHCP options required for device operation (Tier 2 - Network Infrastructure)."""

    model_config = ConfigDict(extra="ignore")

    option_66_tftp_server: str | None = Field(
        None,
        description="TFTP server hostname/IP (Option 66) for boot config. "
        "Example: 'tftp.example.com' or '192.168.1.100'",
    )
    option_42_ntp_servers: list[str] | None = Field(
        None, description="NTP server IPs (Option 42). Example: ['129.6.15.28', '129.6.15.29']"
    )
    option_15_domain_name: str | None = Field(
        None, description="DNS domain name (Option 15). Example: 'iot.example.com'"
    )
    option_6_dns_servers: list[str] | None = Field(
        None, description="DNS server IPs (Option 6). Example: ['8.8.8.8', '8.8.4.4']"
    )
    option_67_bootfile_name: str | None = Field(
        None,
        description="Boot filename (Option 67) for PXE/network boot. "
        "Example: 'pxelinux.0' or 'config.xml'",
    )
    option_43_vendor_specific: str | None = Field(
        None,
        description="Vendor-specific information (Option 43). Hex or string format. "
        "Example: '0x01:04:c0:a8:01:0a' (Cisco WLC IP)",
    )
    custom_options: dict[str, str] | None = Field(
        None,
        description="Other DHCP options required. Key=option number, value=description. "
        "Example: {'150': 'TFTP server (Cisco alternative)', '160': 'Captive portal URL'}",
    )


class DNSRequirements(BaseModel):
    """DNS configuration requirements (Tier 2 - Network Infrastructure)."""

    model_config = ConfigDict(extra="ignore")

    requires_dns: bool = Field(default=True, description="Does device require DNS resolution?")
    requires_reverse_dns: bool = Field(
        default=False, description="Does device require PTR records (reverse DNS)?"
    )
    split_horizon_dns_required: bool | None = Field(
        None, description="Requires split-horizon DNS (different internal vs external resolution)?"
    )
    custom_dns_servers: list[str] | None = Field(
        None,
        description="Specific DNS servers required (not from DHCP). "
        "Example: ['1.1.1.1', '1.0.0.1'] for Cloudflare",
    )
    dns_search_domains: list[str] | None = Field(
        None, description="DNS search suffixes. Example: ['internal.corp', 'devices.corp']"
    )
    dnssec_required: bool = Field(default=False, description="Requires DNSSEC validation?")


class QoSRequirements(BaseModel):
    """Quality of Service and traffic prioritization (Tier 2 - Network Infrastructure)."""

    model_config = ConfigDict(extra="ignore")

    dscp_marking_required: int | None = Field(
        None,
        ge=0,
        le=63,
        description="Required DSCP value for traffic prioritization. "
        "Examples: 46=EF (voice), 34=AF41 (video), 0=BE (best effort)",
    )
    bandwidth_guarantee_required: str | None = Field(
        None, description="Minimum bandwidth guarantee. Example: '100Mbps', '1Gbps'"
    )
    latency_sensitive: bool = Field(
        default=False, description="Is traffic latency-sensitive? (VoIP, real-time control)"
    )
    jitter_tolerance_ms: int | None = Field(
        None, ge=0, description="Maximum acceptable jitter in milliseconds. Example: 30 (for VoIP)"
    )


class NetworkInfrastructure(BaseModel):
    """Layer 3/4 network infrastructure requirements (Tier 2 - v1.0).

    Answers NetOps 'Day 0' configuration questions: IP assignment, DHCP options,
    multicast, NAT compatibility, MTU, DNS requirements.

    **Vendor Workflow:**
    1. Answer simple questions (DHCP or static? IPv4 or IPv6?)
    2. Specify any special DHCP options needed
    3. Indicate multicast/NAT/QoS requirements

    **NetOps Use Case:**
    - Auto-configure IPAM reservations
    - Generate DHCP server configurations
    - Plan network segmentation (multicast zones, NAT boundaries)
    - Configure QoS policies
    """

    model_config = ConfigDict(extra="ignore")

    # IP Assignment
    ip_assignment_method: IPAssignmentMethod = Field(
        ..., description="How device obtains IP address (DHCP, static, etc.)"
    )
    ip_protocol_support: IPProtocolSupport = Field(
        default=IPProtocolSupport.IPV4_ONLY, description="IPv4, IPv6, or dual-stack support"
    )
    static_ip_required_reason: str | None = Field(
        None,
        description="If STATIC_REQUIRED: Why? (e.g., 'Hardcoded in firmware', 'Certificate pinned to IP')",
    )

    # DHCP Configuration
    dhcp_options: DHCPOptions | None = Field(
        None,
        description="DHCP options required for device to function. "
        "Leave None if standard DHCP (IP + gateway + DNS) is sufficient.",
    )
    dhcp_client_identifier: str | None = Field(
        None,
        description="Custom DHCP client identifier (if not MAC address). "
        "Example: 'serial-12345' for reservation matching",
    )

    # Routing & Forwarding
    requires_ip_forwarding: bool = Field(
        default=False, description="Does device act as router/gateway? (ip_forward=1)"
    )
    default_gateway_required: bool = Field(
        default=True,
        description="Does device require default gateway? (False for isolated networks)",
    )

    # Multicast & Broadcast
    multicast_requirement: MulticastRequirement | None = Field(
        None,
        description="Multicast/broadcast usage (mDNS, SSDP, IGMP). "
        "None means no multicast/broadcast needed.",
    )
    multicast_groups: list[str] | None = Field(
        None,
        description="Specific multicast group IPs if IGMP_GENERAL. "
        "Example: ['239.255.255.250'] (SSDP)",
    )

    # NAT Compatibility
    nat_compatibility: NATCompatibility = Field(
        default=NATCompatibility.NAT_COMPATIBLE, description="Can device function behind NAT?"
    )
    nat_port_forwarding_required: list[int] | None = Field(
        None, description="If NAT_WITH_PORT_FORWARDING: which ports? Example: [8883, 443]"
    )

    # MTU & Jumbo Frames
    mtu_requirement: int = Field(
        default=1500,
        ge=576,
        le=9000,
        description="Maximum Transmission Unit (bytes). Standard=1500, Jumbo=9000",
    )
    requires_jumbo_frames: bool = Field(
        default=False,
        description="Requires MTU >1500? (typically for high-throughput storage/video)",
    )

    # DNS Requirements
    dns_requirements: DNSRequirements | None = Field(
        None, description="DNS configuration requirements. None means standard DNS is fine."
    )

    # QoS & Traffic Prioritization
    qos_requirements: QoSRequirements | None = Field(
        None, description="Quality of Service requirements. None means best-effort is acceptable."
    )

    # VLAN Support
    vlan_capable: bool = Field(
        default=False, description="Does device support IEEE 802.1Q VLAN tagging?"
    )
    native_vlan_id: int | None = Field(
        None, ge=1, le=4094, description="If VLAN-capable: default/native VLAN ID. Example: 100"
    )

    # Link-Local Addressing
    uses_link_local_addressing: bool = Field(
        default=False, description="Uses link-local addresses (169.254.x.x / fe80::)?"
    )

    # Additional Notes
    infrastructure_notes: str | None = Field(
        None,
        description="Additional NetOps guidance (e.g., 'Device MAC must be whitelisted in DHCP', "
        "'Requires separate management VLAN')",
    )


# ========================================
# NEW COMPREHENSIVE PROFILES (v4.4)
# ========================================


# Wireless/Radio Enums
class WiFiStandard(str, Enum):
    """IEEE 802.11 WiFi standards."""

    WIFI_4_80211N = "802.11n"  # WiFi 4 (2.4/5 GHz)
    WIFI_5_80211AC = "802.11ac"  # WiFi 5 (5 GHz)
    WIFI_6_80211AX = "802.11ax"  # WiFi 6/6E (2.4/5/6 GHz)
    WIFI_7_80211BE = "802.11be"  # WiFi 7 (2.4/5/6 GHz)
    WIFI_LEGACY_80211A = "802.11a"  # Legacy (5 GHz)
    WIFI_LEGACY_80211B = "802.11b"  # Legacy (2.4 GHz)
    WIFI_LEGACY_80211G = "802.11g"  # Legacy (2.4 GHz)


class WiFiFrequencyBand(str, Enum):
    """WiFi frequency bands."""

    BAND_2_4_GHZ = "2.4GHz"
    BAND_5_GHZ = "5GHz"
    BAND_6_GHZ = "6GHz"  # WiFi 6E


class WiFiSecurityMode(str, Enum):
    """WiFi security/encryption modes."""

    OPEN = "OPEN"  # No encryption
    WEP = "WEP"  # Deprecated, insecure
    WPA_PSK = "WPA-PSK"  # WPA Personal
    WPA2_PSK = "WPA2-PSK"  # WPA2 Personal (AES)
    WPA3_PSK = "WPA3-PSK"  # WPA3 Personal (SAE)
    WPA2_ENTERPRISE = "WPA2-Enterprise"  # 802.1X
    WPA3_ENTERPRISE = "WPA3-Enterprise"  # 802.1X with stronger crypto


class BluetoothVersion(str, Enum):
    """Bluetooth versions."""

    BT_4_0 = "4.0"  # First BLE
    BT_4_1 = "4.1"
    BT_4_2 = "4.2"
    BT_5_0 = "5.0"  # Long range, 2Mbps
    BT_5_1 = "5.1"  # Direction finding
    BT_5_2 = "5.2"  # LE Audio
    BT_5_3 = "5.3"
    BT_5_4 = "5.4"


class BluetoothProfile(str, Enum):
    """Common Bluetooth profiles."""

    GATT = "GATT"  # Generic Attribute Profile (BLE)
    SPP = "SPP"  # Serial Port Profile
    A2DP = "A2DP"  # Advanced Audio Distribution
    HFP = "HFP"  # Hands-Free Profile
    HID = "HID"  # Human Interface Device
    AVRCP = "AVRCP"  # Audio/Video Remote Control


class CellularTechnology(str, Enum):
    """Cellular technologies."""

    LTE_CAT_M1 = "LTE-M"  # Cat-M1 (IoT)
    LTE_CAT_NB1 = "NB-IoT"  # NB-IoT
    LTE_CAT_1 = "LTE Cat-1"
    LTE_CAT_4 = "LTE Cat-4"
    FIVEG_NR = "5G NR"  # 5G New Radio


# Authentication/PKI Enums
class EAPMethod(str, Enum):
    """802.1X EAP authentication methods."""

    EAP_TLS = "EAP-TLS"  # Certificate-based
    EAP_TTLS = "EAP-TTLS"  # Tunneled TLS
    PEAP = "PEAP"  # Protected EAP
    EAP_FAST = "EAP-FAST"  # Cisco
    EAP_SIM = "EAP-SIM"  # SIM card auth
    EAP_AKA = "EAP-AKA"  # UMTS auth


class CertificateValidation(str, Enum):
    """Certificate validation methods."""

    OCSP = "OCSP"  # Online Certificate Status Protocol
    CRL = "CRL"  # Certificate Revocation List
    OCSP_STAPLING = "OCSP_STAPLING"
    NONE = "NONE"  # No revocation checking


# Physical Security Enums
class TPMVersion(str, Enum):
    """Trusted Platform Module versions."""

    TPM_1_2 = "TPM 1.2"
    TPM_2_0 = "TPM 2.0"


class FIPSLevel(str, Enum):
    """FIPS 140-2/3 certification levels."""

    LEVEL_1 = "Level 1"  # Software crypto, no physical security
    LEVEL_2 = "Level 2"  # Tamper-evident seals
    LEVEL_3 = "Level 3"  # Tamper-detection, zeroization
    LEVEL_4 = "Level 4"  # Active tamper response


# Industrial Protocol Enums
class ModbusVariant(str, Enum):
    """Modbus protocol variants."""

    MODBUS_TCP = "Modbus TCP"
    MODBUS_RTU = "Modbus RTU"  # Serial
    MODBUS_ASCII = "Modbus ASCII"


class BACnetTransport(str, Enum):
    """BACnet transport protocols."""

    BACNET_IP = "BACnet/IP"
    BACNET_MSTP = "BACnet MS/TP"  # Master-Slave/Token-Passing
    BACNET_ETHERNET = "BACnet/Ethernet"


# Power/Environmental Enums
class PoEStandard(str, Enum):
    """Power over Ethernet standards."""

    POE_802_3AF = "802.3af"  # 15.4W
    POE_PLUS_802_3AT = "802.3at"  # 30W
    POE_PLUS_PLUS_802_3BT_TYPE3 = "802.3bt Type 3"  # 60W
    POE_PLUS_PLUS_802_3BT_TYPE4 = "802.3bt Type 4"  # 100W


class IPRating(str, Enum):
    """Ingress Protection (IP) ratings."""

    IP20 = "IP20"  # Indoor, no protection
    IP54 = "IP54"  # Dust protected, splash resistant
    IP65 = "IP65"  # Dust tight, water jets
    IP66 = "IP66"  # Dust tight, powerful water jets
    IP67 = "IP67"  # Dust tight, immersion 1m
    IP68 = "IP68"  # Dust tight, continuous immersion


# Time Sync Enums
class TimeSyncProtocol(str, Enum):
    """Time synchronization protocols."""

    NTP = "NTP"  # Network Time Protocol
    SNTP = "SNTP"  # Simple NTP
    PTP_IEEE_1588 = "PTP (IEEE 1588)"  # Precision Time Protocol
    GPS = "GPS"  # GPS time source
    GNSS = "GNSS"  # Global Navigation Satellite System


# Management Protocol Enums
class ManagementProtocol(str, Enum):
    """Device management protocols."""

    SNMP_V1 = "SNMPv1"
    SNMP_V2C = "SNMPv2c"
    SNMP_V3 = "SNMPv3"  # Encrypted
    NETCONF = "NETCONF"
    RESTCONF = "RESTCONF"
    GRPC = "gRPC"
    REDFISH = "Redfish"  # DMTF standard
    TR_069 = "TR-069"  # CPE WAN Management (ISP devices)


# ========================================
# v1.0 CONSOLIDATED PROFILE MODELS
# Progressive Disclosure: Core (Tier 1) → Extended (Tier 2) → Advanced (Tier 3)
# ========================================


class ConnectivityProfile(BaseModel):
    """Network and communication requirements for your device.

    Describes how your device connects and communicates - including wired network, wireless technologies,
    and industrial protocols. Essential for network planning, firewall configuration, and deployment.

    **Completion tiers:**
    - Tier 1 (Core): Basic network requirements - does it need network? What ports? (~10 min)
    - Tier 2 (Extended): Wireless capabilities, detailed network rules (~20 min)
    - Tier 3 (Advanced): Industrial protocols, advanced networking (often auto-detected) (~30 min)
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    # ========== TIER 1: CORE (Required) ==========

    network_required: bool = Field(
        default=True,
        description="Does this device require network connectivity to function?",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Air-gapped devices skip network validation entirely",
            "examples": [True, False],
            "if_false": "All network_* and wireless_* fields can be skipped",
        },
    )

    network_requirements: list[NetworkRequirement] = Field(
        default_factory=list,
        description="What ports/protocols does this device need? (Replaces ingress/egress rules)",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Firewall teams use this to generate ACLs",
            "validation_baseline": "TF_NETWORK_INTENT_V1",
            "common_mistakes": "Don't list discovered ports - list INTENDED connectivity",
            "examples": [
                {
                    "direction": "inbound",
                    "port_range": "443",
                    "protocol": "TCP",
                    "remote_endpoint": "10.20.0.0/24",
                    "purpose": "HTTPS management interface",
                    "business_critical": True,
                },
                {
                    "direction": "outbound",
                    "port_range": "123",
                    "protocol": "UDP",
                    "remote_endpoint": "pool.ntp.org",
                    "purpose": "NTP time synchronization",
                    "business_critical": True,
                },
            ],
        },
    )

    # ========== TIER 2: EXTENDED (Common) ==========

    wireless_capabilities: list[WirelessCapability] = Field(
        default_factory=list,
        description="Wireless technologies present (WiFi, Bluetooth, Cellular, etc.)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "NetOps needs to provision spectrum, Security validates encryption modes",
            "replaces": "30+ wifi_*/bluetooth_*/cellular_* fields from v4.4",
            "examples": [
                {
                    "technology": "wifi",
                    "enabled": True,
                    "version": "WiFi 6E (802.11ax)",
                    "security_modes": ["WPA3-SAE", "WPA2-Enterprise"],
                    "frequency_bands": ["2.4GHz", "5GHz", "6GHz"],
                    "regulatory_domain": "US (FCC)",
                },
                {
                    "technology": "bluetooth",
                    "enabled": True,
                    "version": "Bluetooth 5.4 LE",
                    "security_modes": ["Secure Connections"],
                    "frequency_bands": ["2.4GHz"],
                },
            ],
        },
    )

    allows_unrestricted_outbound: bool = Field(
        default=False,
        description="Does device need 0.0.0.0/0 egress (any outbound destination)?",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Firewall teams need to know whether the device must reach any outbound destination",
            "if_true_expect": "Deviation required explaining why device can't use specific destinations",
        },
    )

    ip_assignment_method: str | None = Field(
        None,
        description="How does device obtain IP address?",
        json_schema_extra={
            "tier": "extended",
            "examples": ["DHCP", "Static", "DHCP with static fallback", "Link-local only"],
            "why_we_need_this": "NetOps needs to know if DHCP reservations or static assignments required",
        },
    )

    ipv6_supported: bool = Field(
        default=False,
        description="Does device support IPv6?",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Some networks are IPv6-only (especially cloud environments)",
            "if_false": "May not work in IPv6-only networks",
        },
    )

    # ========== TIER 3: ADVANCED (Edge Cases) ==========

    industrial_protocols: list[IndustrialProtocol] = Field(
        default_factory=list,
        description="Industrial/OT protocols (Modbus, BACnet, OPC UA, etc.)",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "ICS security teams validate OT protocol security",
            "examples": [
                {
                    "protocol": "Modbus TCP",
                    "enabled": True,
                    "role": "slave",
                    "security_enabled": False,
                    "authentication_required": False,
                    "notes": "Mitigated by network segmentation - VLAN 100 only",
                },
                {
                    "protocol": "OPC UA",
                    "enabled": True,
                    "role": "server",
                    "security_enabled": True,
                    "authentication_required": True,
                    "notes": "Using Security Policy: Basic256Sha256 with certificate authentication",
                },
            ],
        },
    )

    multicast_required: bool = Field(
        default=False,
        description="Does device use multicast/broadcast (mDNS, SSDP, etc.)?",
        json_schema_extra={
            "tier": "advanced",
            "examples": [True, False],
            "why_we_need_this": "Some networks block multicast for security",
            "if_true": "Specify purpose (e.g., 'mDNS for local discovery')",
        },
    )

    multicast_purpose: str | None = Field(
        None,
        description="Why multicast is needed",
        json_schema_extra={
            "tier": "advanced",
            "examples": [
                "mDNS service discovery",
                "SSDP UPnP discovery",
                "PTP time sync",
                "IGMP streaming",
            ],
        },
    )

    nat_compatible: bool = Field(
        default=True,
        description="Can device operate behind NAT?",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "Determines if public IP or NAT traversal (STUN/TURN) needed",
            "if_false": "Requires public IP or specific port forwarding",
        },
    )

    firewall_zone_recommendation: str | None = Field(
        None,
        description="Recommended firewall zone placement",
        json_schema_extra={
            "tier": "advanced",
            "examples": ["DMZ", "Internal", "Management", "OT", "Critical Infrastructure"],
            "why_we_need_this": "Helps NetOps place device in correct network segment",
        },
    )

    # TCA Section 7: Remote Access Controls
    vpn_required: bool = Field(
        default=False,
        description="Requires VPN for remote management or access",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Security assessments need to know if remote access traverses untrusted networks",
        },
    )

    remote_access_methods: list[str] | None = Field(
        None,
        description="Supported remote access methods. Example: ['VPN', 'SSH', 'RDP', 'HTTPS management portal']",
        json_schema_extra={
            "tier": "extended",
            "examples": [
                "vpn_ipsec",
                "vpn_wireguard",
                "ssh",
                "rdp",
                "https_portal",
                "zero_trust_ztna",
            ],
            "why_we_need_this": "Network security teams need to approve remote access methods and configure firewall rules",
        },
    )

    network_segmentation_required: bool = Field(
        default=False,
        description="Device requires dedicated network segment (VLAN, subnet, or microsegmentation)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "OT/IoT devices often require isolation from corporate network per IEC 62443",
        },
    )

    supports_802_1x: bool | None = Field(
        None,
        description="Device authenticates to the switch port with IEEE 802.1X",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "NetOps decides between 802.1X and MAC authentication bypass for the port",
        },
    )

    supports_macsec: bool | None = Field(
        None,
        description="Device encrypts the Ethernet link with IEEE 802.1AE MACsec",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Link-layer encryption decides whether the switch needs a MACsec policy",
        },
    )

    supports_ipsec: bool | None = Field(
        None,
        description="Device can protect its IP traffic with IPsec",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Network teams can tunnel management or site-to-site traffic over IPsec",
        },
    )

    notes: str | None = Field(
        None, description="Additional connectivity notes, special requirements, or clarifications"
    )

    # =========================================================================
    # INFRASTRUCTURE GUIDANCE (consolidated from NetworkInfrastructure - Tier 3)
    # =========================================================================

    infrastructure: "NetworkInfrastructure | None" = Field(
        None,
        description="Layer 3/4 network infrastructure requirements (IP assignment, DHCP, DNS, QoS, VLAN). "
        "Tier 3 — typically completed by network engineers, not vendors.",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "NetOps 'Day 0' configuration: auto-configure IPAM, DHCP, QoS policies",
        },
    )


# =============================================================================
# SECURITY PROFILE HELPER MODELS (v4.5)
# =============================================================================


class Certificate(BaseModel):
    """X.509 certificate details from CBOM.

    Only the subject is required. A field the CBOM does not state stays absent;
    TechFacts does not fill in a default date, key size or algorithm.
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    subject: str = Field(
        ...,
        description="Certificate subject (CN, O, OU)",
        json_schema_extra={"tier": "extended", "example": "CN=s7-1500.siemens.local"},
    )

    issuer: str | None = Field(
        None,
        description="Certificate issuer/CA. Absent when the CBOM does not state it.",
        json_schema_extra={"tier": "extended", "example": "CN=Siemens Industrial CA"},
    )

    not_before: datetime | None = Field(
        None,
        alias="notBefore",
        description="Certificate validity start date. Absent when the CBOM does not state it.",
        json_schema_extra={"tier": "extended", "example": "2025-01-01T00:00:00Z"},
    )

    not_after: datetime | None = Field(
        None,
        alias="notAfter",
        description=(
            "Certificate expiration date. Absent when the CBOM does not state it; "
            "readers must treat such a certificate as undated, not as valid."
        ),
        json_schema_extra={
            "tier": "extended",
            "example": "2030-01-01T00:00:00Z",
            "why_we_need_this": "Certificate expiration tracking for renewal planning",
        },
    )

    signature_algorithm: str | None = Field(
        None,
        alias="signatureAlgorithm",
        description=(
            "Name of the signature algorithm: the name of the CBOM component that "
            "certificateProperties.signatureAlgorithmRef points to."
        ),
        json_schema_extra={"tier": "extended", "example": "ECDSA with SHA-256"},
    )

    key_size: int | None = Field(
        None,
        alias="keySize",
        description=(
            "Public key size in bits, as the CBOM states it for the key that "
            "certificateProperties.subjectPublicKeyRef points to."
        ),
        json_schema_extra={
            "tier": "extended",
            "example": 2048,
            "why_we_need_this": "Key size validation (2048-bit RSA minimum for compliance)",
        },
    )

    curve: str | None = Field(
        None,
        description="Elliptic curve of the public key (secp256r1), for an elliptic curve key",
        json_schema_extra={"tier": "extended", "example": "secp256r1"},
    )

    certificate_format: str = Field(
        default="X.509",
        alias="certificateFormat",
        description="Certificate format",
        json_schema_extra={"tier": "extended", "example": "X.509"},
    )

    @field_validator("not_before", "not_after", mode="before")
    @classmethod
    def parse_datetime(cls, v: Any) -> Any:
        """Parse datetime from string if needed."""
        if isinstance(v, str):
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        return v


class CryptoAlgorithm(BaseModel):
    """Cryptographic algorithm specification from CBOM."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    name: str = Field(
        ...,
        description="Algorithm name (AES-256-GCM, RSA-2048, ECDSA-P256, SHA-256)",
        json_schema_extra={"tier": "extended", "example": "AES-256-GCM"},
    )

    type: str = Field(
        ...,
        description="Algorithm type: symmetric, asymmetric, hash, mac",
        json_schema_extra={"tier": "extended", "example": "symmetric"},
    )

    key_size: int = Field(
        ...,
        alias="keySize",
        description="Key size in bits",
        json_schema_extra={"tier": "extended", "example": 256},
    )

    use_case: str = Field(
        ...,
        alias="useState",
        description="Usage context: data-at-rest, data-in-transit, signing, key-exchange",
        json_schema_extra={"tier": "extended", "example": "data-at-rest"},
    )


class FIPSModule(BaseModel):
    """FIPS 140 validated cryptographic module from CBOM."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    module_name: str = Field(
        ...,
        alias="moduleName",
        description="FIPS validated module name",
        json_schema_extra={"tier": "advanced", "example": "OpenSSL FIPS Object Module"},
    )

    certificate_number: str = Field(
        ...,
        alias="certificateNumber",
        description="FIPS 140 certificate number",
        json_schema_extra={
            "tier": "advanced",
            "example": "#3622",
            "why_we_need_this": "US federal procurement requires FIPS certificate verification",
        },
    )

    validation_level: Literal["Level 1", "Level 2", "Level 3", "Level 4"] = Field(
        ...,
        alias="validationLevel",
        description="FIPS 140-2/140-3 validation level",
        json_schema_extra={"tier": "advanced", "example": "Level 2"},
    )

    standard: Literal["FIPS 140-2", "FIPS 140-3"] = Field(
        default="FIPS 140-2",
        description="FIPS standard version",
        json_schema_extra={"tier": "advanced", "example": "FIPS 140-2"},
    )


class CertificatePolicy(BaseModel):
    """Certificate usage POLICY declaration (not inventory - see CBOM for actual certificates).

    NOTE: v1.3.0 refactoring - this model now focuses on POLICY (what certificates are required,
    how they should be validated) rather than INVENTORY (actual certificate details).

    For actual certificate inventory (subject names, issuers, expiration dates, key sizes),
    see the CBOM (Cryptographic Bill of Materials) in lifecycle.bom_references.cbom.

    Consolidates certificate requirements previously scattered across:
    - AuthenticationProfile (TLS client certs, EAP-TLS certs, CA chains)
    - DataProfile (TLS server certs for encryption)
    - PhysicalSecurityProfile (Secure Boot signing certs)
    - RegulatoryProfile (Code signing for regulatory attestation)

    Why this consolidation?
    - Vendors confused: "Where do I document TLS certificates?"
    - Same requirement requested 4 times in different places
    - No unified view of certificate policy (rotation, validation requirements)
    """

    model_config = ConfigDict(extra="ignore")

    use_case: Literal[
        "tls_server",  # HTTPS/TLS server certificate
        "tls_client",  # Client authentication certificate
        "code_signing",  # Firmware/software signing
        "secure_boot",  # UEFI Secure Boot signing
        "802.1x_auth",  # Network access control
        "data_encryption",  # Key exchange certificates
        "vpn",  # VPN tunnel certificates
        "api_client",  # API authentication certificates
        "saml_signing",  # SAML assertion signing
        "mtls_client",  # Mutual TLS client certificate
        "grid_computing",  # Grid/distributed computing authentication
    ] = Field(
        ...,
        description="Certificate usage scenario",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Different certificate types have different validation rules, rotation requirements, and trust chains",
            "validation_baseline": "TF-SL-FR3-CR3.1",
        },
    )

    required: bool = Field(
        default=True,
        description="Whether this certificate type is required for operation",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Buyers need to know if device can operate without certificates (e.g., can TLS be optional?)",
        },
    )

    validation_mode: Literal[
        "full_chain", "pinned_ca", "ca_trusted", "self_signed_allowed", "none"
    ] = Field(
        default="full_chain",
        description="Certificate validation strictness level",
        json_schema_extra={
            "tier": "extended",
            "example": "full_chain",
            "why_we_need_this": "Security teams need to know if device validates certificates properly or accepts untrusted certs",
        },
    )

    rotation_policy_days: int | None = Field(
        None,
        ge=0,
        description="Maximum certificate validity period before rotation required (days)",
        json_schema_extra={
            "tier": "advanced",
            "example": 365,
            "why_we_need_this": "Compliance (NIS2, PCI-DSS) requires certificate rotation policies",
        },
    )

    key_algorithm: str | None = Field(
        None,
        description="Required key algorithm. Example: 'RSA-2048', 'ECDSA-P256', 'Ed25519'",
        json_schema_extra={
            "tier": "advanced",
            "example": "ECDSA-P256",
            "why_we_need_this": "Some legacy devices only support RSA; modern systems prefer ECDSA for performance",
        },
    )

    # NOTE: Actual certificate details (subject, issuer, expiration) are in CBOM.
    # lifecycle.bom_references.cbom names that CBOM.

    not_valid_before: str | None = Field(
        None,
        description="Certificate validity start date (ISO 8601). Example: '2024-03-15T00:00:00Z'",
        json_schema_extra={
            "tier": "extended",
            "example": "2024-03-15T00:00:00Z",
            "why_we_need_this": "Prevents deployment with not-yet-valid certificates",
        },
    )

    not_valid_after: str | None = Field(
        None,
        description="Certificate expiration date (ISO 8601). Example: '2025-04-16T23:59:59Z'",
        json_schema_extra={
            "tier": "core",
            "example": "2025-04-16T23:59:59Z",
            "why_we_need_this": "CRITICAL: Expired certificates block production deployments and cause outages",
        },
    )

    signature_algorithm: str | None = Field(
        None,
        description="Signature algorithm. Example: 'SHA256-RSA', 'ECDSA-SHA256'",
        json_schema_extra={
            "tier": "advanced",
            "example": "SHA256-RSA",
            "why_we_need_this": "Weak algorithms (MD5, SHA-1) trigger security policy violations",
        },
    )

    public_key_size: int | None = Field(
        None,
        # Elliptic curve keys run 256 to 521 bits (P-256, Ed25519, P-521)
        ge=128,
        le=16384,
        description="Public key size in bits. Example: 2048, 4096 (RSA) or 256 (ECDSA)",
        json_schema_extra={
            "tier": "advanced",
            "example": 2048,
            "why_we_need_this": "Keys <2048 bits fail compliance audits (PCI-DSS, NIST 800-57)",
        },
    )

    notes: str | None = Field(
        None,
        description="Additional context about certificate requirements or edge cases",
        json_schema_extra={
            "tier": "advanced",
            "example": "Supports automatic certificate enrollment via SCEP/EST",
        },
    )


class AuthenticationMethod(BaseModel):
    """Authentication mechanism with configuration requirements.

    Replaces scattered auth fields from AuthenticationProfile and IAMProfile.
    """

    model_config = ConfigDict(extra="ignore")

    method: Literal[
        "local_password",  # Local user database
        "local_ssh_key",  # SSH public key auth
        "ssh_key",  # SSH key (alias for local_ssh_key)
        "802.1x",  # Network access control (EAP-TLS/PEAP/etc)
        "radius",  # RADIUS authentication
        "ldap",  # LDAP/Active Directory
        "saml",  # SAML 2.0 SSO
        "oidc",  # OpenID Connect
        "oauth2",  # OAuth 2.0
        "jwt",  # JWT token authentication
        "kerberos",  # Kerberos/AD integrated auth
        "api_key",  # API token authentication
        "client_certificate",  # Mutual TLS
        "x509_certificate",  # X.509 certificate authentication
        "mtls",  # Mutual TLS (alias for client_certificate)
        "basic",  # HTTP Basic Authentication
    ] = Field(
        ...,
        description="Authentication method type",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Different auth methods have different infrastructure dependencies (AD, RADIUS servers, etc.)",
        },
    )

    supported: bool = Field(
        default=True,
        description="Whether this method is supported",
        json_schema_extra={"tier": "core"},
    )

    default_enabled: bool = Field(
        default=False,
        description="Whether this method is enabled by default in the golden image",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Security teams need to know what auth methods are active out-of-box",
        },
    )

    requires_external_service: bool = Field(
        default=False,
        description="Requires external infrastructure (RADIUS, AD, LDAP, etc.)",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "NetOps needs to know if additional servers/services must be deployed",
        },
    )

    external_service_ports: list[int] | None = Field(
        None,
        description="Required ports for external auth service. Example: [389, 636] for LDAP/LDAPS",
        json_schema_extra={
            "tier": "extended",
            "example": [1812, 1813],
            "why_we_need_this": "Firewall rules must allow outbound to auth servers",
        },
    )

    mfa_compatible: bool = Field(
        default=False,
        description="Supports multi-factor authentication (TOTP, U2F, etc.)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Compliance requirements (NIS2, PCI-DSS) mandate MFA for privileged access",
        },
    )

    configuration_example: str | None = Field(
        None,
        description="Sample configuration snippet or setup guide reference",
        json_schema_extra={
            "tier": "advanced",
            "example": "See docs/ldap-integration.md for AD setup",
        },
    )


class EncryptionCapability(BaseModel):
    """Data encryption capability declaration.

    Consolidates fields from DataProfile with clearer structure.
    """

    model_config = ConfigDict(extra="ignore")

    encryption_type: Literal[
        "at_rest",  # Disk/storage encryption
        "in_transit",  # Network encryption (TLS, IPsec, etc.)
        "end_to_end",  # Application-level encryption (e.g., PGP)
        "memory",  # RAM encryption (Intel TME, AMD SME)
        "backup",  # Backup archive encryption
    ] = Field(
        ...,
        description="Type of data encryption",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Different encryption types protect against different threats",
        },
    )

    enabled_by_default: bool = Field(
        default=False,
        description="Whether this encryption is enabled in the golden image",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Security teams need to know what's protected out-of-box vs requires configuration",
        },
    )

    algorithm: str | None = Field(
        None,
        description="Encryption algorithm used. Example: 'AES-256-GCM', 'ChaCha20-Poly1305', 'TLS 1.3'",
        json_schema_extra={
            "tier": "extended",
            "example": "AES-256-GCM",
            "why_we_need_this": "Compliance requirements mandate specific algorithms (FIPS 140-2, CNSA Suite)",
        },
    )

    key_storage_method: str | None = Field(
        None,
        description="How encryption keys are stored/protected. Preferred: tpm, hsm, secure_enclave, software_keystore, hardware_backed. Custom values allowed for flexibility.",
        json_schema_extra={
            "tier": "extended",
            "example": "tpm",
            "recommended_values": [
                "tpm",
                "hsm",
                "secure_enclave",
                "software_keystore",
                "hardware_backed",
            ],
            "why_we_need_this": "Hardware key storage (TPM/HSM) provides stronger protection than software keystores",
        },
    )

    key_rotation_supported: bool = Field(
        default=False,
        description="Supports automated key rotation without downtime",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "Zero-trust architectures require periodic key rotation",
        },
    )

    fips_140_validated: bool = Field(
        default=False,
        description="Uses FIPS 140-2 or FIPS 140-3 validated cryptographic module",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "US federal/defense procurement requires FIPS validation",
        },
    )

    # TCA Section 9: Key Lifecycle Management
    key_generation_method: str | None = Field(
        None,
        description="How cryptographic keys are generated. Example: 'hardware RNG', 'NIST SP 800-90A DRBG'",
        json_schema_extra={
            "tier": "advanced",
            "examples": ["hardware_rng", "csprng", "nist_sp_800_90a", "vendor_kms"],
            "why_we_need_this": "Security assessments require documented key generation methods",
        },
    )

    key_destruction_method: str | None = Field(
        None,
        description="How cryptographic keys are destroyed when no longer needed. Example: 'NIST SP 800-88 clear'",
        json_schema_extra={
            "tier": "advanced",
            "examples": [
                "nist_sp_800_88_clear",
                "nist_sp_800_88_purge",
                "crypto_erase",
                "physical_destruction",
            ],
            "why_we_need_this": "Data protection regulations require documented key destruction procedures",
        },
    )

    byok_supported: bool = Field(
        default=False,
        description="Supports Bring Your Own Key (BYOK) — customer can supply their own encryption keys",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "Enterprise buyers may require key custody for regulatory or policy compliance",
        },
    )


# =============================================================================
# SECURITY PROFILE (v1.0 - CONSOLIDATED)
# =============================================================================


class SecurityProfile(BaseModel):
    """
    Authentication, encryption, and system hardening configuration.

    Covers how users authenticate, how data is protected, and how the system is hardened against attacks.
    Critical for security assessments, compliance audits, and access control planning.

    **Key areas:**
    - Authentication & Access Control: How users prove their identity (passwords, certificates, MFA, SSO)
    - Data Protection: How data is encrypted (at rest, in transit, backups)
    - System Hardening: Security features enabled (secure boot, LSMs, debug interfaces disabled)

    **Completion tiers:**
    - Tier 1 (Core): Basic authentication and encryption status (~5 min)
    - Tier 2 (Extended): Detailed authentication methods, certificates, hardening features (~15 min)
    - Tier 3 (Advanced): FIPS compliance, kernel parameters, security modules (often auto-detected) (~10 min)
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    # =========================================================================
    # SECTION 1: AUTHENTICATION & ACCESS CONTROL (Tier 1 + 2)
    # =========================================================================

    authentication_methods: list[AuthenticationMethod] = Field(
        default_factory=list,
        description="Supported authentication mechanisms with configuration requirements",
        json_schema_extra={
            "tier": "core",
            "example": [
                {"method": "local_password", "supported": True, "default_enabled": True},
                {
                    "method": "ldap",
                    "supported": True,
                    "default_enabled": False,
                    "requires_external_service": True,
                },
            ],
            "why_we_need_this": "Security teams need complete inventory of auth methods to disable insecure ones",
            "validation_baseline": "TF-IAM-003",
        },
    )

    authentication_required: bool | None = Field(
        None,
        description="Every management and data interface requires authentication before use",
        json_schema_extra={
            "tier": "core",
            "example": True,
            "why_we_need_this": "An interface that accepts unauthenticated requests needs compensating network controls",
        },
    )

    default_credentials_exist: bool | None = Field(
        None,
        # Vendor templates name this answer default_credentials_present
        validation_alias=AliasChoices("default_credentials_exist", "default_credentials_present"),
        description="Device ships with default username/password (CRITICAL SECURITY ISSUE). None means the vendor did not declare it.",
        json_schema_extra={
            "tier": "core",
            "example": False,
            "why_we_need_this": "Default credentials are #1 IoT attack vector (Mirai botnet). NIS2/CRA compliance requires disclosure.",
            "validation_baseline": "TF-IAM-001",
        },
    )

    default_credentials_details: str | None = Field(
        None,
        description="If default_credentials_exist=True, describe the credentials or password change requirement",
        json_schema_extra={
            "tier": "core",
            "example": "Default password printed on label; forced change on first login",
            "why_we_need_this": "Buyers need to know if default password is public (major risk) vs device-unique",
        },
    )

    mfa_supported: bool = Field(
        default=False,
        description="Supports multi-factor authentication (TOTP, U2F, FIDO2, etc.)",
        json_schema_extra={
            "tier": "core",
            "example": True,
            "why_we_need_this": "Compliance (NIS2, PCI-DSS, NIST 800-53) mandates MFA for privileged access",
            "validation_baseline": "TF-IAM-002",
        },
    )

    mfa_enforced_by_default: bool = Field(
        default=False,
        description="MFA is required (not optional) in the golden image",
        json_schema_extra={
            "tier": "extended",
            "example": False,
            "why_we_need_this": "Security teams want MFA enforced, not just 'supported but disabled'",
        },
    )

    certificate_policies: list[CertificatePolicy] = Field(
        default_factory=list,
        description="Certificate usage policies (what certs required, how validated). Actual certificate inventory in CBOM (see lifecycle.bom_references.cbom).",
        json_schema_extra={
            "tier": "extended",
            "example": [
                {
                    "use_case": "tls_server",
                    "required": True,
                    "validation_mode": "full_chain",
                    "rotation_policy_days": 365,
                },
                {"use_case": "802.1x_auth", "required": False, "validation_mode": "pinned_ca"},
            ],
            "why_we_need_this": "Unified view of certificate policies (was scattered across 4 profiles). Actual certificates in CBOM.",
            "validation_baseline": "TF-SL-FR3-CR3.1",
        },
    )

    sso_supported: bool = Field(
        default=False,
        description="Supports Single Sign-On (SAML, OIDC, OAuth2)",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Enterprises require SSO integration for centralized identity management",
        },
    )

    rbac_supported: bool = Field(
        default=False,
        description="Supports Role-Based Access Control with custom roles/permissions",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Least-privilege principle requires fine-grained access control beyond 'admin/user'",
        },
    )

    session_timeout_minutes: int | None = Field(
        None,
        description="Idle timeout for management sessions, in minutes. 0 means sessions never time out.",
        json_schema_extra={
            "tier": "core",
            "example": 15,
            "why_we_need_this": "An idle administrator session left open is an unattended login",
            "validation_baseline": "TF-IAM-004",
        },
    )

    # =========================================================================
    # SECTION 2: DATA PROTECTION & ENCRYPTION (Tier 1 + 2 + 3)
    # =========================================================================

    encryption_capabilities: list[EncryptionCapability] = Field(
        default_factory=list,
        description="Data encryption mechanisms (at-rest, in-transit, end-to-end, memory, backup)",
        json_schema_extra={
            "tier": "core",
            "example": [
                {
                    "encryption_type": "at_rest",
                    "enabled_by_default": True,
                    "algorithm": "AES-256-GCM",
                    "key_storage_method": "tpm",
                },
                {
                    "encryption_type": "in_transit",
                    "enabled_by_default": True,
                    "algorithm": "TLS 1.3",
                },
            ],
            "why_we_need_this": "Data breach regulations (GDPR, CCPA, NIS2) require encryption transparency",
            "validation_baseline": "TF-LIFE-006",
        },
    )

    tls_enforced: bool | None = Field(
        None,
        description="Network management and data interfaces accept only TLS connections (plaintext disabled)",
        json_schema_extra={
            "tier": "core",
            "example": True,
            "why_we_need_this": "A plaintext interface exposes credentials and data on the network",
        },
    )

    tls_versions: list[str] | None = Field(
        None,
        description="TLS versions the product accepts. Example: ['TLSv1.2', 'TLSv1.3']",
        json_schema_extra={
            "tier": "core",
            "example": ["TLSv1.2", "TLSv1.3"],
            "why_we_need_this": "TLS 1.0 and 1.1 are deprecated (RFC 8996)",
        },
    )

    secure_erase_supported: bool = Field(
        default=False,
        description="Supports cryptographic erase or ATA Secure Erase for data sanitization",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Decommissioning/RMA requires certified data destruction (NIST 800-88)",
        },
    )

    encrypted_backups: bool = Field(
        default=False,
        description="Configuration backups are encrypted (not plaintext)",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Backups often contain credentials/keys; plaintext backups are security risk",
        },
    )

    fips_140_compliance: (
        Literal["fips_140_2_level_1", "fips_140_2_level_2", "fips_140_3_level_1", "none"] | None
    ) = Field(
        None,
        description="FIPS 140 validation level (if applicable)",
        json_schema_extra={
            "tier": "advanced",
            "example": "fips_140_2_level_2",
            "valid_values": [
                "fips_140_2_level_1",
                "fips_140_2_level_2",
                "fips_140_3_level_1",
                "none",
            ],
            "why_we_need_this": "US federal/defense procurement requires FIPS validation",
        },
    )

    certificates: list[Certificate] | None = Field(
        None,
        description="Certificate inventory from CBOM (subject, issuer, expiration dates)",
        json_schema_extra={
            "tier": "extended",
            "example": [
                {
                    "subject": "CN=s7-1500.siemens.local",
                    "issuer": "CN=Siemens Industrial CA",
                    "notBefore": "2025-01-01T00:00:00Z",
                    "notAfter": "2030-01-01T00:00:00Z",
                    "signatureAlgorithm": "RSA-SHA256",
                    "keySize": 2048,
                }
            ],
            "why_we_need_this": "Certificate expiration tracking and crypto algorithm transparency",
        },
    )

    crypto_algorithms: list[CryptoAlgorithm] | None = Field(
        None,
        alias="cryptoAlgorithms",
        description="Cryptographic algorithms used from CBOM",
        json_schema_extra={
            "tier": "extended",
            "example": [
                {
                    "name": "AES-256-GCM",
                    "type": "symmetric",
                    "keySize": 256,
                    "useState": "data-at-rest",
                },
                {
                    "name": "RSA-2048",
                    "type": "asymmetric",
                    "keySize": 2048,
                    "useState": "key-exchange",
                },
            ],
            "why_we_need_this": "Algorithm transparency for compliance verification (CNSA, FIPS)",
        },
    )

    fips_validated_modules: list[FIPSModule] | None = Field(
        None,
        alias="fipsValidatedModules",
        description="FIPS 140 validated cryptographic modules from CBOM",
        json_schema_extra={
            "tier": "advanced",
            "example": [
                {
                    "moduleName": "OpenSSL FIPS Object Module",
                    "certificateNumber": "#3622",
                    "validationLevel": "Level 2",
                    "standard": "FIPS 140-2",
                }
            ],
            "why_we_need_this": "US federal procurement requires FIPS certificate verification",
        },
    )

    # =========================================================================
    # SECTION 3: SYSTEM HARDENING (Tier 2 + 3)
    # =========================================================================

    secure_boot_enabled: bool = Field(
        default=False,
        description="UEFI Secure Boot or equivalent boot chain verification enabled",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Prevents bootkit/rootkit malware; required by Cyber Resilience Act (CRA)",
            "validation_baseline": "TF-IAM-006",
        },
    )

    verified_boot_enabled: bool = Field(
        default=False,
        description="dm-verity, IMA, or equivalent runtime integrity checking enabled",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Detects tampering after boot (e.g., rootkit injection)",
        },
    )

    debug_interfaces_disabled: bool = Field(
        default=False,
        description="Debug interfaces (JTAG, UART, USB debug) disabled in production firmware",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Open debug ports allow physical attacks (firmware extraction, privilege escalation)",
        },
    )

    security_modules: list[
        Literal["selinux", "apparmor", "seccomp", "landlock", "tomoyo", "smack"]
    ] = Field(
        default_factory=list,
        description="Active Linux Security Modules (LSMs) for mandatory access control",
        json_schema_extra={
            "tier": "extended",
            "example": ["selinux", "seccomp"],
            "why_we_need_this": "LSMs provide defense-in-depth (limit exploit impact even if vulnerability exists)",
        },
    )

    kernel_hardening_flags: dict[str, Any] | None = Field(
        None,
        description="Critical kernel security parameters (sysctl). Example: {'kernel.dmesg_restrict': 1}",
        json_schema_extra={
            "tier": "advanced",
            "example": {"kernel.dmesg_restrict": 1, "net.ipv4.conf.all.send_redirects": 0},
            "why_we_need_this": "Kernel hardening reduces attack surface (CIS benchmarks require specific settings)",
        },
    )

    third_party_security_tools: list[str] | None = Field(
        None,
        description="Bundled security tools (antivirus, HIDS, vulnerability scanner, etc.)",
        json_schema_extra={
            "tier": "advanced",
            "example": ["ClamAV", "AIDE", "Tripwire"],
            "why_we_need_this": "Some buyers require specific security tools (e.g., DoD requires HBSS)",
        },
    )

    # =========================================================================
    # IDENTITY LIFECYCLE & PRIVILEGED ACCESS (TCA Sections 4, 8)
    # =========================================================================

    identity_provisioning_method: (
        Literal["scim", "ldap_sync", "ad_sync", "saml_jit", "manual", "api", "other"] | None
    ) = Field(
        None,
        description="How user accounts are provisioned (created/synced). SCIM and JIT are preferred for automation.",
        json_schema_extra={
            "tier": "extended",
            "example": "scim",
            "why_we_need_this": "Security assessments require documented user provisioning process",
        },
    )

    identity_deprovisioning_supported: bool = Field(
        default=False,
        description="Supports automated account deprovisioning (removal/disablement when user leaves org)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Orphaned accounts are a top security risk; automated deprovisioning prevents access after offboarding",
        },
    )

    access_review_frequency: str | None = Field(
        None,
        description="How often access permissions are reviewed. Example: 'quarterly', 'annually'",
        json_schema_extra={
            "tier": "extended",
            "examples": ["monthly", "quarterly", "semi_annually", "annually"],
            "why_we_need_this": "Compliance frameworks (SOX, PCI DSS) require periodic access reviews",
        },
    )

    privileged_access_management: bool = Field(
        default=False,
        description="Supports privileged access management (PAM) — separate admin accounts, session recording, JIT elevation",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Privileged accounts are primary targets; PAM limits blast radius of compromised admin credentials",
        },
    )

    service_account_supported: bool = Field(
        default=False,
        description="Supports non-interactive service accounts for automation and API access",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Enterprise integrations require service accounts with separate credential management",
        },
    )

    # =========================================================================
    # APPLICATION PROTECTION (TCA Section 6)
    # =========================================================================

    firewall_enabled: bool | None = Field(
        None,
        description="A host firewall on the device filters inbound traffic",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "A host firewall limits exposure when the network firewall allows more than the device needs",
        },
    )

    waf_enabled: bool | None = Field(
        None,
        description="Web Application Firewall (WAF) is deployed or supported for the solution",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "OWASP Top 10 mitigation; many compliance frameworks require WAF for web-facing services",
        },
    )

    ddos_protection: bool | None = Field(
        None,
        description="DDoS protection is deployed or supported (e.g., rate limiting, traffic scrubbing)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Availability assurance for internet-facing services",
        },
    )

    data_masking_supported: bool = Field(
        default=False,
        description="Supports data masking or tokenization for sensitive fields (PII, PCI, etc.)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "PCI DSS and privacy regulations require masking/tokenization of sensitive data in non-prod environments",
        },
    )

    def at_rest_encryption(self) -> bool | None:
        """Whether the shipped configuration encrypts data at rest.

        True when an ``at_rest`` encryption capability is enabled by default,
        False when every ``at_rest`` capability is off by default, and None
        when the profile declares no ``at_rest`` capability.
        """
        at_rest = [c for c in self.encryption_capabilities if c.encryption_type == "at_rest"]
        if not at_rest:
            return None
        return any(c.enabled_by_default for c in at_rest)


# =============================================================================
# PHYSICAL PROFILE HELPER MODELS (v4.5)
# =============================================================================


class EnvironmentalSpec(BaseModel):
    """Environmental and operating condition specifications.

    Consolidates scattered environmental fields from PowerProfile.
    """

    operating_temp_min_celsius: float | None = Field(
        None,
        description="Minimum operating temperature in Celsius",
        json_schema_extra={
            "tier": "extended",
            "example": -40.0,
            "why_we_need_this": "Site surveys need temp limits to determine if device works in location (data center vs outdoor)",
        },
    )

    operating_temp_max_celsius: float | None = Field(
        None,
        description="Maximum operating temperature in Celsius",
        json_schema_extra={"tier": "extended", "example": 85.0},
    )

    operating_humidity_min_percent: float | None = Field(
        None,
        ge=0,
        le=100,
        description="Minimum operating humidity percentage",
        json_schema_extra={"tier": "advanced", "example": 5.0},
    )

    operating_humidity_max_percent: float | None = Field(
        None,
        ge=0,
        le=100,
        description="Maximum operating humidity percentage (non-condensing)",
        json_schema_extra={"tier": "advanced", "example": 95.0},
    )

    ip_rating: str | None = Field(
        None,
        description="Ingress Protection rating. Example: 'IP67' (dust tight, 1m immersion)",
        json_schema_extra={
            "tier": "extended",
            "example": "IP67",
            "why_we_need_this": "Industrial/outdoor deployments require specific IP ratings",
        },
    )

    shock_rating_g: float | None = Field(
        None,
        description="Shock rating in G-force per MIL-STD-810 or IEC 60068-2-27",
        json_schema_extra={
            "tier": "advanced",
            "example": 50.0,
            "why_we_need_this": "Industrial/transportation deployments need shock resistance",
        },
    )

    vibration_rating: str | None = Field(
        None,
        description="Vibration rating. Example: '5-500Hz, 1.5mm amplitude (IEC 60068-2-6)'",
        json_schema_extra={"tier": "advanced", "example": "5-500Hz, 1.5mm per IEC 60068-2-6"},
    )


class PowerRequirement(BaseModel):
    """Power input and consumption specifications.

    Consolidates power fields from PowerProfile.
    """

    input_type: Literal[
        "ac_mains", "dc_supply", "poe", "battery", "solar", "usb_power", "battery_and_external"
    ] = Field(
        ...,
        description="Primary power input type",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Infrastructure planning requires knowing power source (PoE switch? AC outlet? Battery only?)",
        },
    )

    voltage_range: str | None = Field(
        None,
        description="Acceptable input voltage range. Example: '100-240VAC 50/60Hz', '9-36VDC'",
        json_schema_extra={
            "tier": "extended",
            "example": "100-240VAC 50/60Hz",
            "why_we_need_this": "International deployments need voltage compatibility",
        },
    )

    max_power_watts: float | None = Field(
        None,
        description="Maximum power consumption in watts",
        json_schema_extra={
            "tier": "extended",
            "example": 25.5,
            "why_we_need_this": "Calculate total power load for site (100 devices = 2.5kW)",
        },
    )

    typical_power_watts: float | None = Field(
        None,
        description="Typical/average power consumption in watts",
        json_schema_extra={"tier": "extended", "example": 12.3},
    )

    poe_standard: (
        Literal[
            "802.3af", "802.3at", "802.3bt_type3", "802.3bt_type4", "passive_24v", "passive_48v"
        ]
        | None
    ) = Field(
        None,
        description="PoE standard required (if input_type is poe)",
        json_schema_extra={
            "tier": "extended",
            "example": "802.3at",
            "why_we_need_this": "PoE switch must support device's PoE standard (802.3at = 25W, 802.3af = 15W)",
        },
    )

    poe_watts_required: float | None = Field(
        None,
        description="PoE power required in watts",
        json_schema_extra={"tier": "extended", "example": 25.5},
    )

    battery_capacity_mah: int | None = Field(
        None,
        description="Battery capacity in mAh (if battery-powered)",
        json_schema_extra={"tier": "advanced", "example": 3000},
    )

    battery_runtime_hours: float | None = Field(
        None,
        description="Battery runtime at typical load in hours",
        json_schema_extra={
            "tier": "advanced",
            "example": 8.5,
            "why_we_need_this": "IoT sensors may need to run days/weeks on battery between charges",
        },
    )


class RegulatoryCompliance(BaseModel):
    """Regulatory certification declaration.

    Consolidates fields from RegulatoryProfile.
    """

    certification_type: Literal[
        "radio_fcc",
        "radio_ce_red",
        "radio_ic",
        "radio_telec",
        "radio_srrc",
        "safety_ul",
        "safety_iec_62368",
        "safety_iec_60601",
        "hazloc_atex",
        "hazloc_iecex",
        "hazloc_class_i_div_2",
        "environmental_rohs",
        "environmental_reach",
        "environmental_weee",
        "cyber_iec_62443",
        "cyber_ul_2900",
        "cyber_etsi_303_645",
    ] = Field(
        ...,
        description="Type of regulatory certification",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Legal requirement - devices must have certifications for deployment region",
        },
    )

    compliant: bool = Field(
        default=False,
        description="Whether device is compliant/certified",
        json_schema_extra={"tier": "extended"},
    )

    certification_id: str | None = Field(
        None,
        description="Certification ID/number. Example: 'FCC ID: 2ABCD-MODEL123', 'UL File: E123456'",
        json_schema_extra={"tier": "extended", "example": "FCC ID: 2ABCD-MODEL123"},
    )

    certification_url: HttpUrl | None = Field(
        None,
        description="URL to certification document or verification site",
        json_schema_extra={
            "tier": "advanced",
            "example": "https://fcc.report/FCC-ID/2ABCD-MODEL123",
        },
    )

    region: str | None = Field(
        None,
        description="Region/country for certification. Example: 'USA', 'EU', 'Global'",
        json_schema_extra={"tier": "extended", "example": "USA"},
    )


class HardwareComponent(BaseModel):
    """Hardware component from HBOM."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    name: str = Field(
        ...,
        description="Component name",
        json_schema_extra={"tier": "extended", "example": "CPU 1515-2 PN"},
    )

    part_number: str = Field(
        ...,
        alias="partNumber",
        description="Manufacturer part number",
        json_schema_extra={
            "tier": "extended",
            "example": "6ES7515-2AM02-0AB0",
            "why_we_need_this": "Part number lookup for vulnerability research and sourcing",
        },
    )

    supplier: str = Field(
        ...,
        description="Component supplier/manufacturer",
        json_schema_extra={"tier": "extended", "example": "Siemens AG"},
    )

    version: str | None = Field(
        None,
        description="Component version/revision",
        json_schema_extra={"tier": "extended", "example": "V2.9"},
    )

    specifications: dict[str, str] | None = Field(
        None,
        description="Component specifications (processor, memory, interfaces, etc.)",
        json_schema_extra={
            "tier": "extended",
            "example": {
                "processor": "Dual-core ARM Cortex-A9 @ 1.2 GHz",
                "work_memory": "500 KB",
                "ethernet_ports": "2x RJ45 Gigabit",
            },
            "why_we_need_this": "Technical specifications for capacity planning and performance validation",
        },
    )


# =============================================================================
# PHYSICAL PROFILE (v1.0 - CONSOLIDATED)
# =============================================================================


class PhysicalProfile(BaseModel):
    """Physical characteristics, power requirements, and regulatory compliance.

    Covers hardware specifications, environmental requirements, power inputs, and certifications.
    Essential for site planning, facility requirements, and regulatory approval.

    **Key areas:**
    - Physical Security: Tamper detection, hardware root of trust, secure enclaves
    - Power & Environment: Power inputs, temperature/humidity ranges, form factor
    - Regulatory Compliance: Certifications (FCC, CE, UL, IEC), FIPS validation

    **Completion tiers:**
    - Tier 1 (Core): Power requirements and basic deployment specs (~3 min)
    - Tier 2 (Extended): Environmental limits, certifications, tamper features (~12 min)
    - Tier 3 (Advanced): Detailed compliance, secure hardware elements (~5 min)
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    # =========================================================================
    # SECTION 1: PHYSICAL SECURITY & TAMPER PROTECTION (Tier 2 + 3)
    # =========================================================================

    has_tamper_detection: bool = Field(
        default=False,
        description="Physical tamper detection capability (case open, voltage glitching, temperature anomalies)",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "High-security deployments (payment, medical, gov) require tamper protection",
            "validation_baseline": "TF-SL-FR7-CR7.1",
        },
    )

    tamper_response_actions: list[str] | None = Field(
        None,
        description="Actions taken on tamper event. Example: ['Zeroize keys', 'Log event', 'Shutdown']",
        json_schema_extra={
            "tier": "extended",
            "example": ["Zeroize keys", "Log to syslog", "Shutdown within 5 seconds"],
            "why_we_need_this": "FIPS 140-2 Level 3+ requires key zeroization on tamper",
        },
    )

    tamper_evident_packaging: bool = Field(
        default=False,
        description="Shipped with tamper-evident seals/packaging",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Supply chain security - detect if device was opened during shipping",
        },
    )

    requires_physical_key: bool = Field(
        default=False,
        description="Requires physical key for sensitive operations (door lock, USB enable, etc.)",
        json_schema_extra={"tier": "advanced", "example": False},
    )

    has_hardware_root_of_trust: bool = Field(
        default=False,
        description="Hardware-based root of trust (unique device secret in eFuse/OTP, immutable bootloader)",
        json_schema_extra={
            "tier": "advanced",
            "example": True,
            "why_we_need_this": "RoT prevents firmware downgrade attacks and enables device attestation",
        },
    )

    secure_enclave_technology: str | None = Field(
        None,
        description="Secure enclave/TEE technology. Example: 'ARM TrustZone', 'Intel SGX', 'Apple Secure Enclave', 'TPM 2.0'",
        json_schema_extra={
            "tier": "advanced",
            "example": "ARM TrustZone with TF-M",
            "why_we_need_this": "TEEs isolate sensitive operations from compromised OS",
        },
    )

    hardware_components: list[HardwareComponent] | None = Field(
        None,
        alias="hardwareComponents",
        description="Hardware component inventory from HBOM (processors, memory, sensors, etc.)",
        json_schema_extra={
            "tier": "extended",
            "example": [
                {
                    "name": "CPU 1515-2 PN",
                    "partNumber": "6ES7515-2AM02-0AB0",
                    "supplier": "Siemens AG",
                    "specifications": {
                        "processor": "Dual-core ARM Cortex-A9 @ 1.2 GHz",
                        "work_memory": "500 KB",
                    },
                },
                {
                    "name": "TPM 2.0 Module",
                    "partNumber": "SLB9670VQ2.0",
                    "supplier": "Infineon",
                    "specifications": {"interface": "SPI", "fips": "FIPS 140-2 Level 2"},
                },
            ],
            "why_we_need_this": "Hardware supply chain transparency and vulnerability lookup by part number",
        },
    )

    # =========================================================================
    # SECTION 2: POWER & ENVIRONMENTAL (Tier 1 + 2)
    # =========================================================================

    power_requirements: list[PowerRequirement] = Field(
        default_factory=list,
        description="Power input specifications (can have multiple for redundancy)",
        json_schema_extra={
            "tier": "core",
            "example": [
                {"input_type": "poe", "poe_standard": "802.3at", "poe_watts_required": 25.5},
                {
                    "input_type": "ac_mains",
                    "voltage_range": "100-240VAC 50/60Hz",
                    "max_power_watts": 30.0,
                },
            ],
            "why_we_need_this": "Infrastructure planning - do we need PoE switches or AC outlets?",
        },
    )

    environmental_specs: EnvironmentalSpec | None = Field(
        None,
        description="Operating temperature, humidity, IP rating, shock/vibration specs",
        json_schema_extra={
            "tier": "extended",
            "example": {
                "operating_temp_min_celsius": -40.0,
                "operating_temp_max_celsius": 85.0,
                "ip_rating": "IP67",
            },
            "why_we_need_this": "Site surveys need to know if device works in location (outdoor vs data center)",
        },
    )

    supports_sleep_mode: bool = Field(
        default=False,
        description="Supports low-power sleep mode",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Battery-powered devices need sleep mode to extend runtime",
        },
    )

    sleep_power_consumption_mw: float | None = Field(
        None,
        description="Sleep mode power consumption in milliwatts",
        json_schema_extra={"tier": "advanced", "example": 50.0},
    )

    supports_wake_on_lan: bool = Field(
        default=False,
        description="Supports Wake-on-LAN (magic packet)",
        json_schema_extra={"tier": "extended", "example": True},
    )

    form_factor: str | None = Field(
        None,
        description="Physical form factor. Example: 'DIN rail', 'Rack mount 1U', 'Wall mount', 'Desktop'",
        json_schema_extra={
            "tier": "core",
            "example": "DIN rail mount",
            "why_we_need_this": "Determines installation requirements (electrical panel vs server rack)",
        },
    )

    deployment_environment: list[str] | None = Field(
        None,
        description="Supported deployment environments. Example: ['Container', 'VM', 'Bare Metal', 'Cloud', 'Edge Device']",
        json_schema_extra={
            "tier": "core",
            "example": ["Container", "VM", "Bare Metal"],
            "why_we_need_this": "Procurement teams need to know if device works in their infrastructure",
        },
    )

    hardware_requirements: dict[str, str] | None = Field(
        None,
        description="Hardware resource requirements. Keys: cpu, memory, storage, network. Example: {'cpu': '2 cores', 'memory': '4GB', 'storage': '100GB', 'network': '1Gbps'}",
        json_schema_extra={
            "tier": "core",
            "example": {
                "cpu": "1 core minimum, 2 cores recommended",
                "memory": "512MB minimum, 1GB recommended",
                "storage": "500MB minimum",
                "network": "100Mbps recommended",
            },
            "why_we_need_this": "Capacity planning for data center teams",
        },
    )

    # =========================================================================
    # SECTION 3: REGULATORY COMPLIANCE (Tier 2 + 3)
    # =========================================================================

    regulatory_certifications: list[RegulatoryCompliance] = Field(
        default_factory=list,
        description="All regulatory certifications (radio, safety, hazloc, cyber, environmental)",
        json_schema_extra={
            "tier": "extended",
            "example": [
                {
                    "certification_type": "radio_fcc",
                    "compliant": True,
                    "certification_id": "FCC ID: 2ABCD-MODEL123",
                    "region": "USA",
                },
                {"certification_type": "radio_ce_red", "compliant": True, "region": "EU"},
                {
                    "certification_type": "safety_ul",
                    "compliant": True,
                    "certification_id": "UL File: E123456",
                },
            ],
            "why_we_need_this": "Legal requirement - cannot deploy without required certifications for region",
        },
    )

    intended_deployment_regions: list[str] = Field(
        default_factory=list,
        description="Regions where device is certified for sale/deployment. Example: ['USA', 'EU', 'Canada', 'Global']",
        json_schema_extra={
            "tier": "core",
            "example": ["USA", "EU", "Canada"],
            "why_we_need_this": "Procurement teams need to know if device is legal in their region",
        },
    )

    hazardous_location_rated: bool = Field(
        default=False,
        description="Rated for hazardous/explosive atmospheres (ATEX, IECEx, Class I Div 2)",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Oil/gas/chemical industries require explosion-proof equipment",
        },
    )

    # P1-5: Hardware certifications summary (extracted from HBOM)
    hardware_certifications: list[str] | None = Field(
        None,
        description="Quick certification summary for badge display. Example: ['FCC', 'CE', 'UL', 'RoHS']",
        json_schema_extra={
            "tier": "extended",
            "example": ["FCC", "CE", "UL", "RoHS"],
            "why_we_need_this": "Customs clearance and compliance badges in HTML label",
        },
    )

    hazloc_classification: str | None = Field(
        None,
        description="Hazardous location classification. Example: 'ATEX Zone 2 (Gas)', 'Class I Div 2 Groups A-D'",
        json_schema_extra={"tier": "advanced", "example": "ATEX Zone 2 (Gas Group IIC)"},
    )

    meets_cyber_resilience_act: bool = Field(
        default=False,
        description="Meets EU Cyber Resilience Act (CRA) requirements",
        json_schema_extra={
            "tier": "advanced",
            "example": True,
            "why_we_need_this": "EU CRA (2024) mandates security updates, vulnerability disclosure for IoT devices",
        },
    )

    # =========================================================================
    # SECTION 4: HARDWARE SECURITY ELEMENTS (Tier 3)
    # =========================================================================

    has_tpm: bool = Field(
        default=False,
        description="Has Trusted Platform Module (TPM 2.0 or higher)",
        json_schema_extra={
            "tier": "advanced",
            "example": True,
            "why_we_need_this": "TPM provides hardware key storage, secure boot, device attestation",
        },
    )

    has_hsm: bool = Field(
        default=False,
        description="Has Hardware Security Module (FIPS 140-2 Level 2+ cryptographic coprocessor)",
        json_schema_extra={
            "tier": "advanced",
            "example": False,
            "why_we_need_this": "HSMs provide FIPS-validated cryptography for payment/government use",
        },
    )

    fips_140_level: Literal["level_1", "level_2", "level_3", "level_4"] | None = Field(
        None,
        description="FIPS 140-2/140-3 validation level (if applicable)",
        json_schema_extra={
            "tier": "advanced",
            "example": "level_2",
            "valid_values": ["level_1", "level_2", "level_3", "level_4"],
            "why_we_need_this": "US federal procurement requires FIPS validation",
        },
    )


# =============================================================================
# OBSERVABILITY PROFILE HELPER MODELS (v4.5)
# =============================================================================


class LogDestination(BaseModel):
    """Log output destination with format specification.

    Consolidates logging fields from LoggingProfile with better structure.
    """

    model_config = ConfigDict(extra="ignore")

    destination_type: Literal[
        "local_file",  # Local filesystem logging
        "remote_syslog",  # RFC 5424 syslog
        "remote_siem",  # Direct SIEM integration (Splunk HEC, etc.)
        "stdout",  # Container stdout/stderr
        "journal",  # systemd journal
        "event_log",  # Windows Event Log
    ] = Field(
        ...,
        description="Log destination type",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "SIEM teams need to know how to collect logs from the device",
        },
    )

    log_format: Literal["syslog", "json", "cef", "leef", "plain_text", "text", "plaintext"] = Field(
        ...,
        description="Log message format (text/plaintext are aliases for plain_text)",
        json_schema_extra={
            "tier": "extended",
            "example": "json",
            "why_we_need_this": "Different SIEMs prefer different formats (Splunk=JSON, ArcSight=CEF)",
        },
    )

    log_sources: list[
        Literal[
            "system",  # OS-level events
            "application",  # Application logs
            "security",  # Authentication, authorization events
            "audit",  # Compliance audit trail
            "network",  # Firewall, connection logs
            "hardware",  # Hardware errors, temperature alerts
            "proxy",  # Proxy/gateway logs
            "admin",  # Administrative actions
            "daq",  # Data acquisition logs (scientific/industrial)
        ]
    ] = Field(
        default_factory=list,
        description="Types of logs sent to this destination",
        json_schema_extra={
            "tier": "extended",
            "example": ["security", "audit"],
            "why_we_need_this": "Security teams may want audit logs in separate SIEM index",
        },
    )

    tamper_proof: bool = Field(
        default=False,
        description="Logs are cryptographically signed or use write-once storage",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Compliance (SOC 2, ISO 27001) requires tamper-proof audit logs",
        },
    )

    retention_days: int | None = Field(
        None,
        ge=0,
        description="Log retention period (days). None = indefinite",
        json_schema_extra={
            "tier": "advanced",
            "example": 90,
            "why_we_need_this": "Compliance regulations mandate specific retention periods (GDPR, HIPAA)",
        },
    )

    tls_required: bool = Field(
        default=False,
        description="Remote log transmission requires TLS encryption",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "Logs may contain sensitive data; unencrypted syslog is security risk",
        },
    )


class ManagementInterface(BaseModel):
    """Device management interface specification.

    Consolidates fields from ManagementProfile with clearer structure.
    """

    model_config = ConfigDict(extra="ignore")

    interface_type: Literal[
        "web_ui",  # HTTPS web interface
        "gui",  # GUI (alias for web_ui)
        "cli_ssh",  # SSH CLI
        "ssh",  # SSH (alias for cli_ssh)
        "cli",  # CLI (generic)
        "cli_serial",  # Serial console
        "snmp",  # SNMP management
        "netconf",  # NETCONF (RFC 6241)
        "restconf",  # RESTCONF (RFC 8040)
        "rest_api",  # Vendor REST API
        "graphql_api",  # GraphQL API
        "grpc_api",  # gRPC API
        "bios_firmware",  # BIOS/firmware interface
    ] = Field(
        ...,
        description="Management interface type",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "NetOps needs to know how to configure/monitor the device",
        },
    )

    enabled_by_default: bool = Field(
        default=False,
        description="Interface is enabled in the golden image",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Security teams need to know what's exposed out-of-box",
        },
    )

    port: int | None = Field(
        None,
        description="Network port (if applicable). Example: 443, 830, 161",
        json_schema_extra={
            "tier": "extended",
            "example": 443,
            "why_we_need_this": "Firewall rules must allow management traffic",
        },
    )

    requires_authentication: bool = Field(
        default=True,
        description="Interface requires authentication (not anonymous access)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Unauthenticated management interfaces are critical security issue",
        },
    )

    supports_rbac: bool = Field(
        default=False,
        description="Supports role-based access control (not just admin/read-only)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Least-privilege requires fine-grained permissions",
        },
    )

    api_documentation_url: HttpUrl | None = Field(
        None,
        description="URL to API documentation (OpenAPI spec, etc.)",
        json_schema_extra={
            "tier": "advanced",
            "example": "https://example.com/docs/api/v2",
            "why_we_need_this": "Automation teams need API docs for integration",
        },
    )

    data_models: list[str] | None = Field(
        None,
        description="YANG models, MIBs, or API schemas. Example: ['ietf-interfaces', 'IF-MIB']",
        json_schema_extra={
            "tier": "advanced",
            "example": ["ietf-interfaces", "ietf-system"],
            "why_we_need_this": "Standard data models enable multi-vendor automation",
        },
    )


class TimeSyncConfig(BaseModel):
    """Time synchronization configuration.

    Consolidates TimeSyncProfile with clearer structure.
    """

    model_config = ConfigDict(extra="ignore")

    protocol: Literal["ntp", "ntp_authenticated", "ptp", "gps", "manual", "system"] = Field(
        ...,
        description="Time synchronization protocol (system = relies on OS clock)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Different protocols for different accuracy needs (NTP=ms, PTP=ns)",
        },
    )

    required_for_operation: bool = Field(
        default=True,
        description="Device requires accurate time to function (e.g., for certificate validation)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Some devices fail if time is wrong; others tolerate clock drift",
        },
    )

    accuracy_requirement_ms: int | None = Field(
        None,
        description="Required time accuracy in milliseconds. Example: 100 (NTP typical), 1 (PTP)",
        json_schema_extra={
            "tier": "advanced",
            "example": 100,
            "why_we_need_this": "Industrial control systems may require sub-millisecond accuracy",
        },
    )

    external_time_source: str | None = Field(
        None,
        description="External time source requirement. Example: 'pool.ntp.org', 'GPS antenna', 'PTP grandmaster'",
        json_schema_extra={
            "tier": "advanced",
            "example": "0.pool.ntp.org",
            "why_we_need_this": "NetOps needs to provide NTP servers or GPS timing infrastructure",
        },
    )


# =============================================================================
# OBSERVABILITY PROFILE (v1.0 - CONSOLIDATED)
# =============================================================================

# =============================================================================
# VULNERABILITY MODELS (P0-2, P1-4: Enhanced with CVSS vectors and CWE)
# =============================================================================


class VulnerabilityReference(BaseModel):
    """External vulnerability reference (NVD, vendor advisory, ICS-CERT)."""

    type: str = Field(
        ...,
        description="Reference type: nvd, vendor_advisory, ics_cert, cwe, other",
        json_schema_extra={"tier": "extended", "example": "vendor_advisory"},
    )

    summary: str = Field(
        ...,
        description="Human-readable reference summary",
        json_schema_extra={"tier": "extended", "example": "Siemens ProductCERT Advisory"},
    )

    url: str = Field(
        ...,
        description="URL to external reference",
        json_schema_extra={
            "tier": "extended",
            "example": "https://cert-portal.siemens.com/productcert/pdf/ssa-123456.pdf",
        },
    )


class VulnerabilityDetail(BaseModel):
    """Individual vulnerability details extracted from VEX."""

    cve_id: str = Field(
        ...,
        description="CVE identifier or vendor vulnerability ID",
        json_schema_extra={"tier": "extended", "example": "CVE-2020-25649"},
    )

    cwes: list[int] | None = Field(
        None,
        description="CWE (Common Weakness Enumeration) IDs for attack pattern classification",
        json_schema_extra={
            "tier": "extended",
            "example": [22, 78],
            "why_we_need_this": "Security teams need CWE for attack pattern mapping and risk assessment",
        },
    )

    severity: str = Field(
        ...,
        description="Severity level: critical, high, medium, low, info",
        json_schema_extra={"tier": "core", "example": "high"},
    )

    cvss_score: float | None = Field(
        None,
        ge=0.0,
        le=10.0,
        description="CVSS base score (0.0-10.0)",
        json_schema_extra={"tier": "extended", "example": 7.5},
    )

    cvss_vector: str | None = Field(
        None,
        description="CVSS vector string showing exploitability (AV, AC, PR, UI, etc.)",
        json_schema_extra={
            "tier": "core",
            "example": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "why_we_need_this": "Security teams need vector to assess exploitability context (network vs local, privileges required)",
        },
    )

    threat_description: str | None = Field(
        None,
        description="Detailed threat/impact description from VEX",
        json_schema_extra={
            "tier": "extended",
            "example": "An attacker with network access to Port 0/UDP could cause a denial of service condition by sending specially crafted PROFINET DCP packets.",
            "why_we_need_this": "Security teams need threat context to assess real-world exploitability",
        },
    )

    remediation_guidance: str | None = Field(
        None,
        description="Vendor remediation guidance from VEX",
        json_schema_extra={
            "tier": "extended",
            "example": "Update to V2.9.4 or later version. This vulnerability is fixed in the current firmware version.",
            "why_we_need_this": "Buyers need patch guidance for remediation planning",
        },
    )

    affected_versions: list[str] | None = Field(
        None,
        description="Product versions affected by this vulnerability",
        json_schema_extra={
            "tier": "extended",
            "example": ["V2.9.0", "V2.9.1", "V2.9.2", "V2.9.3"],
            "why_we_need_this": "Buyers need to verify if their deployed version is vulnerable",
        },
    )

    fixed_versions: list[str] | None = Field(
        None,
        description="Product versions where vulnerability is fixed",
        json_schema_extra={
            "tier": "extended",
            "example": ["V2.9.4"],
            "why_we_need_this": "Buyers need to know target version for patching",
        },
    )

    references: list[VulnerabilityReference] | None = Field(
        None,
        description="External references (NVD, vendor advisories, ICS-CERT)",
        json_schema_extra={
            "tier": "extended",
            "example": [
                {
                    "type": "nvd",
                    "summary": "NVD Database",
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-49679",
                },
                {
                    "type": "vendor_advisory",
                    "summary": "Siemens Advisory",
                    "url": "https://cert-portal.siemens.com/productcert/pdf/ssa-123456.pdf",
                },
            ],
            "why_we_need_this": "Direct links to NVD and vendor advisories for verification",
        },
    )

    analysis_state: str | None = Field(
        None,
        description="Vendor analysis state: affected, not_affected, in_triage, resolved",
        json_schema_extra={"tier": "extended", "example": "resolved"},
    )

    analysis_justification: str | None = Field(
        None,
        description="Why vulnerability doesn't affect product: code_not_reachable, inline_mitigations_already_exist, etc.",
        json_schema_extra={
            "tier": "extended",
            "example": "code_not_reachable",
            "why_we_need_this": "Justifications demonstrate vendor due diligence for audit compliance",
        },
    )

    vendor_response: list[str] | None = Field(
        None,
        description="Vendor response actions: will_not_fix, update, workaround_available, rollback, etc.",
        json_schema_extra={
            "tier": "extended",
            "example": ["workaround_available", "will_not_fix"],
            "why_we_need_this": "Buyers need to know if fix is coming or workaround is required",
        },
    )

    advisory_urls: list[str] | None = Field(
        None,
        description="URLs to vendor security advisories with patch details",
        json_schema_extra={
            "tier": "extended",
            "example": ["https://access.redhat.com/errata/RHSA-2020:5568"],
            "why_we_need_this": "Direct links to patches for remediation planning",
        },
    )

    detection_tool: str | None = Field(
        None,
        description="Tool used to detect vulnerability (Trivy, Grype, Snyk, etc.)",
        json_schema_extra={"tier": "advanced", "example": "Trivy v0.50.0"},
    )

    affected_components: list[str] | None = Field(
        None,
        description="Package URLs (PURLs) of components affected by this vulnerability",
        json_schema_extra={
            "tier": "extended",
            "example": ["pkg:npm/express@4.17.1", "pkg:golang/stdlib@1.20.12"],
            "why_we_need_this": "Links CVEs to specific packages for targeted remediation",
        },
    )

    affected_ecosystems: list[str] | None = Field(
        None,
        description="Package ecosystems affected (extracted from PURLs): npm, golang, pypi, maven, etc.",
        json_schema_extra={
            "tier": "extended",
            "example": ["golang"],
            "why_we_need_this": "Enables ecosystem-level filtering and mismatch detection "
            "(e.g., Go CVEs in a Node.js application from container image scanning)",
        },
    )


class VulnerabilitySummary(BaseModel):
    """Summary of vulnerability status from VEX document."""

    total_vulnerabilities: int = Field(
        default=0, ge=0, description="Total number of vulnerabilities found"
    )

    affected: int = Field(default=0, ge=0, description="Vulnerabilities that affect this product")
    not_affected: int = Field(
        default=0, ge=0, description="Vulnerabilities that do not affect this product"
    )
    under_investigation: int = Field(
        default=0, ge=0, description="Vulnerabilities under vendor investigation"
    )
    fixed: int = Field(default=0, ge=0, description="Vulnerabilities fixed in this version")

    critical_count: int = Field(default=0, ge=0, description="Critical severity count")
    high_count: int = Field(default=0, ge=0, description="High severity count")
    medium_count: int = Field(default=0, ge=0, description="Medium severity count")
    low_count: int = Field(default=0, ge=0, description="Low severity count")

    sample_cves: list[str] = Field(
        default_factory=list, description="Sample CVE IDs (limited to 10)"
    )

    # P0-2 and P1-4: Detailed vulnerability list with CVSS vectors and CWE
    detailed_vulnerabilities: list[VulnerabilityDetail] | None = Field(
        None,
        description="Detailed vulnerability information with CVSS vectors, CWE classifications, and vendor analysis",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Detailed context for security team triage and risk assessment",
        },
    )

    ecosystem_breakdown: dict[str, int] | None = Field(
        None,
        description="Vulnerability count by package ecosystem (npm, golang, pypi, maven, etc.)",
        json_schema_extra={
            "tier": "extended",
            "example": {"golang": 28, "npm": 3},
            "why_we_need_this": "Reveals which dependency ecosystems carry the most vulnerability risk. "
            "Helps identify container-inherited vs application-native vulnerabilities.",
        },
    )

    ecosystem_mismatch_warnings: list[str] | None = Field(
        None,
        description="Warnings when VEX vulnerabilities target ecosystems not matching the primary application stack. "
        "Common cause: container image scanning picks up Go/Python/etc. binaries bundled in the image.",
        json_schema_extra={
            "tier": "extended",
            "example": [
                "28 vulnerabilities target 'golang' packages, but SBOM is predominantly 'npm' (96%). "
                "These likely originate from container image system dependencies (e.g., esbuild Go binary)."
            ],
            "why_we_need_this": "Prevents infosec teams from misattributing container-level vulnerabilities "
            "to the application codebase. Critical for accurate risk assessment.",
        },
    )


# =============================================================================
# OBSERVABILITY PROFILE (ENHANCED WITH VULNERABILITY SUMMARY)
# =============================================================================


# P2-8: Operational context from OBOM (internal.* properties)
class OperationalContext(BaseModel):
    """Operational deployment context extracted from OBOM.

    Captures internal operational metadata like deployment environment,
    ownership information, backup strategies, and migration plans.
    Used for incident response, cost allocation, and operational planning.
    """

    deployment_environment: str | None = Field(
        None,
        description="Deployment environment. Example: 'production', 'staging', 'development'",
        json_schema_extra={
            "example": "production",
            "why_we_need_this": "Criticality assessment for incident response",
        },
    )

    deployment_region: str | None = Field(
        None,
        description="Geographic deployment region. Example: 'us-east-1', 'eu-west-1', 'on-prem-datacenter-03'",
        json_schema_extra={
            "example": "us-east-1",
            "why_we_need_this": "Data residency compliance and disaster recovery planning",
        },
    )

    owner_team: str | None = Field(
        None,
        description="Owning team or business unit",
        json_schema_extra={
            "example": "Platform Engineering",
            "why_we_need_this": "Cost allocation and incident escalation",
        },
    )

    owner_email: str | None = Field(
        None,
        description="Contact email for owning team",
        json_schema_extra={
            "example": "platform-eng@example.org",
            "why_we_need_this": "Incident response contact information",
        },
    )

    backup_strategy: str | None = Field(
        None,
        description="Backup and recovery strategy. Example: 'Daily snapshots to S3, 30-day retention'",
        json_schema_extra={
            "example": "Daily snapshots to S3, 30-day retention",
            "why_we_need_this": "Disaster recovery and RTO/RPO planning",
        },
    )

    migration_plan: str | None = Field(
        None,
        description="Migration or decommissioning plan",
        json_schema_extra={
            "example": "Migrate to v2 architecture by Q3 2026",
            "why_we_need_this": "Technical debt tracking and resource planning",
        },
    )

    cost_center: str | None = Field(
        None,
        description="Internal cost center or budget code",
        json_schema_extra={
            "example": "CC-1234-PLATFORM",
            "why_we_need_this": "Cost allocation and chargeback",
        },
    )

    monitoring_dashboard_url: str | None = Field(
        None,
        description="URL to monitoring dashboard (Grafana, Datadog, etc.)",
        json_schema_extra={
            "example": "https://grafana.example.org/d/xyz123",
            "why_we_need_this": "Quick access during incident response",
        },
    )

    runbook_url: str | None = Field(
        None,
        description="URL to operational runbook or wiki",
        json_schema_extra={
            "example": "https://wiki.example.org/runbooks/platform-service",
            "why_we_need_this": "Incident response procedures",
        },
    )


class ObservabilityProfile(BaseModel):
    """Logging, management, and monitoring capabilities.

    Covers how operators interact with your device, collect logs, and monitor system health.
    Essential for SOC integration, incident response, and operational management.

    **Key areas:**
    - Logging: Where logs go, what formats, what gets logged
    - Management Interfaces: APIs, CLI, web UI access methods
    - Time Synchronization: NTP, PTP, or other time sources
    - Monitoring: Health metrics, performance telemetry
    - Vulnerability Status: VEX-derived vulnerability exploitability (from separate VEX document)

    **Completion tiers:**
    - Tier 1 (Core): Basic logging and management access (~3 min)
    - Tier 2 (Extended): Detailed log formats, management protocols, time sync config (~10 min)
    - Tier 3 (Advanced): Advanced monitoring, telemetry endpoints, vulnerability summary (~5 min)
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    # =========================================================================
    # SECTION 1: LOGGING & AUDIT TRAIL (Tier 1 + 2)
    # =========================================================================

    log_destinations: list[LogDestination] = Field(
        default_factory=list,
        description="All log output destinations (local, syslog, SIEM, etc.)",
        json_schema_extra={
            "tier": "core",
            "example": [
                {
                    "destination_type": "local_file",
                    "log_format": "json",
                    "log_sources": ["system", "application"],
                },
                {
                    "destination_type": "remote_syslog",
                    "log_format": "syslog",
                    "log_sources": ["security", "audit"],
                    "tls_required": True,
                },
            ],
            "why_we_need_this": "SIEM integration requires knowing where/how to collect logs",
            "validation_baseline": "TF-SL-FR6-CR6.1",
        },
    )

    supports_remote_logging: bool = Field(
        default=False,
        description="Device can send logs to remote syslog/SIEM",
        json_schema_extra={
            "tier": "core",
            "example": True,
            "why_we_need_this": "Centralized logging is security best practice (local logs can be tampered)",
        },
    )

    log_retention_policy: str | None = Field(
        None,
        description="Default log retention policy. Example: '90 days local, 1 year SIEM'",
        json_schema_extra={
            "tier": "extended",
            "example": "90 days local, indefinite if sent to SIEM",
            "why_we_need_this": "Compliance regulations mandate log retention periods",
        },
    )

    # =========================================================================
    # SECTION 2: MANAGEMENT INTERFACES (Tier 1 + 2 + 3)
    # =========================================================================

    management_interfaces: list[ManagementInterface] = Field(
        default_factory=list,
        description="All device management/configuration interfaces",
        json_schema_extra={
            "tier": "core",
            "example": [
                {"interface_type": "web_ui", "enabled_by_default": True, "port": 443},
                {"interface_type": "cli_ssh", "enabled_by_default": True, "port": 22},
                {"interface_type": "snmp", "enabled_by_default": False, "port": 161},
            ],
            "why_we_need_this": "NetOps needs to know how to configure/monitor the device",
        },
    )

    default_management_disabled: bool = Field(
        default=False,
        description="All management interfaces disabled until explicitly enabled (zero-trust posture)",
        json_schema_extra={
            "tier": "extended",
            "example": False,
            "why_we_need_this": "Zero-trust requires opt-in management access",
        },
    )

    supports_automation: bool = Field(
        default=False,
        description="Device supports automation via API/NETCONF/Ansible (not just manual GUI)",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Modern NetOps requires automation (Terraform, Ansible, CI/CD)",
        },
    )

    read_only_monitoring_mode: bool = Field(
        default=False,
        description="Supports read-only monitoring without configuration privileges",
        json_schema_extra={
            "tier": "advanced",
            "example": True,
            "why_we_need_this": "Security monitoring should not require admin credentials",
        },
    )

    # =========================================================================
    # SECTION 3: TIME SYNCHRONIZATION (Tier 2 + 3)
    # =========================================================================

    time_sync_config: TimeSyncConfig | None = Field(
        None,
        description="Time synchronization configuration (NTP, PTP, GPS)",
        json_schema_extra={
            "tier": "extended",
            "example": {
                "protocol": "ntp",
                "required_for_operation": True,
                "external_time_source": "pool.ntp.org",
            },
            "why_we_need_this": "Accurate time is critical for log correlation, certificate validation, OTA updates",
        },
    )

    time_zone_configurable: bool = Field(
        default=True,
        description="Device time zone can be configured (not hardcoded UTC)",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "Local time zones simplify log interpretation for regional teams",
        },
    )

    clock_drift_tolerance_ppm: int | None = Field(
        None,
        description="Acceptable clock drift in parts-per-million before alarm. Example: 100 (typical), 10 (critical systems)",
        json_schema_extra={
            "tier": "advanced",
            "example": 100,
            "why_we_need_this": "Critical systems (power grid, finance) require tight clock synchronization",
        },
    )

    # =========================================================================
    # SECTION 4: MONITORING & TELEMETRY (Tier 2 + 3)
    # =========================================================================

    health_check_endpoint: str | None = Field(
        None,
        description="HTTP(S) health check endpoint for load balancers/orchestrators. Example: '/health', '/api/status'",
        json_schema_extra={
            "tier": "extended",
            "example": "/api/v1/health",
            "why_we_need_this": "Kubernetes/cloud load balancers need health check endpoint",
        },
    )

    metrics_export_formats: (
        list[Literal["prometheus", "statsd", "influxdb", "graphite", "snmp_traps"]] | None
    ) = Field(
        None,
        description="Metrics/telemetry export formats (device can export to multiple systems simultaneously)",
        json_schema_extra={
            "tier": "extended",
            "example": ["prometheus", "statsd"],
            "valid_values": ["prometheus", "statsd", "influxdb", "graphite", "snmp_traps"],
            "why_we_need_this": "Modern observability stacks often export to multiple destinations (e.g., Prometheus + StatsD + CloudWatch)",
        },
    )

    supports_distributed_tracing: bool = Field(
        default=False,
        description="Supports OpenTelemetry/Zipkin distributed tracing",
        json_schema_extra={
            "tier": "advanced",
            "example": False,
            "why_we_need_this": "Microservices architectures require distributed tracing for debugging",
        },
    )

    alerting_mechanisms: list[Literal["snmp_trap", "syslog", "webhook", "email", "sms"]] | None = (
        Field(
            None,
            description="Alert notification methods",
            json_schema_extra={
                "tier": "advanced",
                "example": ["snmp_trap", "webhook"],
                "why_we_need_this": "Critical alerts need to reach on-call teams immediately",
            },
        )
    )

    # =========================================================================
    # SECTION 5: VULNERABILITY STATUS (Tier 2 - from VEX)
    # =========================================================================

    vulnerability_summary: VulnerabilitySummary | None = Field(
        None,
        description="Summary of vulnerability status from VEX document. NOTE: Full VEX is external (lifecycle.bom_references.vex), this is a lightweight summary for HTML label.",
        json_schema_extra={
            "tier": "extended",  # Tier 2 - important procurement information
            "why_we_need_this": "Procurement teams need quick vulnerability overview without parsing full VEX JSON",
            "data_source": "Aggregated from VEX document (CycloneDX VEX, CSAF, or OpenVEX)",
        },
    )

    # P2-8: Operational context from OBOM
    operational_context: OperationalContext | None = Field(
        None,
        description="Operational deployment metadata from OBOM (internal.* properties)",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "Incident response, cost allocation, and operational planning",
            "data_source": "Extracted from OBOM internal.deployment.*, internal.owners.*, internal.backup.* properties",
        },
    )


# =============================================================================
# COMPONENT METADATA MODELS (P0-3, P2-7, P2-9: SBOM enrichment)
# =============================================================================


class ExternalReference(BaseModel):
    """External reference link (VCS, documentation, issue tracker, distribution)."""

    type: str = Field(
        ...,
        description="Reference type: vcs, documentation, issue-tracker, distribution, website, build-system, etc.",
        json_schema_extra={"tier": "extended", "example": "vcs"},
    )

    url: str = Field(
        ...,
        description="URL to the external resource",
        json_schema_extra={
            "tier": "extended",
            "example": "https://github.com/apache/logging-log4j2",
        },
    )

    comment: str | None = Field(None, description="Additional context about the reference")


class ComponentHash(BaseModel):
    """Hash for integrity verification (P2-7)."""

    algorithm: str = Field(
        ...,
        description="Hash algorithm: SHA-256, SHA-512, SHA3-256, etc.",
        json_schema_extra={"tier": "extended", "example": "SHA-256"},
    )

    value: str = Field(
        ...,
        description="Hash value in hexadecimal",
        json_schema_extra={"tier": "extended", "example": "abc123def456..."},
    )


class ComponentEvidence(BaseModel):
    """Evidence of component presence and licensing (P2-9)."""

    licenses: list[str] | None = Field(
        None,
        description="License identifiers with confidence scores",
        json_schema_extra={"tier": "advanced", "example": ["Apache-2.0 (confidence: 1.0)"]},
    )

    copyright_statements: list[str] | None = Field(
        None,
        description="Copyright statements extracted from source code",
        json_schema_extra={
            "tier": "advanced",
            "example": ["Copyright 2014-2020 The Apache Software Foundation"],
        },
    )

    occurrence_locations: list[str] | None = Field(
        None,
        description="File paths where component was detected",
        json_schema_extra={"tier": "advanced", "example": ["/usr/lib/log4j-core-2.13.3.jar"]},
    )


class ComponentMetadata(BaseModel):
    """Rich component metadata from SBOM (P0-3, P2-7, P2-9)."""

    name: str = Field(
        ...,
        description="Component name",
        json_schema_extra={"tier": "core", "example": "log4j-core"},
    )

    version: str | None = Field(
        None,
        description="Component version",
        json_schema_extra={"tier": "core", "example": "2.13.3"},
    )

    purl: str | None = Field(
        None,
        description="Package URL (PURL) for universal component identification",
        json_schema_extra={
            "tier": "extended",
            "example": "pkg:maven/org.apache.logging.log4j/log4j-core@2.13.3",
        },
    )

    cpe: str | None = Field(
        None,
        description="Common Platform Enumeration (CPE 2.3) identifier for NVD vulnerability matching",
        json_schema_extra={
            "tier": "extended",
            "example": "cpe:2.3:a:apache:log4j:2.13.3:*:*:*:*:*:*:*",
            "why_we_need_this": "Primary key for NVD/OVD vulnerability database lookups",
        },
    )

    cpes: list[str] | None = Field(
        None,
        description="Additional CPE identifiers (vendor name variants) for broader NVD matching",
        json_schema_extra={
            "tier": "extended",
            "example": [
                "cpe:2.3:a:apache:log4j:2.13.3:*:*:*:*:*:*:*",
                "cpe:2.3:a:apache:log4j_core:2.13.3:*:*:*:*:*:*:*",
            ],
            "why_we_need_this": "Multiple CPE variants catch more CVEs — vendors use inconsistent naming",
        },
    )

    ecosystem: str | None = Field(
        None,
        description="Package ecosystem/language (e.g., nuget, npm, maven, pypi, golang)",
        json_schema_extra={
            "tier": "extended",
            "example": "nuget",
            "why_we_need_this": "Scopes vulnerability lookups to correct advisory database",
        },
    )

    component_type: str | None = Field(
        None,
        description="Component type: library, application, framework, operating-system, device, etc.",
        json_schema_extra={"tier": "extended", "example": "library"},
    )

    license: str | None = Field(
        None,
        description="Primary license identifier (SPDX)",
        json_schema_extra={"tier": "extended", "example": "Apache-2.0"},
    )

    # P0-3: External references for supply chain transparency
    external_references: list[ExternalReference] | None = Field(
        None,
        description="Links to VCS, documentation, issue tracker, distribution, etc.",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Supply chain transparency - buyers verify source authenticity, find patches, review licenses",
        },
    )

    # P2-7: Component hashes for integrity verification
    hashes: list[ComponentHash] | None = Field(
        None,
        description="Cryptographic hashes for integrity verification",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "Supply chain attack detection - verify components haven't been tampered with",
        },
    )

    # P2-9: Component evidence for licensing
    evidence: ComponentEvidence | None = Field(
        None,
        description="Evidence of component presence, licensing, and copyright",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "Legal review and license compliance audits",
        },
    )


# =============================================================================
# LIFECYCLE, CLOUD, AND AI PROFILES (v1.0 - ENHANCED WITH TIERS)
# =============================================================================


class Supplier(BaseModel):
    """Component supplier from MBOM."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    name: str = Field(
        ...,
        description="Supplier/manufacturer name",
        json_schema_extra={"tier": "extended", "example": "Infineon Technologies"},
    )

    part_number: str = Field(
        ...,
        alias="partNumber",
        description="Part number for this supplier",
        json_schema_extra={"tier": "extended", "example": "SLB9670VQ2.0"},
    )

    component_name: str = Field(
        ...,
        alias="componentName",
        description="Component name",
        json_schema_extra={"tier": "extended", "example": "TPM 2.0 Module"},
    )

    location: str | None = Field(
        None,
        description="Supplier location (city, country)",
        json_schema_extra={
            "tier": "extended",
            "example": "Munich, Germany",
            "why_we_need_this": "NIS2 Article 21 requires supply chain transparency including geographic sourcing",
        },
    )


class ManufacturingProcess(BaseModel):
    """Manufacturing process step from MBOM."""

    step: str = Field(
        ...,
        description="Process step name",
        json_schema_extra={"tier": "extended", "example": "PCB Assembly"},
    )

    description: str = Field(
        ...,
        description="Process description",
        json_schema_extra={
            "tier": "extended",
            "example": "Surface mount technology (SMT) assembly with automated optical inspection (AOI)",
        },
    )


class LifecycleProfile(BaseModel):
    """**SOFTWARE LIFECYCLE PROFILE (v1.0)**

    Tracks software updates, SBOM, end-of-life, and installed components.
    Critical for vulnerability management, compliance (EO 14028), and supply chain security.

    **Tier Breakdown:**
    - Tier 1 (Core): 3 fields, 2 minutes - "When does support end? How do updates work?"
    - Tier 2 (Extended): 2 fields, 5 minutes - "What's installed? Where's the SBOM?"
    - Tier 3 (Advanced): 2 fields, 3 minutes - "Runtime discovery data"

    Maps to baselines: TF_LIFECYCLE_V1
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    eol_date: date | None = Field(
        None,
        description="End-of-life date (no more security updates after this)",
        json_schema_extra={
            "tier": "core",
            "example": "2028-12-31",
            "why_we_need_this": "Security teams need to plan migrations before support ends",
            "validation_baseline": "TF-LIFE-001",
        },
    )

    update_mechanism: (
        Literal[
            "manual_download",
            "manual_update",
            "automatic_check",
            "automatic_install",
            "automatic_update",
            "enterprise_managed",
            "airgap_usb",
            "signed_package",
            "container_registry",
            "container_image",
            "firmware_update",
            "ota_encrypted",
        ]
        | None
    ) = Field(
        None,
        description="How software updates are delivered and installed",
        json_schema_extra={
            "tier": "core",
            "example": "automatic_check",
            "valid_values": [
                "manual_download",
                "automatic_check",
                "automatic_install",
                "enterprise_managed",
                "airgap_usb",
                "signed_package",
                "container_registry",
                "ota_encrypted",
            ],
            "why_we_need_this": "Security teams need to know if device can be patched remotely or requires physical access",
            "validation_baseline": "TF-CORE-007",
        },
    )

    update_frequency: str | None = Field(
        None,
        description="Expected update release cadence. Preferred: on_demand, monthly, quarterly, annually, continuous. Custom descriptions allowed for complex schedules.",
        json_schema_extra={
            "tier": "core",
            "example": "quarterly",
            "recommended_values": ["on_demand", "monthly", "quarterly", "annually", "continuous"],
            "why_we_need_this": "Buyers need to know if device gets timely security patches",
        },
    )

    rollback_supported: bool | None = Field(
        None,
        description="A failed or faulty update can be rolled back to the previous version",
        json_schema_extra={
            "tier": "core",
            "example": True,
            "why_we_need_this": "Without rollback, a bad update can leave the device out of service",
        },
    )

    # =========================================================================
    # BOM REFERENCES (consolidated v2.0)
    # Paths are used by tf-generate for auto-scanning — no CLI args needed.
    # =========================================================================

    bom_references: dict[str, Any] | None = Field(
        None,
        description="Bill of Materials file references by type. Each entry names one file, and "
        "the entries describe this component only. Paths are relative to vendor template "
        "or absolute. tf-generate auto-scans these files, so it needs no CLI args. "
        "Supported keys: sbom, cbom, hbom, mbom, obom, saasbom, vex. "
        "Each entry can be a string path or an object with 'path' and optional 'format'.",
        json_schema_extra={
            "tier": "extended",
            "example": {
                "sbom": {"path": "./bom/product-sbom.cdx.json", "format": "cyclonedx"},
                "cbom": {"path": "./bom/product-cbom.cdx.json", "format": "cyclonedx"},
                "hbom": {"path": "./bom/product-hbom.cdx.json", "format": "cyclonedx"},
                "vex": {"path": "./bom/product-vex.json", "format": "openvex"},
            },
            "why_we_need_this": "Single location for all BOM file paths. tf-generate reads these paths "
            "and auto-scans the referenced files, so it needs no --sbom, --vex or --bom-file "
            "options.",
            "supported_keys": ["sbom", "cbom", "hbom", "mbom", "obom", "saasbom", "vex"],
        },
    )

    suppliers: list[Supplier] | None = Field(
        None,
        description="Component suppliers from MBOM (NIS2 Article 21 compliance)",
        json_schema_extra={
            "tier": "extended",
            "example": [
                {
                    "name": "Infineon Technologies",
                    "partNumber": "SLB9670VQ2.0",
                    "componentName": "TPM 2.0 Module",
                    "location": "Munich, Germany",
                },
                {
                    "name": "Siemens Electronics Assembly",
                    "partNumber": "PCB-S7-1500-MAIN-V3",
                    "componentName": "Main PCB Assembly",
                    "location": "Amberg, Germany",
                },
            ],
            "why_we_need_this": "NIS2 Article 21 requires supply chain transparency including supplier disclosure",
        },
    )

    manufacturing_processes: list[ManufacturingProcess] | None = Field(
        None,
        alias="manufacturingProcesses",
        description="Manufacturing process steps from MBOM",
        json_schema_extra={
            "tier": "advanced",
            "example": [
                {
                    "step": "PCB Assembly",
                    "description": "Surface mount technology (SMT) with automated optical inspection",
                },
                {
                    "step": "Firmware Flashing",
                    "description": "Secure firmware provisioning with device-unique keys",
                },
            ],
            "why_we_need_this": "Manufacturing process transparency for quality assurance and supply chain security",
        },
    )

    # Optional: Lightweight SBOM summary metadata (NOT full SBOM JSON)
    # Use --sbom-summary flag to generate from external SBOM file
    sbom_data: dict[str, Any] | None = Field(
        None,
        description="Lightweight SBOM summary metadata (package count, license breakdown, top dependencies). NOT full SBOM JSON - bom_references.sbom names the SBOM file.",
        json_schema_extra={
            "tier": "advanced",
            "example": {
                "total_packages": 243,
                "direct_dependencies": 12,
                "license_summary": {"MIT": 180, "Apache-2.0": 45, "GPL-3.0": 2},
                "top_dependencies": ["openssl-3.0.2", "nginx-1.24.0", "python3-3.11"],
                "known_vulnerabilities_count": 3,
            },
            "why_we_need_this": "High-level SBOM stats for quick assessment without parsing full SBOM",
        },
    )

    # NOTE: Removed installed_packages and services fields - these duplicate CycloneDX functionality
    # and bloat TechFacts artifacts. All detailed inventory should be in external SBOM file that bom_references.sbom names.
    # For component type detection, use SBOM metadata or vendor-provided component.type field.

    # P0-3: Critical component metadata for supply chain transparency
    critical_components: list[ComponentMetadata] | None = Field(
        None,
        description="Top 10-20 most critical software components with supply chain metadata (external refs, hashes, evidence)",
        json_schema_extra={
            "tier": "advanced",
            "example": [
                {
                    "name": "openssl",
                    "version": "3.0.2",
                    "purl": "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10",
                    "component_type": "library",
                    "license": "Apache-2.0",
                    "external_references": [
                        {"type": "vcs", "url": "https://github.com/openssl/openssl"},
                        {"type": "documentation", "url": "https://www.openssl.org/docs/"},
                    ],
                }
            ],
            "why_we_need_this": "Supply chain transparency for security audits and compliance (VCS verification, vulnerability tracking, license review)",
        },
    )

    @field_validator("eol_date", mode="before")
    @classmethod
    def parse_date(cls, v: Any) -> Any:
        """Parse date from string if needed."""
        if v is None:
            return None
        if isinstance(v, str):
            # Handle N/A, none, empty strings from vendor templates
            normalized = v.strip().lower()
            if normalized in ("na", "n/a", "none", "null", "", "tbd", "tba", "unknown"):
                return None
            return date.fromisoformat(v)
        return v


class CloudService(BaseModel):
    """Cloud service from SaaSBOM."""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    name: str = Field(
        ...,
        description="Service name",
        json_schema_extra={"tier": "extended", "example": "Siemens MindSphere"},
    )

    provider: str = Field(
        ...,
        description="Service provider name",
        json_schema_extra={"tier": "extended", "example": "Siemens AG"},
    )

    endpoints: list[str] = Field(
        default_factory=list,
        description="API endpoints/URLs",
        json_schema_extra={
            "tier": "extended",
            "example": ["https://gateway.eu1.mindsphere.io/api/agentmanagement/v3"],
            "why_we_need_this": "Firewall configuration and TLS inspection bypass lists",
        },
    )

    authenticated: bool = Field(
        default=False,
        description="Requires authentication",
        json_schema_extra={"tier": "extended", "example": True},
    )

    data_types: list[str] = Field(
        default_factory=list,
        alias="dataTypes",
        description="Types of data transmitted to this service",
        json_schema_extra={
            "tier": "extended",
            "example": ["operational-telemetry", "diagnostic-logs"],
            "why_we_need_this": "Privacy impact assessment (GDPR, CCPA)",
        },
    )


class CloudProfile(BaseModel):
    """Cloud service dependencies and integration requirements.

    Covers cloud connectivity needs, data residency, and offline behavior.
    Critical for understanding internet dependencies and cloud vendor lock-in.

    **Key questions answered:**
    - Does your device require cloud connectivity to function?
    - Which cloud provider and services does it use?
    - What happens if internet/cloud is unavailable?
    - Where is data stored (data residency)?

    **Completion tiers:**
    - Tier 1 (Core): Cloud required? Offline behavior? (~2 min)
    - Tier 2 (Extended): Cloud provider, services used, data types transmitted (~5 min)
    - Tier 3 (Advanced): API rate limits, data residency regions (~3 min)
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    requires_cloud_connectivity: bool = Field(
        default=False,
        description="Device requires internet/cloud connectivity to function",
        json_schema_extra={
            "tier": "core",
            "example": False,
            "why_we_need_this": "Air-gapped environments cannot use cloud-dependent devices",
            "validation_baseline": "TF-LIFE-004",
        },
    )

    offline_graceful_degradation: bool = Field(
        default=True,
        description="Device continues to operate (with reduced features) if cloud unavailable",
        json_schema_extra={
            "tier": "core",
            "example": True,
            "why_we_need_this": "Critical infrastructure needs resilience to internet outages",
        },
    )

    cloud_providers: list[str] | None = Field(
        None,
        description="Cloud service providers used (multi-cloud is standard). Example: ['aws', 'azure', 'gcp']. Recommended values: aws, azure, gcp, alibaba, oracle, vendor_private. Custom names allowed.",
        json_schema_extra={
            "tier": "extended",
            "example": ["aws", "azure"],
            "recommended_values": ["aws", "azure", "gcp", "alibaba", "oracle", "vendor_private"],
            "why_we_need_this": "Multi-cloud deployments are standard; vendor lock-in risk assessment across multiple providers",
        },
    )

    cloud_services_used: list[str] | None = Field(
        None,
        description="Specific cloud services used. Example: ['S3', 'Lambda', 'DynamoDB']",
        json_schema_extra={
            "tier": "extended",
            "example": ["S3", "Lambda", "IoT Core"],
            "why_we_need_this": "Cost estimation and vendor lock-in assessment",
        },
    )

    data_transmitted_to_cloud: list[str] | None = Field(
        None,
        description="Types of data transmitted to cloud services. Preferred: telemetry, logs, config_backup, firmware_updates, user_data, credentials, video_audio, biometrics. Custom types allowed.",
        json_schema_extra={
            "tier": "extended",
            "example": ["telemetry", "logs"],
            "recommended_values": [
                "telemetry",
                "logs",
                "config_backup",
                "firmware_updates",
                "user_data",
                "credentials",
                "video_audio",
                "biometrics",
            ],
            "why_we_need_this": "Privacy impact assessment (GDPR, CCPA) and security classification",
        },
    )

    cloud_endpoints: list[str] | None = Field(
        None,
        description="Cloud API endpoints/domains. Example: ['api.example.com', '*.s3.amazonaws.com']",
        json_schema_extra={
            "tier": "extended",
            "example": ["api.example.com", "telemetry.example.com"],
            "why_we_need_this": "Firewall egress rules; TLS inspection bypass lists",
        },
    )

    data_residency_regions: list[str] | None = Field(
        None,
        description="Supported data residency regions. Example: ['us-east-1', 'eu-west-1']",
        json_schema_extra={
            "tier": "advanced",
            "example": ["us-east-1", "eu-central-1"],
            "why_we_need_this": "GDPR/data sovereignty compliance requires data stays in specific regions",
        },
    )

    api_rate_limits: str | None = Field(
        None,
        description="Cloud API rate limits. Example: '1000 requests/hour per device'",
        json_schema_extra={
            "tier": "advanced",
            "example": "10,000 telemetry points/hour",
            "why_we_need_this": "Large deployments need to verify they won't hit rate limits",
        },
    )

    # P1-6: SaaSBOM service authentication metadata
    authenticated_services: list[str] | None = Field(
        None,
        description="List of services requiring authentication (from SaaSBOM authenticated flag)",
        json_schema_extra={
            "tier": "advanced",
            "example": ["user-api", "admin-dashboard"],
            "why_we_need_this": "Integration planning - know which services need OAuth/API keys",
        },
    )

    trust_boundary_crossing_services: list[str] | None = Field(
        None,
        description="Services that cross trust boundaries (from SaaSBOM x-trust-boundary property)",
        json_schema_extra={
            "tier": "advanced",
            "example": ["public-api", "payment-gateway"],
            "why_we_need_this": "Security review - understand external exposure and data flow",
        },
    )

    cloud_services: list[CloudService] | None = Field(
        None,
        alias="cloudServices",
        description="Detailed cloud service inventory from SaaSBOM",
        json_schema_extra={
            "tier": "extended",
            "example": [
                {
                    "name": "Siemens MindSphere",
                    "provider": "Siemens AG",
                    "endpoints": ["https://gateway.eu1.mindsphere.io/api/agentmanagement/v3"],
                    "authenticated": True,
                    "dataTypes": ["operational-telemetry", "diagnostic-logs"],
                }
            ],
            "why_we_need_this": "Complete cloud dependency visibility for security review and firewall configuration",
        },
    )

    enhanced_data_residency: dict[str, list[str]] | None = Field(
        None,
        alias="enhancedDataResidency",
        description="Data residency by service/data type. Example: {'mindsphere-telemetry': ['EU', 'Frankfurt'], 'backup-storage': ['US', 's3-us-east-1']}",
        json_schema_extra={
            "tier": "advanced",
            "example": {
                "mindsphere-telemetry": ["EU", "Frankfurt"],
                "backup-storage": ["US", "s3-us-east-1"],
            },
            "why_we_need_this": "GDPR Article 44 requires knowledge of data transfer locations for cross-border data flows",
        },
    )

    # =========================================================================
    # BACKUP & RECOVERY (TCA Section 13)
    # =========================================================================

    backup_supported: bool = Field(
        default=False,
        description="Solution supports configuration/data backup",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Business continuity planning requires understanding backup capabilities",
        },
    )

    backup_frequency: str | None = Field(
        None,
        description="Backup frequency. Example: 'daily', 'hourly', 'continuous', 'manual_only'",
        json_schema_extra={
            "tier": "extended",
            "examples": ["continuous", "hourly", "daily", "weekly", "manual_only"],
            "why_we_need_this": "RPO (Recovery Point Objective) depends on backup frequency",
        },
    )

    backup_encrypted: bool = Field(
        default=False,
        description="Backups are encrypted at rest (not plaintext)",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Unencrypted backups are a common data exfiltration vector",
        },
    )

    backup_storage_location: str | None = Field(
        None,
        description="Where backups are stored. Example: 'local_device', 'cloud_s3', 'on_premise_nas', 'vendor_cloud'",
        json_schema_extra={
            "tier": "extended",
            "examples": [
                "local_device",
                "cloud_s3",
                "cloud_azure_blob",
                "on_premise_nas",
                "vendor_cloud",
            ],
            "why_we_need_this": "Data residency and access control requirements apply to backup storage",
        },
    )

    rto_hours: int | None = Field(
        None,
        ge=0,
        description="Recovery Time Objective — maximum acceptable downtime in hours. Example: 4",
        json_schema_extra={
            "tier": "extended",
            "example": 4,
            "why_we_need_this": "Business continuity SLA; determines infrastructure redundancy requirements",
        },
    )

    rpo_hours: int | None = Field(
        None,
        ge=0,
        description="Recovery Point Objective — maximum acceptable data loss in hours. Example: 1",
        json_schema_extra={
            "tier": "extended",
            "example": 1,
            "why_we_need_this": "Determines backup frequency needed to meet data loss tolerance",
        },
    )

    dr_plan_url: str | None = Field(
        None,
        description="URL or reference to disaster recovery plan documentation",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "Business continuity audits require documented DR procedures",
        },
    )


class AITransparencyProfile(BaseModel):
    """**AI/ML TRANSPARENCY PROFILE (v1.0)**

    Documents AI/ML models for transparency, bias assessment, and regulatory compliance.
    Critical for EU AI Act, algorithmic accountability, and responsible AI procurement.

    **Tier Breakdown:**
    - Tier 1 (Core): 2 fields, 2 minutes - "What does the AI do? Where's the model card?"
    - Tier 2 (Extended): 3 fields, 5 minutes - "Training data? Bias testing? Privacy?"
    - Tier 3 (Advanced): 2 fields, 5 minutes - "Performance metrics, update cadence"

    Data capture profile only: no baseline checks these fields. Vendors can still
    populate them.
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    model_purpose: str = Field(
        ...,
        description="What does the AI model do? Example: 'Facial recognition for access control'",
        json_schema_extra={
            "tier": "core",
            "example": "Anomaly detection for predictive maintenance",
            "why_we_need_this": "EU AI Act requires clear purpose statement for high-risk AI systems",
        },
    )

    model_card_ref: HttpUrl | None = Field(
        None,
        description="URL to model card (standardized ML documentation)",
        json_schema_extra={
            "tier": "core",
            "example": "https://example.com/models/anomaly-detector-v2/card.html",
            "why_we_need_this": "Model cards are emerging standard for AI transparency (Google, Hugging Face)",
        },
    )

    training_data_source: Literal[
        "public_dataset",  # ImageNet, COCO, etc.
        "vendor_proprietary",  # Vendor's private dataset
        "customer_data",  # Trained on customer's data
        "synthetic",  # Synthetic/generated data
        "mixed",  # Combination of sources
    ] = Field(
        ...,
        description="Training data source classification",
        json_schema_extra={
            "tier": "extended",
            "example": "public_dataset",
            "valid_values": [
                "public_dataset",
                "vendor_proprietary",
                "customer_data",
                "synthetic",
                "mixed",
            ],
            "why_we_need_this": "Training on customer data has privacy/IP implications; public datasets may have bias",
        },
    )

    privacy_preserving: bool = Field(
        default=False,
        description="Uses privacy-preserving ML techniques (federated learning, differential privacy, etc.)",
        json_schema_extra={
            "tier": "extended",
            "example": False,
            "why_we_need_this": "Privacy-preserving ML reduces data breach risk and GDPR compliance burden",
        },
    )

    bias_testing_performed: bool = Field(
        default=False,
        description="Model has been tested for bias across demographic groups",
        json_schema_extra={
            "tier": "extended",
            "example": True,
            "why_we_need_this": "EU AI Act and US NIST AI RMF require bias assessment for high-risk systems",
        },
    )

    adversarial_robustness_tested: bool = Field(
        default=False,
        description="Model tested against adversarial attacks (evasion, poisoning, etc.)",
        json_schema_extra={
            "tier": "advanced",
            "example": False,
            "why_we_need_this": "Adversarial ML attacks can fool security systems (facial recognition bypass)",
        },
    )

    model_update_mechanism: Literal["none", "manual", "automatic", "federated"] | None = Field(
        None,
        description="How ML model gets updated with new training data",
        json_schema_extra={
            "tier": "advanced",
            "example": "manual",
            "valid_values": ["none", "manual", "automatic", "federated"],
            "why_we_need_this": "Automatic model updates can introduce regressions or bias drift",
        },
    )


# =============================================================================
# DATA CLASSIFICATION PROFILE (TCA Section 2)
# =============================================================================


class DataClassificationProfile(BaseModel):
    """Data classification and handling profile for security assessments.

    Documents what data the solution processes, its sensitivity level, retention
    policies, and data flow characteristics. This profile enables automated
    population of Technical Controls Assessment (TCA) data classification
    sections and supports compliance with PCI DSS, HIPAA, GDPR, and similar
    data protection frameworks.

    **Key questions answered:**
    - What types of sensitive data does this solution handle?
    - What is the highest data classification level?
    - How long is data retained and how is it disposed of?
    - Does data cross trust boundaries or geographic regions?

    **Completion tiers:**
    - Tier 1 (Core): Classification level and data types (~2 min)
    - Tier 2 (Extended): Retention, disposal, flow diagram reference (~5 min)
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    classification_level: Literal[
        "public", "internal", "sensitive", "highly_sensitive", "restricted"
    ] = Field(
        default="internal",
        description="Highest data classification level handled by this solution",
        json_schema_extra={
            "tier": "core",
            "examples": ["public", "internal", "sensitive", "highly_sensitive", "restricted"],
            "why_we_need_this": "Determines required security controls — higher classification triggers stricter requirements",
        },
    )

    data_categories: list[
        Literal[
            "pci",  # Payment Card Industry (card numbers, CVV)
            "pii",  # Personally Identifiable Information (names, SSN, email)
            "phi",  # Protected Health Information (medical records)
            "financial",  # Financial data (bank accounts, transactions)
            "sox",  # Sarbanes-Oxley regulated financial reporting
            "intellectual_property",  # Trade secrets, proprietary algorithms
            "operational",  # Operational/telemetry data (non-sensitive)
            "public",  # Publicly available data
            "none",  # No data processing
        ]
    ] = Field(
        default_factory=list,
        description="Regulatory categories of data processed by this solution",
        json_schema_extra={
            "tier": "core",
            "example": ["pii", "operational"],
            "why_we_need_this": "Each data category triggers specific compliance requirements (PCI DSS, HIPAA, GDPR)",
        },
    )

    data_types: list[str] | None = Field(
        None,
        description="Specific data types handled. Example: ['user_credentials', 'telemetry', 'device_configuration', 'access_logs']",
        json_schema_extra={
            "tier": "core",
            "examples": [
                "user_credentials",
                "telemetry",
                "device_configuration",
                "access_logs",
                "personal_names",
                "email_addresses",
                "ip_addresses",
                "geolocation",
                "financial_transactions",
                "medical_records",
            ],
            "why_we_need_this": "Granular data type inventory enables precise data flow analysis and DLP configuration",
        },
    )

    data_retention_days: int | None = Field(
        None,
        ge=0,
        description="Data retention period in days. 0 = no retention (real-time processing only). Example: 365",
        json_schema_extra={
            "tier": "extended",
            "example": 365,
            "why_we_need_this": "Data retention policies must comply with regulatory minimums and maximums (GDPR right to erasure)",
        },
    )

    data_disposal_method: (
        Literal[
            "crypto_erase",
            "secure_overwrite",
            "physical_destruction",
            "logical_deletion",
            "automated_expiry",
            "not_applicable",
        ]
        | None
    ) = Field(
        None,
        description="How data is disposed of when retention period expires",
        json_schema_extra={
            "tier": "extended",
            "examples": ["crypto_erase", "secure_overwrite", "automated_expiry"],
            "why_we_need_this": "Regulatory compliance requires documented data destruction procedures",
        },
    )

    data_flow_diagram_url: str | None = Field(
        None,
        description="URL or reference to data flow diagram showing how data moves through the solution",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Security assessments require data flow diagrams for threat modeling",
        },
    )

    cross_border_data_transfer: bool = Field(
        default=False,
        description="Data is transferred across geographic/jurisdictional boundaries",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "GDPR Article 44, CCPA, and other regulations restrict cross-border data transfers",
        },
    )

    data_processing_roles: (
        list[Literal["controller", "processor", "sub_processor", "joint_controller"]] | None
    ) = Field(
        None,
        description="GDPR data processing role(s) of the vendor for this solution",
        json_schema_extra={
            "tier": "extended",
            "examples": ["controller", "processor"],
            "why_we_need_this": "GDPR requires documented controller/processor relationships and appropriate contracts",
        },
    )


# =============================================================================
# VULNERABILITY ASSESSMENT PROFILE (TCA Section 11)
# =============================================================================


class VulnerabilityAssessment(BaseModel):
    """Vulnerability scanning, penetration testing, and code review practices.

    Documents the vendor's proactive security testing practices. This profile
    enables automated population of Technical Controls Assessment (TCA)
    vulnerability management sections.

    **Key questions answered:**
    - How frequently is the solution scanned for vulnerabilities?
    - Has the solution undergone penetration testing?
    - What SAST/DAST/SCA tools are used in the development pipeline?
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    vulnerability_scan_frequency: str | None = Field(
        None,
        description="How often vulnerability scans are performed. Example: 'weekly', 'on_every_release', 'continuous'",
        json_schema_extra={
            "tier": "extended",
            "examples": [
                "continuous",
                "daily",
                "weekly",
                "monthly",
                "quarterly",
                "on_every_release",
            ],
            "why_we_need_this": "Security assessments require documented scanning cadence",
        },
    )

    vulnerability_scan_tools: list[str] | None = Field(
        None,
        description="Vulnerability scanning tools used. Example: ['Qualys', 'Nessus', 'Trivy', 'Grype']",
        json_schema_extra={
            "tier": "extended",
            "examples": ["Qualys", "Nessus", "Tenable.io", "Trivy", "Grype", "Snyk"],
            "why_we_need_this": "Security teams need to validate scanning tool coverage and capabilities",
        },
    )

    sast_enabled: bool = Field(
        default=False,
        description="Static Application Security Testing (SAST) is integrated into the development pipeline",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "SAST catches code-level vulnerabilities before deployment (SDL best practice)",
        },
    )

    dast_enabled: bool = Field(
        default=False,
        description="Dynamic Application Security Testing (DAST) is performed against running instances",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "DAST finds runtime vulnerabilities that SAST cannot (e.g., auth bypass, injection)",
        },
    )

    sca_enabled: bool = Field(
        default=False,
        description="Software Composition Analysis (SCA) scans dependencies for known vulnerabilities",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "SCA is essential for SBOM-based vulnerability management (OSV, NVD lookups)",
        },
    )

    pentest_performed: bool = Field(
        default=False,
        description="Solution has undergone penetration testing by internal or external team",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Penetration testing validates security controls beyond automated scanning",
        },
    )

    pentest_frequency: str | None = Field(
        None,
        description="How often penetration testing is performed. Example: 'annually', 'on_major_release'",
        json_schema_extra={
            "tier": "extended",
            "examples": ["annually", "semi_annually", "on_major_release", "continuous_red_team"],
            "why_we_need_this": "PCI DSS and other frameworks require regular penetration testing",
        },
    )

    pentest_scope: str | None = Field(
        None,
        description="Scope of most recent penetration test. Example: 'full stack including API, web UI, and network'",
        json_schema_extra={
            "tier": "advanced",
            "examples": ["network_only", "web_application", "api_only", "full_stack", "red_team"],
            "why_we_need_this": "Scope determines what was actually tested vs assumed secure",
        },
    )

    last_pentest_date: str | None = Field(
        None,
        description="Date of most recent penetration test (ISO 8601). Example: '2025-06-15'",
        json_schema_extra={
            "tier": "advanced",
            "example": "2025-06-15",
            "why_we_need_this": "Stale pentest results (>12 months) may not reflect current security posture",
        },
    )

    remediation_sla_days: int | None = Field(
        None,
        ge=0,
        description="Target days to remediate vulnerabilities after discovery. Example: 30 for critical, 90 for medium",
        json_schema_extra={
            "tier": "extended",
            "example": 30,
            "why_we_need_this": "Remediation timelines indicate vendor's security response maturity",
        },
    )


# =============================================================================
# CLIENT SERVICES PROFILE (TCA Section 4)
# =============================================================================


class ClientServices(BaseModel):
    """Client-side deployment and access requirements.

    Documents what end-user devices are supported, how the solution is accessed,
    and what client-side components (if any) need to be installed.

    Maps to TCA Section 4: Client Services.
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    supported_devices: (
        list[
            Literal[
                "workstation",
                "laptop",
                "mobile_ios",
                "mobile_android",
                "tablet",
                "thin_client",
                "handheld_scanner",
                "kiosk",
                "browser_only",
                "api_only",
            ]
        ]
        | None
    ) = Field(
        None,
        description="End-user device types supported by this solution",
        json_schema_extra={
            "tier": "core",
            "examples": ["workstation", "laptop", "browser_only"],
            "why_we_need_this": "Determines endpoint security requirements and MDM policy applicability",
        },
    )

    client_installation_required: bool = Field(
        default=False,
        description="Requires software installation on end-user devices (vs. browser/API only)",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Client installations require endpoint compatibility testing and software distribution",
        },
    )

    installation_method: str | None = Field(
        None,
        description="How client software is deployed. Example: 'msi_package', 'app_store', 'browser_extension'",
        json_schema_extra={
            "tier": "extended",
            "examples": [
                "msi_package",
                "dmg_package",
                "app_store",
                "browser_extension",
                "docker_container",
                "snap_package",
            ],
            "why_we_need_this": "IT teams need to plan software distribution and update management",
        },
    )

    minimum_os_requirements: str | None = Field(
        None,
        description="Minimum client OS requirements. Example: 'Windows 10 21H2+, macOS 12+, Ubuntu 22.04+'",
        json_schema_extra={
            "tier": "extended",
            "example": "Windows 10 21H2+, macOS 12+",
            "why_we_need_this": "Compatibility verification with existing endpoint fleet",
        },
    )


# =============================================================================
# COMPLIANCE PROFILE (v1.0 - NEW CONSOLIDATED PROFILE)
# =============================================================================


class ComplianceProfile(BaseModel):
    """Security certifications, compliance standards, and vulnerability disclosure.

    Covers regulatory compliance, security standards adherence, and vulnerability management practices.
    Essential for procurement approvals, compliance audits, and risk assessments.

    **Key areas:**
    - Regulatory Certifications: FCC, CE, UL, IEC standards
    - Security Standards: NIST, ISO, IEC 62443, CIS Benchmarks
    - Vulnerability Management: Security contact, disclosure policy, CVE process
    - Assurance Level: Self-assessed, audited, or certified

    **Completion tiers:**
    - Tier 1 (Core): Certifications and standards compliance (~3 min)
    - Tier 2 (Extended): Security contact, vulnerability process (~5 min)
    - Tier 3 (Advanced): Third-party attestations (~2 min)
    """

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

    # =========================================================================
    # SECTION 1: CERTIFICATIONS & STANDARDS (Tier 1)
    # =========================================================================

    regulatory_certifications: list[str] = Field(
        default_factory=list,
        description="Regulatory certifications. Example: ['FCC Part 15', 'CE', 'UL 2900-1', 'IEC 62443-4-2']",
        json_schema_extra={
            "tier": "core",
            "example": ["FCC Part 15 Class B", "CE Mark", "RCM"],
            "why_we_need_this": "Import/export compliance; many countries require local certifications",
        },
    )

    security_standards_compliance: list[
        Literal[
            "iec_62443",  # Industrial cybersecurity
            "iec_62351",  # Power systems cybersecurity
            "etsi_303_645",  # Consumer IoT security
            "nist_800_53",  # US federal security controls
            "nist_csf",  # Cybersecurity Framework
            "iso_27001",  # Information security management
            "iso_27002",  # Security controls
            "cis_benchmarks",  # CIS hardening guides
            "cis_benchmark",  # CIS benchmark (singular form)
            "pci_dss",  # Payment card industry
            "hipaa",  # Healthcare data protection
            "gdpr",  # EU data protection
            "ccpa",  # California privacy
            "nerc_cip",  # North American power grid
            "tisax",  # Automotive information security
            "ul_2900",  # UL cybersecurity assurance
            "owasp_top_10",  # OWASP Top 10 security risks
            "owasp_asvs",  # OWASP Application Security Verification Standard
            "soc2",  # SOC 2 Type II
            "common_criteria",  # Common Criteria EAL certification
        ]
    ] = Field(
        default_factory=list,
        description="Security standards compliance claims",
        json_schema_extra={
            "tier": "core",
            "example": ["iec_62443", "nist_800_53", "etsi_303_645"],
            "why_we_need_this": "Buyers filter vendors by compliance with industry-specific standards",
        },
    )

    assurance_level: Literal[
        "vendor_self_assessed",
        "vendor_declared",
        "self_attested",
        "third_party_audited",
        "certified",
        "none",
    ] = Field(
        default="vendor_self_assessed",
        description="Level of external validation for security claims (vendor_declared and self_attested are aliases for vendor_self_assessed)",
        json_schema_extra={
            "tier": "core",
            "example": "third_party_audited",
            "valid_values": [
                "vendor_self_assessed",
                "vendor_declared",
                "self_attested",
                "third_party_audited",
                "certified",
                "none",
            ],
            "why_we_need_this": "Self-assessed claims are less trustworthy than third-party audits/certifications",
        },
    )

    # =========================================================================
    # SECTION 2: VULNERABILITY DISCLOSURE & INCIDENT RESPONSE (Tier 2)
    # =========================================================================

    security_contact: str | None = Field(
        None,
        description="PSIRT or security team contact email. Example: 'security@example.com'",
        json_schema_extra={
            "tier": "extended",
            "example": "security@example.com",
            "why_we_need_this": "Researchers need contact point to report vulnerabilities (NIS2 Article 21 requirement)",
            "validation_baseline": "TF-CORE-009",
        },
    )

    pgp_key_id: str | None = Field(
        None,
        description="PGP key fingerprint for encrypted vulnerability reporting",
        json_schema_extra={
            "tier": "advanced",
            "example": "0x1234ABCD5678EF90",
            "why_we_need_this": "Enables encrypted communication for sensitive vulnerability reports",
        },
    )

    vulnerability_disclosure_policy_url: HttpUrl | None = Field(
        None,
        description="URL to vulnerability disclosure policy (VDP), security.txt, or bug bounty program",
        json_schema_extra={
            "tier": "extended",
            "example": "https://example.com/security/vulnerability-disclosure",
            "why_we_need_this": "Responsible disclosure requires public VDP; shows vendor takes security seriously",
        },
    )

    iso_29147_compliant: bool | None = Field(
        None,
        description="Adherence to ISO/IEC 29147 vulnerability disclosure standard",
        json_schema_extra={
            "tier": "advanced",
            "why_we_need_this": "ISO 29147 is the international standard for coordinated vulnerability disclosure",
        },
    )

    cve_publication_process: str | None = Field(
        None,
        description="How vendor publishes CVEs. Example: 'NVD + vendor security advisories'",
        json_schema_extra={
            "tier": "extended",
            "example": "CVEs published to NVD within 30 days; advisories at example.com/security",
            "why_we_need_this": "Buyers need to track vendor CVEs for vulnerability management",
        },
    )

    coordinated_disclosure_window_days: int | None = Field(
        None,
        ge=0,
        description="Standard coordinated disclosure window (days). Example: 90",
        json_schema_extra={
            "tier": "extended",
            "example": 90,
            "why_we_need_this": "Industry standard is 90 days; shorter windows may indicate poor patch process",
        },
    )

    # Incident Response (TCA Section 12)
    incident_response_plan_url: str | None = Field(
        None,
        description="URL or reference to the vendor's incident response plan or runbook",
        json_schema_extra={
            "tier": "extended",
            "why_we_need_this": "Security assessments require documented incident response procedures",
        },
    )

    incident_notification_hours: int | None = Field(
        None,
        ge=0,
        description="Maximum hours after confirmed incident before customer notification. Example: 72 (GDPR), 24 (critical infrastructure)",
        json_schema_extra={
            "tier": "extended",
            "example": 72,
            "why_we_need_this": "GDPR requires 72-hour notification; NIS2 requires 24-hour early warning",
        },
    )

    patch_sla_critical_hours: int | None = Field(
        None,
        ge=0,
        description="Target hours to release patch for critical (CVSS 9.0+) vulnerabilities. Example: 48",
        json_schema_extra={
            "tier": "extended",
            "example": 48,
            "why_we_need_this": "Patch SLAs indicate vendor security response maturity",
        },
    )

    patch_sla_high_hours: int | None = Field(
        None,
        ge=0,
        description="Target hours to release patch for high severity (CVSS 7.0-8.9) vulnerabilities. Example: 168",
        json_schema_extra={
            "tier": "extended",
            "example": 168,
            "why_we_need_this": "Differentiated SLAs show vendor prioritizes by severity",
        },
    )

    # =========================================================================
    # SECTION 3: THIRD-PARTY ATTESTATIONS (Tier 3)
    # =========================================================================

    third_party_attestations: list[str] | None = Field(
        None,
        description="Third-party security assessments. Example: ['SOC 2 Type II', 'ISO 27001 cert', 'UL 2900 audit']",
        json_schema_extra={
            "tier": "advanced",
            "example": ["SOC 2 Type II (2025)", "ISO 27001:2022 certified"],
            "why_we_need_this": "Third-party attestations increase buyer confidence vs self-assessment",
        },
    )


# ========================================
class SecurityProfiles(BaseModel):
    """

    **SECURITY PROFILES CONTAINER**

    Container for the 12 consolidated security profiles that describe your product's security characteristics.

    **For Vendors:** Complete these profiles to generate your TechFacts artifact:
    1. **ConnectivityProfile** - How your device communicates (network, wireless, industrial)
    2. **SecurityProfile** - Authentication, encryption, identity lifecycle, and hardening
    3. **PhysicalProfile** - Power, environment, and certifications
    4. **ObservabilityProfile** - Logging and management interfaces
    5. **LifecycleProfile** - Software updates and SBOM
    6. **CloudProfile** - Cloud dependencies, offline behavior, backup & recovery
    7. **AITransparencyProfile** - AI/ML transparency (if applicable)
    8. **ComplianceProfile** - Certifications and standards
    9. **DataClassificationProfile** - Data types, classification levels, retention policies
    10. **VulnerabilityAssessment** - Scanning, penetration testing, SAST/DAST/SCA
    11. **ClientServices** - End-user device support and client deployment

    **Total time commitment:** ~2-3 hours depending on tier (Tier 1: 20 min, Tier 2: 80 min, Tier 3: 40 min)

    **Optional Advanced Fields:** IDS signatures, SIEM rules, K8s policies, network infrastructure (tool-generated or buyer-provided)
    """

    # ==========================================================================
    # CONSOLIDATED v1.0 PROFILES (Tier 1 + 2 + 3)
    # ==========================================================================

    connectivity: ConnectivityProfile | None = Field(
        None,
        description="Network connectivity, wireless technologies, and industrial protocols. "
        "Covers how your device communicates on the network.",
    )

    security: SecurityProfile | None = Field(
        None,
        description="Authentication methods, encryption capabilities, system hardening, and certificate management. "
        "Covers how your device protects itself and authenticates users.",
    )

    physical: PhysicalProfile | None = Field(
        None,
        description="Physical security features, power requirements, environmental specifications, and regulatory certifications. "
        "Covers hardware characteristics and compliance.",
    )

    observability: ObservabilityProfile | None = Field(
        None,
        description="Logging capabilities, management interfaces, time synchronization, and monitoring features. "
        "Covers how operators interact with and monitor your device.",
    )

    lifecycle: LifecycleProfile | None = Field(
        None,
        description="Software Bill of Materials (SBOM), update mechanisms, end-of-life policy, and installed packages. "
        "Covers software maintenance and supply chain transparency.",
    )

    cloud: CloudProfile | None = Field(
        None,
        description="Cloud service dependencies, data residency requirements, and offline behavior. "
        "Covers cloud integration and internet connectivity requirements.",
    )

    ai_transparency: AITransparencyProfile | None = Field(
        None,
        description="AI/ML model transparency, training data sources, and bias testing. "
        "Required for products using artificial intelligence or machine learning.",
    )

    compliance: ComplianceProfile | None = Field(
        None,
        description="Security certifications, compliance standards, and vulnerability disclosure policies. "
        "Covers regulatory compliance and security governance.",
    )

    # ==========================================================================
    # TCA-ALIGNED PROFILES (Technical Controls Assessment coverage)
    # ==========================================================================

    data_classification: DataClassificationProfile | None = Field(
        None,
        description="Data classification, sensitivity levels, retention policies, and data flow characteristics. "
        "Covers what data the solution handles and how it is protected.",
    )

    vulnerability_assessment: VulnerabilityAssessment | None = Field(
        None,
        description="Vulnerability scanning cadence, penetration testing, SAST/DAST/SCA practices. "
        "Covers proactive security testing and remediation timelines.",
    )

    client_services: ClientServices | None = Field(
        None,
        description="Client-side deployment requirements, supported devices, and installation methods. "
        "Covers end-user access and endpoint requirements.",
    )

    # ==========================================================================
    # TIER 3 ADVANCED PROFILES (Expert/Tool-Generated)
    # ==========================================================================

    network_infrastructure: NetworkInfrastructure | None = Field(
        None,
        description="What the product needs from the site network: IP assignment, DHCP "
        "options, DNS, NAT, MTU, VLAN and QoS. TF_NETWORK_INFRASTRUCTURE_V1 checks it.",
    )

    # NOTE: Tier 3/4 advanced fields removed for v1.0 core schema
    # These can be re-added in future versions when the advanced profile classes are defined:
    # - ids_signatures: IDS/IPS signatures (Snort, Suricata, Zeek, YARA)
    # - siem_correlation_rules: SIEM correlation rules (Splunk SPL, Sentinel KQL)
    # - vulnerability_context: CVE mapping and vulnerability details
    # - kubernetes_policies: Kubernetes security policies (NetworkPolicy, RBAC)
    # - attack_surface: Attack surface quantification metrics
    # - network_segmentation: Site-specific network topology (Tier 4)
    # - soc_runbooks: Incident response procedures (Tier 4)
    # - site_configuration: Deployment-specific settings (Tier 4)


class Component(BaseModel):
    """Represents a system component (OS, app, firmware, etc.).

    NOTE: Component model is FLAT (single-level list). No recursive nesting.
    This represents logical system layers (OS, Application, Database, Firmware).
    For detailed dependency graphs, use the SBOM in lifecycle.bom_references.sbom.
    """

    name: str = Field(
        ..., min_length=1, description="Component name (e.g., 'Ubuntu 22.04 LTS', 'PostgreSQL 15')"
    )
    type: ComponentType
    inheritance: list[str] = Field(
        ...,
        min_length=1,
        description="IDs of the baselines this component was validated against "
        "(e.g., ['TF_CORE_V1', 'TF_CRYPTO_ASSURANCE_V1'])",
    )
    baseline_compliance: dict[str, float] | None = Field(
        None,
        description="Per-baseline compliance percentages (e.g., {'TF_CORE_V1': 87.5, 'CIS_LEVEL_1': 92.3})",
    )
    security_profiles: SecurityProfiles

    # Vendor context
    description: str | None = Field(
        None, description="Vendor-provided description of component purpose and function"
    )
    use_case: str | None = Field(
        None, description="Primary use case (e.g., 'Web Server', 'Database', 'IoT Gateway')"
    )
    deployment_environment: str | None = Field(
        None,
        description="Expected deployment environment (e.g., 'Edge Device', 'Cloud Service', 'On-Premise')",
    )

    # Deviation tracking (exception-based reporting)
    deviations: list[Deviation] | None = Field(
        None,
        description="Baseline deviations with risk assessments, justifications, and mitigation strategies. "
        "Exception-based: only non-compliant or manual controls are listed.",
        json_schema_extra={
            "tier": "core",
            "why_we_need_this": "Captures risk acceptance decisions, compensating controls, "
            "and justifications for baseline deviations. Essential for audit trail.",
        },
    )

    # NOTE: Removed 'components: Optional[List[Component]]' field (recursive nesting)
    # This duplicates CycloneDX dependency graphs and adds complexity.
    # Use single-level Component list in TechFactsArtifact.components for logical layers.
    # For detailed component dependencies, see the SBOM in lifecycle.bom_references.sbom.


class TechFactsArtifact(BaseModel):
    """
    Complete TechFacts security attestation artifact.

    Schema v1.0 (Production Release) - Complete Tier 1-4 Support:
    - Tier 1 & 2: Core/Standard fields (required/recommended for all vendors)
    - Tier 3: Advanced fields (optional, expert/tool-generated)
    - Tier 4: Consumer fields (optional, buyer-specific deployment data)

    This is the root model representing a signed, machine-readable security
    attestation for a hardware or software product.
    """

    schema_: str = Field(..., alias="$schema", description="Reference to schema version (v1.0)")
    meta: Meta
    product_identity: ProductIdentity
    vendor_governance: VendorGovernance
    components: list[Component] = Field(
        ...,
        min_length=1,
        description="System components (OS, applications, services); at least one. Each "
        "component holds its own security profiles, BOM references and deviations. A consumer "
        "must read every component: a finding in any one is a finding for the product.",
    )
    iec62443_sl_capability: IEC62443SLScore | None = Field(
        None,
        description="IEC 62443-4-2 Security Level Capability assessment. "
        "Present when TF_IEC62443_SL_V1 baseline is validated. It rates the whole product: "
        "when the artifact has several components, overall_sl and each per-FR sl_achieved give "
        "the lowest level any component reaches.",
    )

    model_config = ConfigDict(
        populate_by_name=True,
        json_schema_extra={
            "example": {
                "$schema": SCHEMA_URL,
                "meta": {
                    "report_uuid": "550e8400-e29b-41d4-a716-446655440000",
                    "generated_at": "2026-01-02T12:00:00Z",
                    "assurance_level": "LAB_VERIFIED",
                    "baseline_standards": ["TF_CORE_V1"],
                },
                "product_identity": {
                    "vendor": "Acme Corp",
                    "product_name": "Smart Gateway",
                    "version": "1.0.0",
                },
                "vendor_governance": {
                    "certifications": ["ISO-27001"],
                    "sdlc_attestation": True,
                },
                "components": [
                    {
                        "name": "Linux OS",
                        "type": "OPERATING_SYSTEM",
                        "inheritance": ["TF_CORE_V1"],
                        "security_profiles": {
                            "connectivity": {
                                "network_requirements": [
                                    {
                                        "direction": "outbound",
                                        "port_range": "443",
                                        "protocol": "TCP",
                                        "remote_endpoint": "metrics.example.com",
                                        "purpose": "Send device metrics and health telemetry to cloud monitoring",
                                        "business_critical": False,
                                        "frequency": "periodic (every 5 min)",
                                        "behavior_type": "TELEMETRY",
                                    },
                                    {
                                        "direction": "outbound",
                                        "port_range": "6379",
                                        "protocol": "TCP",
                                        "remote_endpoint": "redis.internal",
                                        "purpose": "Check Redis cache availability via PING",
                                        "frequency": "periodic (every 30 s)",
                                        "behavior_type": "DATABASE",
                                    },
                                ],
                            }
                        },
                    }
                ],
            }
        },
    )

    def to_json_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        return self.model_dump(by_alias=True, exclude_none=True)

    def single_component(self, output: str) -> Component:
        """The artifact's one component, for an output that shows one component.

        An artifact can hold several components. The HTML label, the executive
        dashboard and the CycloneDX attestation each show one, and showing the
        first would leave the others' findings out. output names the output for
        the message, as in "the HTML label".

        Raises:
            ComponentCountError: The artifact has no component or more than one.
        """
        count = len(self.components)
        if count == 0:
            raise ComponentCountError("Artifact must contain at least one component")
        if count > 1:
            raise ComponentCountError(
                f"This artifact has {count} components, and {output} covers one. "
                "Generate a separate artifact for each component."
            )
        return self.components[0]
