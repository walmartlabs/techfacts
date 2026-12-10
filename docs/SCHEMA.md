# TechFacts Artifact Format v1.0

> **Format version:** 1.0
> **JSON Schema:** <https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json>
> **Encoding:** JSON (UTF-8)

`python -m techfacts.tools.generate_schema_docs --format markdown` writes this file
from the Pydantic models in `src/techfacts/models/`. Do not edit it by hand.

## Contents

1. [Overview](#overview)
2. [Objects](#objects)
3. [Enumerations](#enumerations)
4. [Example](#example)
5. [Validation](#validation)

## Overview

A TechFacts artifact is a signed JSON document that states a product's security
properties, network needs and baseline results.

- **Deviations only:** an artifact lists the controls that failed or need review.
  The baselines in `meta.baseline_standards` imply the rest passed.
- **BOM-first:** `tf-generate` reads the vendor template and the BOMs it names
  (SBOM, CBOM, HBOM, MBOM, OBOM, SaaSBOM, VEX). It does not inspect a running system.
- **Profiles:** each component carries security profiles under `security_profiles`;
  every profile is optional.

## Objects

The artifact uses 53 object types. `TechFactsArtifact` is the root.

### TechFactsArtifact

Complete TechFacts security attestation artifact.

Schema v1.0 (Production Release) - Complete Tier 1-4 Support:
- Tier 1 & 2: Core/Standard fields (required/recommended for all vendors)
- Tier 3: Advanced fields (optional, expert/tool-generated)
- Tier 4: Consumer fields (optional, buyer-specific deployment data)

This is the root model representing a signed, machine-readable security
attestation for a hardware or software product.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `$schema` (schema_) | `str` | yes | Reference to schema version (v1.0) |
| `meta` | `Meta` | yes |  |
| `product_identity` | `ProductIdentity` | yes |  |
| `vendor_governance` | `VendorGovernance` | yes |  |
| `components` | `list[Component]` | yes | System components (OS, applications, services); at least one. Each component holds its own securi... |
| `iec62443_sl_capability` | `IEC62443SLScore \| None` | no | IEC 62443-4-2 Security Level Capability assessment. Present when TF_IEC62443_SL_V1 baseline is va... |

### AITransparencyProfile

**AI/ML TRANSPARENCY PROFILE (v1.0)**

Documents AI/ML models for transparency, bias assessment, and regulatory compliance.
Critical for EU AI Act, algorithmic accountability, and responsible AI procurement.

**Tier Breakdown:**
- Tier 1 (Core): 2 fields, 2 minutes - "What does the AI do? Where's the model card?"
- Tier 2 (Extended): 3 fields, 5 minutes - "Training data? Bias testing? Privacy?"
- Tier 3 (Advanced): 2 fields, 5 minutes - "Performance metrics, update cadence"

Data capture profile only: no baseline checks these fields. Vendors can still
populate them.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `model_purpose` | `str` | yes | What does the AI model do? Example: 'Facial recognition for access control' |
| `model_card_ref` | `HttpUrl \| None` | no | URL to model card (standardized ML documentation) |
| `training_data_source` | `Literal['public_dataset', 'vendor_proprietary', 'customer_data', 'synthetic', 'mixed']` | yes | Training data source classification |
| `privacy_preserving` | `bool` | no | Uses privacy-preserving ML techniques (federated learning, differential privacy, etc.) |
| `bias_testing_performed` | `bool` | no | Model has been tested for bias across demographic groups |
| `adversarial_robustness_tested` | `bool` | no | Model tested against adversarial attacks (evasion, poisoning, etc.) |
| `model_update_mechanism` | `Literal['none', 'manual', 'automatic', 'federated'] \| None` | no | How ML model gets updated with new training data |

### AuthenticationMethod

Authentication mechanism with configuration requirements.

Replaces scattered auth fields from AuthenticationProfile and IAMProfile.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `method` | `Literal['local_password', 'local_ssh_key', 'ssh_key', '802.1x', 'radius', 'ldap', 'saml', 'oidc',...` | yes | Authentication method type |
| `supported` | `bool` | no | Whether this method is supported |
| `default_enabled` | `bool` | no | Whether this method is enabled by default in the golden image |
| `requires_external_service` | `bool` | no | Requires external infrastructure (RADIUS, AD, LDAP, etc.) |
| `external_service_ports` | `list[int] \| None` | no | Required ports for external auth service. Example: [389, 636] for LDAP/LDAPS |
| `mfa_compatible` | `bool` | no | Supports multi-factor authentication (TOTP, U2F, etc.) |
| `configuration_example` | `str \| None` | no | Sample configuration snippet or setup guide reference |

### Certificate

X.509 certificate details from CBOM.

Only the subject is required. A field the CBOM does not state stays absent;
TechFacts does not fill in a default date, key size or algorithm.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `subject` | `str` | yes | Certificate subject (CN, O, OU) |
| `issuer` | `str \| None` | no | Certificate issuer/CA. Absent when the CBOM does not state it. |
| `notBefore` (not_before) | `datetime \| None` | no | Certificate validity start date. Absent when the CBOM does not state it. |
| `notAfter` (not_after) | `datetime \| None` | no | Certificate expiration date. Absent when the CBOM does not state it; readers must treat such a ce... |
| `signatureAlgorithm` (signature_algorithm) | `str \| None` | no | Name of the signature algorithm: the name of the CBOM component that certificateProperties.signat... |
| `keySize` (key_size) | `int \| None` | no | Public key size in bits, as the CBOM states it for the key that certificateProperties.subjectPubl... |
| `curve` | `str \| None` | no | Elliptic curve of the public key (secp256r1), for an elliptic curve key |
| `certificateFormat` (certificate_format) | `str` | no | Certificate format |

### CertificatePolicy

Certificate usage POLICY declaration (not inventory - see CBOM for actual certificates).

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `use_case` | `Literal['tls_server', 'tls_client', 'code_signing', 'secure_boot', '802.1x_auth', 'data_encryptio...` | yes | Certificate usage scenario |
| `required` | `bool` | no | Whether this certificate type is required for operation |
| `validation_mode` | `Literal['full_chain', 'pinned_ca', 'ca_trusted', 'self_signed_allowed', 'none']` | no | Certificate validation strictness level |
| `rotation_policy_days` | `int \| None` | no | Maximum certificate validity period before rotation required (days) |
| `key_algorithm` | `str \| None` | no | Required key algorithm. Example: 'RSA-2048', 'ECDSA-P256', 'Ed25519' |
| `not_valid_before` | `str \| None` | no | Certificate validity start date (ISO 8601). Example: '2024-03-15T00:00:00Z' |
| `not_valid_after` | `str \| None` | no | Certificate expiration date (ISO 8601). Example: '2025-04-16T23:59:59Z' |
| `signature_algorithm` | `str \| None` | no | Signature algorithm. Example: 'SHA256-RSA', 'ECDSA-SHA256' |
| `public_key_size` | `int \| None` | no | Public key size in bits. Example: 2048, 4096 (RSA) or 256 (ECDSA) |
| `notes` | `str \| None` | no | Additional context about certificate requirements or edge cases |

### ClientServices

Client-side deployment and access requirements.

Documents what end-user devices are supported, how the solution is accessed,
and what client-side components (if any) need to be installed.

Maps to TCA Section 4: Client Services.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `supported_devices` | `list[Literal['workstation', 'laptop', 'mobile_ios', 'mobile_android', 'tablet', 'thin_client', 'h...` | no | End-user device types supported by this solution |
| `client_installation_required` | `bool` | no | Requires software installation on end-user devices (vs. browser/API only) |
| `installation_method` | `str \| None` | no | How client software is deployed. Example: 'msi_package', 'app_store', 'browser_extension' |
| `minimum_os_requirements` | `str \| None` | no | Minimum client OS requirements. Example: 'Windows 10 21H2+, macOS 12+, Ubuntu 22.04+' |

### CloudProfile

Cloud service dependencies and integration requirements.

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `requires_cloud_connectivity` | `bool` | no | Device requires internet/cloud connectivity to function |
| `offline_graceful_degradation` | `bool` | no | Device continues to operate (with reduced features) if cloud unavailable |
| `cloud_providers` | `list[str] \| None` | no | Cloud service providers used (multi-cloud is standard). Example: ['aws', 'azure', 'gcp']. Recomme... |
| `cloud_services_used` | `list[str] \| None` | no | Specific cloud services used. Example: ['S3', 'Lambda', 'DynamoDB'] |
| `data_transmitted_to_cloud` | `list[str] \| None` | no | Types of data transmitted to cloud services. Preferred: telemetry, logs, config_backup, firmware_... |
| `cloud_endpoints` | `list[str] \| None` | no | Cloud API endpoints/domains. Example: ['api.example.com', '*.s3.amazonaws.com'] |
| `data_residency_regions` | `list[str] \| None` | no | Supported data residency regions. Example: ['us-east-1', 'eu-west-1'] |
| `api_rate_limits` | `str \| None` | no | Cloud API rate limits. Example: '1000 requests/hour per device' |
| `authenticated_services` | `list[str] \| None` | no | List of services requiring authentication (from SaaSBOM authenticated flag) |
| `trust_boundary_crossing_services` | `list[str] \| None` | no | Services that cross trust boundaries (from SaaSBOM x-trust-boundary property) |
| `cloudServices` (cloud_services) | `list[CloudService] \| None` | no | Detailed cloud service inventory from SaaSBOM |
| `enhancedDataResidency` (enhanced_data_residency) | `dict[str, list[str]] \| None` | no | Data residency by service/data type. Example: {'mindsphere-telemetry': ['EU', 'Frankfurt'], 'back... |
| `backup_supported` | `bool` | no | Solution supports configuration/data backup |
| `backup_frequency` | `str \| None` | no | Backup frequency. Example: 'daily', 'hourly', 'continuous', 'manual_only' |
| `backup_encrypted` | `bool` | no | Backups are encrypted at rest (not plaintext) |
| `backup_storage_location` | `str \| None` | no | Where backups are stored. Example: 'local_device', 'cloud_s3', 'on_premise_nas', 'vendor_cloud' |
| `rto_hours` | `int \| None` | no | Recovery Time Objective — maximum acceptable downtime in hours. Example: 4 |
| `rpo_hours` | `int \| None` | no | Recovery Point Objective — maximum acceptable data loss in hours. Example: 1 |
| `dr_plan_url` | `str \| None` | no | URL or reference to disaster recovery plan documentation |

### CloudService

Cloud service from SaaSBOM.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `name` | `str` | yes | Service name |
| `provider` | `str` | yes | Service provider name |
| `endpoints` | `list[str]` | no | API endpoints/URLs |
| `authenticated` | `bool` | no | Requires authentication |
| `dataTypes` (data_types) | `list[str]` | no | Types of data transmitted to this service |

### ComplianceProfile

Security certifications, compliance standards, and vulnerability disclosure.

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `regulatory_certifications` | `list[str]` | no | Regulatory certifications. Example: ['FCC Part 15', 'CE', 'UL 2900-1', 'IEC 62443-4-2'] |
| `security_standards_compliance` | `list[Literal['iec_62443', 'iec_62351', 'etsi_303_645', 'nist_800_53', 'nist_csf', 'iso_27001', 'i...` | no | Security standards compliance claims |
| `assurance_level` | `Literal['vendor_self_assessed', 'vendor_declared', 'self_attested', 'third_party_audited', 'certi...` | no | Level of external validation for security claims (vendor_declared and self_attested are aliases f... |
| `security_contact` | `str \| None` | no | PSIRT or security team contact email. Example: 'security@example.com' |
| `pgp_key_id` | `str \| None` | no | PGP key fingerprint for encrypted vulnerability reporting |
| `vulnerability_disclosure_policy_url` | `HttpUrl \| None` | no | URL to vulnerability disclosure policy (VDP), security.txt, or bug bounty program |
| `iso_29147_compliant` | `bool \| None` | no | Adherence to ISO/IEC 29147 vulnerability disclosure standard |
| `cve_publication_process` | `str \| None` | no | How vendor publishes CVEs. Example: 'NVD + vendor security advisories' |
| `coordinated_disclosure_window_days` | `int \| None` | no | Standard coordinated disclosure window (days). Example: 90 |
| `incident_response_plan_url` | `str \| None` | no | URL or reference to the vendor's incident response plan or runbook |
| `incident_notification_hours` | `int \| None` | no | Maximum hours after confirmed incident before customer notification. Example: 72 (GDPR), 24 (crit... |
| `patch_sla_critical_hours` | `int \| None` | no | Target hours to release patch for critical (CVSS 9.0+) vulnerabilities. Example: 48 |
| `patch_sla_high_hours` | `int \| None` | no | Target hours to release patch for high severity (CVSS 7.0-8.9) vulnerabilities. Example: 168 |
| `third_party_attestations` | `list[str] \| None` | no | Third-party security assessments. Example: ['SOC 2 Type II', 'ISO 27001 cert', 'UL 2900 audit'] |

### Component

Represents a system component (OS, app, firmware, etc.).

NOTE: Component model is FLAT (single-level list). No recursive nesting.
This represents logical system layers (OS, Application, Database, Firmware).
For detailed dependency graphs, use the SBOM in lifecycle.bom_references.sbom.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `name` | `str` | yes | Component name (e.g., 'Ubuntu 22.04 LTS', 'PostgreSQL 15') |
| `type` | `ComponentType` | yes |  |
| `inheritance` | `list[str]` | yes | IDs of the baselines this component was validated against (e.g., ['TF_CORE_V1', 'TF_CRYPTO_ASSURA... |
| `baseline_compliance` | `dict[str, float] \| None` | no | Per-baseline compliance percentages (e.g., {'TF_CORE_V1': 87.5, 'CIS_LEVEL_1': 92.3}) |
| `security_profiles` | `SecurityProfiles` | yes |  |
| `description` | `str \| None` | no | Vendor-provided description of component purpose and function |
| `use_case` | `str \| None` | no | Primary use case (e.g., 'Web Server', 'Database', 'IoT Gateway') |
| `deployment_environment` | `str \| None` | no | Expected deployment environment (e.g., 'Edge Device', 'Cloud Service', 'On-Premise') |
| `deviations` | `list[Deviation] \| None` | no | Baseline deviations with risk assessments, justifications, and mitigation strategies. Exception-b... |

### ComponentEvidence

Evidence of component presence and licensing (P2-9).

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `licenses` | `list[str] \| None` | no | License identifiers with confidence scores |
| `copyright_statements` | `list[str] \| None` | no | Copyright statements extracted from source code |
| `occurrence_locations` | `list[str] \| None` | no | File paths where component was detected |

### ComponentHash

Hash for integrity verification (P2-7).

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `algorithm` | `str` | yes | Hash algorithm: SHA-256, SHA-512, SHA3-256, etc. |
| `value` | `str` | yes | Hash value in hexadecimal |

### ComponentMetadata

Rich component metadata from SBOM (P0-3, P2-7, P2-9).

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `name` | `str` | yes | Component name |
| `version` | `str \| None` | no | Component version |
| `purl` | `str \| None` | no | Package URL (PURL) for universal component identification |
| `cpe` | `str \| None` | no | Common Platform Enumeration (CPE 2.3) identifier for NVD vulnerability matching |
| `cpes` | `list[str] \| None` | no | Additional CPE identifiers (vendor name variants) for broader NVD matching |
| `ecosystem` | `str \| None` | no | Package ecosystem/language (e.g., nuget, npm, maven, pypi, golang) |
| `component_type` | `str \| None` | no | Component type: library, application, framework, operating-system, device, etc. |
| `license` | `str \| None` | no | Primary license identifier (SPDX) |
| `external_references` | `list[ExternalReference] \| None` | no | Links to VCS, documentation, issue tracker, distribution, etc. |
| `hashes` | `list[ComponentHash] \| None` | no | Cryptographic hashes for integrity verification |
| `evidence` | `ComponentEvidence \| None` | no | Evidence of component presence, licensing, and copyright |

### ConnectivityProfile

Network and communication requirements for your device.

Describes how your device connects and communicates - including wired network, wireless technologies,
and industrial protocols. Essential for network planning, firewall configuration, and deployment.

**Completion tiers:**
- Tier 1 (Core): Basic network requirements - does it need network? What ports? (~10 min)
- Tier 2 (Extended): Wireless capabilities, detailed network rules (~20 min)
- Tier 3 (Advanced): Industrial protocols, advanced networking (often auto-detected) (~30 min)

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `network_required` | `bool` | no | Does this device require network connectivity to function? |
| `network_requirements` | `list[NetworkRequirement]` | no | What ports/protocols does this device need? (Replaces ingress/egress rules) |
| `wireless_capabilities` | `list[WirelessCapability]` | no | Wireless technologies present (WiFi, Bluetooth, Cellular, etc.) |
| `allows_unrestricted_outbound` | `bool` | no | Does device need 0.0.0.0/0 egress (any outbound destination)? |
| `ip_assignment_method` | `str \| None` | no | How does device obtain IP address? |
| `ipv6_supported` | `bool` | no | Does device support IPv6? |
| `industrial_protocols` | `list[IndustrialProtocol]` | no | Industrial/OT protocols (Modbus, BACnet, OPC UA, etc.) |
| `multicast_required` | `bool` | no | Does device use multicast/broadcast (mDNS, SSDP, etc.)? |
| `multicast_purpose` | `str \| None` | no | Why multicast is needed |
| `nat_compatible` | `bool` | no | Can device operate behind NAT? |
| `firewall_zone_recommendation` | `str \| None` | no | Recommended firewall zone placement |
| `vpn_required` | `bool` | no | Requires VPN for remote management or access |
| `remote_access_methods` | `list[str] \| None` | no | Supported remote access methods. Example: ['VPN', 'SSH', 'RDP', 'HTTPS management portal'] |
| `network_segmentation_required` | `bool` | no | Device requires dedicated network segment (VLAN, subnet, or microsegmentation) |
| `supports_802_1x` | `bool \| None` | no | Device authenticates to the switch port with IEEE 802.1X |
| `supports_macsec` | `bool \| None` | no | Device encrypts the Ethernet link with IEEE 802.1AE MACsec |
| `supports_ipsec` | `bool \| None` | no | Device can protect its IP traffic with IPsec |
| `notes` | `str \| None` | no | Additional connectivity notes, special requirements, or clarifications |
| `infrastructure` | `NetworkInfrastructure \| None` | no | Layer 3/4 network infrastructure requirements (IP assignment, DHCP, DNS, QoS, VLAN). Tier 3 — typ... |

### CryptoAlgorithm

Cryptographic algorithm specification from CBOM.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `name` | `str` | yes | Algorithm name (AES-256-GCM, RSA-2048, ECDSA-P256, SHA-256) |
| `type` | `str` | yes | Algorithm type: symmetric, asymmetric, hash, mac |
| `keySize` (key_size) | `int` | yes | Key size in bits |
| `useState` (use_case) | `str` | yes | Usage context: data-at-rest, data-in-transit, signing, key-exchange |

### DHCPOptions

DHCP options required for device operation (Tier 2 - Network Infrastructure).

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `option_66_tftp_server` | `str \| None` | no | TFTP server hostname/IP (Option 66) for boot config. Example: 'tftp.example.com' or '192.168.1.100' |
| `option_42_ntp_servers` | `list[str] \| None` | no | NTP server IPs (Option 42). Example: ['129.6.15.28', '129.6.15.29'] |
| `option_15_domain_name` | `str \| None` | no | DNS domain name (Option 15). Example: 'iot.example.com' |
| `option_6_dns_servers` | `list[str] \| None` | no | DNS server IPs (Option 6). Example: ['8.8.8.8', '8.8.4.4'] |
| `option_67_bootfile_name` | `str \| None` | no | Boot filename (Option 67) for PXE/network boot. Example: 'pxelinux.0' or 'config.xml' |
| `option_43_vendor_specific` | `str \| None` | no | Vendor-specific information (Option 43). Hex or string format. Example: '0x01:04:c0:a8:01:0a' (Ci... |
| `custom_options` | `dict[str, str] \| None` | no | Other DHCP options required. Key=option number, value=description. Example: {'150': 'TFTP server ... |

### DNSRequirements

DNS configuration requirements (Tier 2 - Network Infrastructure).

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `requires_dns` | `bool` | no | Does device require DNS resolution? |
| `requires_reverse_dns` | `bool` | no | Does device require PTR records (reverse DNS)? |
| `split_horizon_dns_required` | `bool \| None` | no | Requires split-horizon DNS (different internal vs external resolution)? |
| `custom_dns_servers` | `list[str] \| None` | no | Specific DNS servers required (not from DHCP). Example: ['1.1.1.1', '1.0.0.1'] for Cloudflare |
| `dns_search_domains` | `list[str] \| None` | no | DNS search suffixes. Example: ['internal.corp', 'devices.corp'] |
| `dnssec_required` | `bool` | no | Requires DNSSEC validation? |

### DataClassificationProfile

Data classification and handling profile for security assessments.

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `classification_level` | `Literal['public', 'internal', 'sensitive', 'highly_sensitive', 'restricted']` | no | Highest data classification level handled by this solution |
| `data_categories` | `list[Literal['pci', 'pii', 'phi', 'financial', 'sox', 'intellectual_property', 'operational', 'pu...` | no | Regulatory categories of data processed by this solution |
| `data_types` | `list[str] \| None` | no | Specific data types handled. Example: ['user_credentials', 'telemetry', 'device_configuration', '... |
| `data_retention_days` | `int \| None` | no | Data retention period in days. 0 = no retention (real-time processing only). Example: 365 |
| `data_disposal_method` | `Literal['crypto_erase', 'secure_overwrite', 'physical_destruction', 'logical_deletion', 'automate...` | no | How data is disposed of when retention period expires |
| `data_flow_diagram_url` | `str \| None` | no | URL or reference to data flow diagram showing how data moves through the solution |
| `cross_border_data_transfer` | `bool` | no | Data is transferred across geographic/jurisdictional boundaries |
| `data_processing_roles` | `list[Literal['controller', 'processor', 'sub_processor', 'joint_controller']] \| None` | no | GDPR data processing role(s) of the vendor for this solution |

### Deviation

Represents a deviation from baseline requirements.

Exception-based reporting: only controls that are non-compliant or require
manual verification are documented as deviations. Silence implies compliance.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `id` | `str` | yes | Control ID (e.g., TF-CORE-013, TF_CORE_V1-TF-CORE-013, or TF-SL-FR1-CR1.1) |
| `requirement` | `str` | yes | The baseline requirement text that was not met |
| `status` | `DeviationStatus` | yes |  |
| `justification` | `str` | yes | Why this deviation exists (technical or business constraint) |
| `mitigation` | `Mitigation \| str \| None` | no | Compensating control or mitigation strategy. Can be a structured Mitigation object or a free-text... |
| `risk_level` | `RiskLevel` | yes | Risk severity level for this deviation |
| `notes` | `str \| None` | no | Additional context, reviewer notes, or follow-up actions |

### EncryptionCapability

Data encryption capability declaration.

Consolidates fields from DataProfile with clearer structure.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `encryption_type` | `Literal['at_rest', 'in_transit', 'end_to_end', 'memory', 'backup']` | yes | Type of data encryption |
| `enabled_by_default` | `bool` | no | Whether this encryption is enabled in the golden image |
| `algorithm` | `str \| None` | no | Encryption algorithm used. Example: 'AES-256-GCM', 'ChaCha20-Poly1305', 'TLS 1.3' |
| `key_storage_method` | `str \| None` | no | How encryption keys are stored/protected. Preferred: tpm, hsm, secure_enclave, software_keystore,... |
| `key_rotation_supported` | `bool` | no | Supports automated key rotation without downtime |
| `fips_140_validated` | `bool` | no | Uses FIPS 140-2 or FIPS 140-3 validated cryptographic module |
| `key_generation_method` | `str \| None` | no | How cryptographic keys are generated. Example: 'hardware RNG', 'NIST SP 800-90A DRBG' |
| `key_destruction_method` | `str \| None` | no | How cryptographic keys are destroyed when no longer needed. Example: 'NIST SP 800-88 clear' |
| `byok_supported` | `bool` | no | Supports Bring Your Own Key (BYOK) — customer can supply their own encryption keys |

### EnvironmentalSpec

Environmental and operating condition specifications.

Consolidates scattered environmental fields from PowerProfile.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `operating_temp_min_celsius` | `float \| None` | no | Minimum operating temperature in Celsius |
| `operating_temp_max_celsius` | `float \| None` | no | Maximum operating temperature in Celsius |
| `operating_humidity_min_percent` | `float \| None` | no | Minimum operating humidity percentage |
| `operating_humidity_max_percent` | `float \| None` | no | Maximum operating humidity percentage (non-condensing) |
| `ip_rating` | `str \| None` | no | Ingress Protection rating. Example: 'IP67' (dust tight, 1m immersion) |
| `shock_rating_g` | `float \| None` | no | Shock rating in G-force per MIL-STD-810 or IEC 60068-2-27 |
| `vibration_rating` | `str \| None` | no | Vibration rating. Example: '5-500Hz, 1.5mm amplitude (IEC 60068-2-6)' |

### ExternalReference

External reference link (VCS, documentation, issue tracker, distribution).

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `type` | `str` | yes | Reference type: vcs, documentation, issue-tracker, distribution, website, build-system, etc. |
| `url` | `str` | yes | URL to the external resource |
| `comment` | `str \| None` | no | Additional context about the reference |

### FIPSModule

FIPS 140 validated cryptographic module from CBOM.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `moduleName` (module_name) | `str` | yes | FIPS validated module name |
| `certificateNumber` (certificate_number) | `str` | yes | FIPS 140 certificate number |
| `validationLevel` (validation_level) | `Literal['Level 1', 'Level 2', 'Level 3', 'Level 4']` | yes | FIPS 140-2/140-3 validation level |
| `standard` | `Literal['FIPS 140-2', 'FIPS 140-3']` | no | FIPS standard version |

### FRScore

Security Level score for a single Foundational Requirement.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `fr_id` | `str` | yes | Foundational Requirement ID (e.g., 'FR1') |
| `fr_name` | `str` | yes | Human-readable FR name (e.g., 'Identification and Authentication Control') |
| `sl_achieved` | `int` | yes | Highest SL achieved for this FR (0-4) |
| `cr_results` | `list[dict[str, Any]]` | no | Per-CR results with sl_achieved, status, and evidence |
| `confidence` | `SLConfidence` | no | Confidence level for this FR assessment |
| `gap_to_next` | `str \| None` | no | Description of what is needed to reach the next SL |

### HardwareComponent

Hardware component from HBOM.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `name` | `str` | yes | Component name |
| `partNumber` (part_number) | `str` | yes | Manufacturer part number |
| `supplier` | `str` | yes | Component supplier/manufacturer |
| `version` | `str \| None` | no | Component version/revision |
| `specifications` | `dict[str, str] \| None` | no | Component specifications (processor, memory, interfaces, etc.) |

### IEC62443SLScore

Complete IEC 62443-4-2 Security Level Capability assessment.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `standard` | `str` | no | Standard reference |
| `assessment_type` | `str` | no | Assessment type (MODIFIED indicates attestation-based, not lab-certified) |
| `overall_sl` | `int` | yes | Overall SL-C: minimum SL across all 7 FRs |
| `per_fr` | `dict[str, FRScore]` | yes | Per-FR SL capability scores |
| `limiting_factor` | `str \| None` | no | FR ID that limits the overall SL-C (lowest scorer) |
| `overall_confidence` | `SLConfidence` | no | Overall confidence level (lowest across all FRs) |
| `assessed_at` | `datetime` | no | Timestamp of SL-C assessment |
| `total_crs_evaluated` | `int` | no | Total Component Requirements evaluated |
| `total_crs_passed` | `int` | no | Total CRs that achieved at least SL 1 |

### IndustrialProtocol

Single industrial/OT protocol capability (Tier 2/3 - ICS/SCADA).

Simplified from IndustrialProtocolsProfile with less granularity.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `protocol` | `str` | yes | Industrial protocol name |
| `enabled` | `bool` | no | Whether this protocol is enabled |
| `role` | `str` | yes | Device role in protocol communication |
| `security_enabled` | `bool` | no | Whether security/encryption is enabled for this protocol |
| `authentication_required` | `bool` | no | Whether authentication is required for protocol access |
| `notes` | `str \| None` | no | Protocol-specific details (certificate policies, security mode, etc.) |

### LifecycleProfile

**SOFTWARE LIFECYCLE PROFILE (v1.0)**

Tracks software updates, SBOM, end-of-life, and installed components.
Critical for vulnerability management, compliance (EO 14028), and supply chain security.

**Tier Breakdown:**
- Tier 1 (Core): 3 fields, 2 minutes - "When does support end? How do updates work?"
- Tier 2 (Extended): 2 fields, 5 minutes - "What's installed? Where's the SBOM?"
- Tier 3 (Advanced): 2 fields, 3 minutes - "Runtime discovery data"

Maps to baselines: TF_LIFECYCLE_V1

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `eol_date` | `date \| None` | no | End-of-life date (no more security updates after this) |
| `update_mechanism` | `Literal['manual_download', 'manual_update', 'automatic_check', 'automatic_install', 'automatic_up...` | no | How software updates are delivered and installed |
| `update_frequency` | `str \| None` | no | Expected update release cadence. Preferred: on_demand, monthly, quarterly, annually, continuous. ... |
| `rollback_supported` | `bool \| None` | no | A failed or faulty update can be rolled back to the previous version |
| `bom_references` | `dict[str, Any] \| None` | no | Bill of Materials file references by type. Each entry names one file, and the entries describe th... |
| `suppliers` | `list[Supplier] \| None` | no | Component suppliers from MBOM (NIS2 Article 21 compliance) |
| `manufacturingProcesses` (manufacturing_processes) | `list[ManufacturingProcess] \| None` | no | Manufacturing process steps from MBOM |
| `sbom_data` | `dict[str, Any] \| None` | no | Lightweight SBOM summary metadata (package count, license breakdown, top dependencies). NOT full ... |
| `critical_components` | `list[ComponentMetadata] \| None` | no | Top 10-20 most critical software components with supply chain metadata (external refs, hashes, ev... |

### LogDestination

Log output destination with format specification.

Consolidates logging fields from LoggingProfile with better structure.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `destination_type` | `Literal['local_file', 'remote_syslog', 'remote_siem', 'stdout', 'journal', 'event_log']` | yes | Log destination type |
| `log_format` | `Literal['syslog', 'json', 'cef', 'leef', 'plain_text', 'text', 'plaintext']` | yes | Log message format (text/plaintext are aliases for plain_text) |
| `log_sources` | `list[Literal['system', 'application', 'security', 'audit', 'network', 'hardware', 'proxy', 'admin...` | no | Types of logs sent to this destination |
| `tamper_proof` | `bool` | no | Logs are cryptographically signed or use write-once storage |
| `retention_days` | `int \| None` | no | Log retention period (days). None = indefinite |
| `tls_required` | `bool` | no | Remote log transmission requires TLS encryption |

### ManagementInterface

Device management interface specification.

Consolidates fields from ManagementProfile with clearer structure.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `interface_type` | `Literal['web_ui', 'gui', 'cli_ssh', 'ssh', 'cli', 'cli_serial', 'snmp', 'netconf', 'restconf', 'r...` | yes | Management interface type |
| `enabled_by_default` | `bool` | no | Interface is enabled in the golden image |
| `port` | `int \| None` | no | Network port (if applicable). Example: 443, 830, 161 |
| `requires_authentication` | `bool` | no | Interface requires authentication (not anonymous access) |
| `supports_rbac` | `bool` | no | Supports role-based access control (not just admin/read-only) |
| `api_documentation_url` | `HttpUrl \| None` | no | URL to API documentation (OpenAPI spec, etc.) |
| `data_models` | `list[str] \| None` | no | YANG models, MIBs, or API schemas. Example: ['ietf-interfaces', 'IF-MIB'] |

### ManufacturingProcess

Manufacturing process step from MBOM.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `step` | `str` | yes | Process step name |
| `description` | `str` | yes | Process description |

### Meta

Metadata and verification information for the artifact.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `report_uuid` | `UUID` | no | Unique identifier for this TechFacts artifact |
| `generated_at` | `datetime` | no | Timestamp when this artifact was generated (UTC) |
| `assurance_level` | `AssuranceLevel` | yes | Level of verification rigor applied to this artifact |
| `baseline_standards` | `list[str]` | yes | IDs of every baseline this artifact was validated against (e.g., ['TF_CORE_V1', 'TF_CRYPTO_ASSURA... |
| `signatures` | `list[Signature]` | no | Independent signatures from the vendor, auditors, buyers and other parties |
| `source_image` | `str \| None` | no | Source container image (e.g., 'nginx:latest', 'node:20-alpine') |

### Mitigation

Compensating control for a deviation.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `control` | `str` | yes | Baseline control ID that failed (e.g., 'TF-CORE-013') |
| `description` | `str` | yes |  |

### NetworkInfrastructure

Layer 3/4 network infrastructure requirements (Tier 2 - v1.0).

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `ip_assignment_method` | `IPAssignmentMethod` | yes | How device obtains IP address (DHCP, static, etc.) |
| `ip_protocol_support` | `IPProtocolSupport` | no | IPv4, IPv6, or dual-stack support |
| `static_ip_required_reason` | `str \| None` | no | If STATIC_REQUIRED: Why? (e.g., 'Hardcoded in firmware', 'Certificate pinned to IP') |
| `dhcp_options` | `DHCPOptions \| None` | no | DHCP options required for device to function. Leave None if standard DHCP (IP + gateway + DNS) is... |
| `dhcp_client_identifier` | `str \| None` | no | Custom DHCP client identifier (if not MAC address). Example: 'serial-12345' for reservation matching |
| `requires_ip_forwarding` | `bool` | no | Does device act as router/gateway? (ip_forward=1) |
| `default_gateway_required` | `bool` | no | Does device require default gateway? (False for isolated networks) |
| `multicast_requirement` | `MulticastRequirement \| None` | no | Multicast/broadcast usage (mDNS, SSDP, IGMP). None means no multicast/broadcast needed. |
| `multicast_groups` | `list[str] \| None` | no | Specific multicast group IPs if IGMP_GENERAL. Example: ['239.255.255.250'] (SSDP) |
| `nat_compatibility` | `NATCompatibility` | no | Can device function behind NAT? |
| `nat_port_forwarding_required` | `list[int] \| None` | no | If NAT_WITH_PORT_FORWARDING: which ports? Example: [8883, 443] |
| `mtu_requirement` | `int` | no | Maximum Transmission Unit (bytes). Standard=1500, Jumbo=9000 |
| `requires_jumbo_frames` | `bool` | no | Requires MTU >1500? (typically for high-throughput storage/video) |
| `dns_requirements` | `DNSRequirements \| None` | no | DNS configuration requirements. None means standard DNS is fine. |
| `qos_requirements` | `QoSRequirements \| None` | no | Quality of Service requirements. None means best-effort is acceptable. |
| `vlan_capable` | `bool` | no | Does device support IEEE 802.1Q VLAN tagging? |
| `native_vlan_id` | `int \| None` | no | If VLAN-capable: default/native VLAN ID. Example: 100 |
| `uses_link_local_addressing` | `bool` | no | Uses link-local addresses (169.254.x.x / fe80::)? |
| `infrastructure_notes` | `str \| None` | no | Additional NetOps guidance (e.g., 'Device MAC must be whitelisted in DHCP', 'Requires separate ma... |

### NetworkRequirement

Single network connectivity requirement (Tier 1/2 - Intent-focused).

Replaces IngressRule/EgressRule complex nested objects.
Vendors describe "what the device needs to talk to" not firewall ACLs.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `direction` | `str` | yes | Traffic direction from device perspective |
| `port_range` | `str` | yes | Port or port range. Use 'any' for variable ports. |
| `protocol` | `str` | no | Network protocol |
| `remote_endpoint` | `str` | no | Source of an inbound rule, destination of an outbound rule: an IP, CIDR or hostname. '*' (the def... |
| `purpose` | `str` | yes | Business purpose of this network requirement |
| `business_critical` | `bool` | no | If false, degraded operation acceptable if blocked |
| `frequency` | `str \| None` | no | How often this connection is used |
| `behavior_type` | `str \| None` | no | Network behavior category for SOC analysis |
| `authentication_method` | `str \| None` | no | How this connection authenticates |
| `encryption_method` | `str \| None` | no | Encryption used for this connection |
| `data_classification` | `str \| None` | no | Sensitivity level of data transmitted over this connection |
| `max_connections` | `int \| None` | no | Expected maximum concurrent connections for this network requirement |
| `bandwidth_requirement` | `str \| None` | no | Expected bandwidth usage for this connection |
| `fallback_behavior` | `str \| None` | no | System behavior if this connection is blocked or unavailable |

### ObservabilityProfile

Logging, management, and monitoring capabilities.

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `log_destinations` | `list[LogDestination]` | no | All log output destinations (local, syslog, SIEM, etc.) |
| `supports_remote_logging` | `bool` | no | Device can send logs to remote syslog/SIEM |
| `log_retention_policy` | `str \| None` | no | Default log retention policy. Example: '90 days local, 1 year SIEM' |
| `management_interfaces` | `list[ManagementInterface]` | no | All device management/configuration interfaces |
| `default_management_disabled` | `bool` | no | All management interfaces disabled until explicitly enabled (zero-trust posture) |
| `supports_automation` | `bool` | no | Device supports automation via API/NETCONF/Ansible (not just manual GUI) |
| `read_only_monitoring_mode` | `bool` | no | Supports read-only monitoring without configuration privileges |
| `time_sync_config` | `TimeSyncConfig \| None` | no | Time synchronization configuration (NTP, PTP, GPS) |
| `time_zone_configurable` | `bool` | no | Device time zone can be configured (not hardcoded UTC) |
| `clock_drift_tolerance_ppm` | `int \| None` | no | Acceptable clock drift in parts-per-million before alarm. Example: 100 (typical), 10 (critical sy... |
| `health_check_endpoint` | `str \| None` | no | HTTP(S) health check endpoint for load balancers/orchestrators. Example: '/health', '/api/status' |
| `metrics_export_formats` | `list[Literal['prometheus', 'statsd', 'influxdb', 'graphite', 'snmp_traps']] \| None` | no | Metrics/telemetry export formats (device can export to multiple systems simultaneously) |
| `supports_distributed_tracing` | `bool` | no | Supports OpenTelemetry/Zipkin distributed tracing |
| `alerting_mechanisms` | `list[Literal['snmp_trap', 'syslog', 'webhook', 'email', 'sms']] \| None` | no | Alert notification methods |
| `vulnerability_summary` | `VulnerabilitySummary \| None` | no | Summary of vulnerability status from VEX document. NOTE: Full VEX is external (lifecycle.bom_refe... |
| `operational_context` | `OperationalContext \| None` | no | Operational deployment metadata from OBOM (internal.* properties) |

### OperationalContext

Operational deployment context extracted from OBOM.

Captures internal operational metadata like deployment environment,
ownership information, backup strategies, and migration plans.
Used for incident response, cost allocation, and operational planning.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `deployment_environment` | `str \| None` | no | Deployment environment. Example: 'production', 'staging', 'development' |
| `deployment_region` | `str \| None` | no | Geographic deployment region. Example: 'us-east-1', 'eu-west-1', 'on-prem-datacenter-03' |
| `owner_team` | `str \| None` | no | Owning team or business unit |
| `owner_email` | `str \| None` | no | Contact email for owning team |
| `backup_strategy` | `str \| None` | no | Backup and recovery strategy. Example: 'Daily snapshots to S3, 30-day retention' |
| `migration_plan` | `str \| None` | no | Migration or decommissioning plan |
| `cost_center` | `str \| None` | no | Internal cost center or budget code |
| `monitoring_dashboard_url` | `str \| None` | no | URL to monitoring dashboard (Grafana, Datadog, etc.) |
| `runbook_url` | `str \| None` | no | URL to operational runbook or wiki |

### PhysicalProfile

Physical characteristics, power requirements, and regulatory compliance.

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `has_tamper_detection` | `bool` | no | Physical tamper detection capability (case open, voltage glitching, temperature anomalies) |
| `tamper_response_actions` | `list[str] \| None` | no | Actions taken on tamper event. Example: ['Zeroize keys', 'Log event', 'Shutdown'] |
| `tamper_evident_packaging` | `bool` | no | Shipped with tamper-evident seals/packaging |
| `requires_physical_key` | `bool` | no | Requires physical key for sensitive operations (door lock, USB enable, etc.) |
| `has_hardware_root_of_trust` | `bool` | no | Hardware-based root of trust (unique device secret in eFuse/OTP, immutable bootloader) |
| `secure_enclave_technology` | `str \| None` | no | Secure enclave/TEE technology. Example: 'ARM TrustZone', 'Intel SGX', 'Apple Secure Enclave', 'TP... |
| `hardwareComponents` (hardware_components) | `list[HardwareComponent] \| None` | no | Hardware component inventory from HBOM (processors, memory, sensors, etc.) |
| `power_requirements` | `list[PowerRequirement]` | no | Power input specifications (can have multiple for redundancy) |
| `environmental_specs` | `EnvironmentalSpec \| None` | no | Operating temperature, humidity, IP rating, shock/vibration specs |
| `supports_sleep_mode` | `bool` | no | Supports low-power sleep mode |
| `sleep_power_consumption_mw` | `float \| None` | no | Sleep mode power consumption in milliwatts |
| `supports_wake_on_lan` | `bool` | no | Supports Wake-on-LAN (magic packet) |
| `form_factor` | `str \| None` | no | Physical form factor. Example: 'DIN rail', 'Rack mount 1U', 'Wall mount', 'Desktop' |
| `deployment_environment` | `list[str] \| None` | no | Supported deployment environments. Example: ['Container', 'VM', 'Bare Metal', 'Cloud', 'Edge Devi... |
| `hardware_requirements` | `dict[str, str] \| None` | no | Hardware resource requirements. Keys: cpu, memory, storage, network. Example: {'cpu': '2 cores', ... |
| `regulatory_certifications` | `list[RegulatoryCompliance]` | no | All regulatory certifications (radio, safety, hazloc, cyber, environmental) |
| `intended_deployment_regions` | `list[str]` | no | Regions where device is certified for sale/deployment. Example: ['USA', 'EU', 'Canada', 'Global'] |
| `hazardous_location_rated` | `bool` | no | Rated for hazardous/explosive atmospheres (ATEX, IECEx, Class I Div 2) |
| `hardware_certifications` | `list[str] \| None` | no | Quick certification summary for badge display. Example: ['FCC', 'CE', 'UL', 'RoHS'] |
| `hazloc_classification` | `str \| None` | no | Hazardous location classification. Example: 'ATEX Zone 2 (Gas)', 'Class I Div 2 Groups A-D' |
| `meets_cyber_resilience_act` | `bool` | no | Meets EU Cyber Resilience Act (CRA) requirements |
| `has_tpm` | `bool` | no | Has Trusted Platform Module (TPM 2.0 or higher) |
| `has_hsm` | `bool` | no | Has Hardware Security Module (FIPS 140-2 Level 2+ cryptographic coprocessor) |
| `fips_140_level` | `Literal['level_1', 'level_2', 'level_3', 'level_4'] \| None` | no | FIPS 140-2/140-3 validation level (if applicable) |

### PowerRequirement

Power input and consumption specifications.

Consolidates power fields from PowerProfile.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `input_type` | `Literal['ac_mains', 'dc_supply', 'poe', 'battery', 'solar', 'usb_power', 'battery_and_external']` | yes | Primary power input type |
| `voltage_range` | `str \| None` | no | Acceptable input voltage range. Example: '100-240VAC 50/60Hz', '9-36VDC' |
| `max_power_watts` | `float \| None` | no | Maximum power consumption in watts |
| `typical_power_watts` | `float \| None` | no | Typical/average power consumption in watts |
| `poe_standard` | `Literal['802.3af', '802.3at', '802.3bt_type3', '802.3bt_type4', 'passive_24v', 'passive_48v'] \| ...` | no | PoE standard required (if input_type is poe) |
| `poe_watts_required` | `float \| None` | no | PoE power required in watts |
| `battery_capacity_mah` | `int \| None` | no | Battery capacity in mAh (if battery-powered) |
| `battery_runtime_hours` | `float \| None` | no | Battery runtime at typical load in hours |

### ProductIdentity

Product identification information.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `vendor` | `str` | yes | Vendor/manufacturer name |
| `product_name` | `str` | yes | Product model name or identifier |
| `version` | `str` | yes | Software/firmware version |
| `cpe` | `str \| None` | no | Common Platform Enumeration identifier |
| `swid` | `str \| None` | no | Software Identification (SWID) tag reference |

### QoSRequirements

Quality of Service and traffic prioritization (Tier 2 - Network Infrastructure).

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `dscp_marking_required` | `int \| None` | no | Required DSCP value for traffic prioritization. Examples: 46=EF (voice), 34=AF41 (video), 0=BE (b... |
| `bandwidth_guarantee_required` | `str \| None` | no | Minimum bandwidth guarantee. Example: '100Mbps', '1Gbps' |
| `latency_sensitive` | `bool` | no | Is traffic latency-sensitive? (VoIP, real-time control) |
| `jitter_tolerance_ms` | `int \| None` | no | Maximum acceptable jitter in milliseconds. Example: 30 (for VoIP) |

### RegulatoryCompliance

Regulatory certification declaration.

Consolidates fields from RegulatoryProfile.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `certification_type` | `Literal['radio_fcc', 'radio_ce_red', 'radio_ic', 'radio_telec', 'radio_srrc', 'safety_ul', 'safet...` | yes | Type of regulatory certification |
| `compliant` | `bool` | no | Whether device is compliant/certified |
| `certification_id` | `str \| None` | no | Certification ID/number. Example: 'FCC ID: 2ABCD-MODEL123', 'UL File: E123456' |
| `certification_url` | `HttpUrl \| None` | no | URL to certification document or verification site |
| `region` | `str \| None` | no | Region/country for certification. Example: 'USA', 'EU', 'Global' |

### SecurityProfile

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `authentication_methods` | `list[AuthenticationMethod]` | no | Supported authentication mechanisms with configuration requirements |
| `authentication_required` | `bool \| None` | no | Every management and data interface requires authentication before use |
| `default_credentials_exist` | `bool \| None` | no | Device ships with default username/password (CRITICAL SECURITY ISSUE). None means the vendor did ... |
| `default_credentials_details` | `str \| None` | no | If default_credentials_exist=True, describe the credentials or password change requirement |
| `mfa_supported` | `bool` | no | Supports multi-factor authentication (TOTP, U2F, FIDO2, etc.) |
| `mfa_enforced_by_default` | `bool` | no | MFA is required (not optional) in the golden image |
| `certificate_policies` | `list[CertificatePolicy]` | no | Certificate usage policies (what certs required, how validated). Actual certificate inventory in ... |
| `sso_supported` | `bool` | no | Supports Single Sign-On (SAML, OIDC, OAuth2) |
| `rbac_supported` | `bool` | no | Supports Role-Based Access Control with custom roles/permissions |
| `session_timeout_minutes` | `int \| None` | no | Idle timeout for management sessions, in minutes. 0 means sessions never time out. |
| `encryption_capabilities` | `list[EncryptionCapability]` | no | Data encryption mechanisms (at-rest, in-transit, end-to-end, memory, backup) |
| `tls_enforced` | `bool \| None` | no | Network management and data interfaces accept only TLS connections (plaintext disabled) |
| `tls_versions` | `list[str] \| None` | no | TLS versions the product accepts. Example: ['TLSv1.2', 'TLSv1.3'] |
| `secure_erase_supported` | `bool` | no | Supports cryptographic erase or ATA Secure Erase for data sanitization |
| `encrypted_backups` | `bool` | no | Configuration backups are encrypted (not plaintext) |
| `fips_140_compliance` | `Literal['fips_140_2_level_1', 'fips_140_2_level_2', 'fips_140_3_level_1', 'none'] \| None` | no | FIPS 140 validation level (if applicable) |
| `certificates` | `list[Certificate] \| None` | no | Certificate inventory from CBOM (subject, issuer, expiration dates) |
| `cryptoAlgorithms` (crypto_algorithms) | `list[CryptoAlgorithm] \| None` | no | Cryptographic algorithms used from CBOM |
| `fipsValidatedModules` (fips_validated_modules) | `list[FIPSModule] \| None` | no | FIPS 140 validated cryptographic modules from CBOM |
| `secure_boot_enabled` | `bool` | no | UEFI Secure Boot or equivalent boot chain verification enabled |
| `verified_boot_enabled` | `bool` | no | dm-verity, IMA, or equivalent runtime integrity checking enabled |
| `debug_interfaces_disabled` | `bool` | no | Debug interfaces (JTAG, UART, USB debug) disabled in production firmware |
| `security_modules` | `list[Literal['selinux', 'apparmor', 'seccomp', 'landlock', 'tomoyo', 'smack']]` | no | Active Linux Security Modules (LSMs) for mandatory access control |
| `kernel_hardening_flags` | `dict[str, Any] \| None` | no | Critical kernel security parameters (sysctl). Example: {'kernel.dmesg_restrict': 1} |
| `third_party_security_tools` | `list[str] \| None` | no | Bundled security tools (antivirus, HIDS, vulnerability scanner, etc.) |
| `identity_provisioning_method` | `Literal['scim', 'ldap_sync', 'ad_sync', 'saml_jit', 'manual', 'api', 'other'] \| None` | no | How user accounts are provisioned (created/synced). SCIM and JIT are preferred for automation. |
| `identity_deprovisioning_supported` | `bool` | no | Supports automated account deprovisioning (removal/disablement when user leaves org) |
| `access_review_frequency` | `str \| None` | no | How often access permissions are reviewed. Example: 'quarterly', 'annually' |
| `privileged_access_management` | `bool` | no | Supports privileged access management (PAM) — separate admin accounts, session recording, JIT ele... |
| `service_account_supported` | `bool` | no | Supports non-interactive service accounts for automation and API access |
| `firewall_enabled` | `bool \| None` | no | A host firewall on the device filters inbound traffic |
| `waf_enabled` | `bool \| None` | no | Web Application Firewall (WAF) is deployed or supported for the solution |
| `ddos_protection` | `bool \| None` | no | DDoS protection is deployed or supported (e.g., rate limiting, traffic scrubbing) |
| `data_masking_supported` | `bool` | no | Supports data masking or tokenization for sensitive fields (PII, PCI, etc.) |

### SecurityProfiles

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

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `connectivity` | `ConnectivityProfile \| None` | no | Network connectivity, wireless technologies, and industrial protocols. Covers how your device com... |
| `security` | `SecurityProfile \| None` | no | Authentication methods, encryption capabilities, system hardening, and certificate management. Co... |
| `physical` | `PhysicalProfile \| None` | no | Physical security features, power requirements, environmental specifications, and regulatory cert... |
| `observability` | `ObservabilityProfile \| None` | no | Logging capabilities, management interfaces, time synchronization, and monitoring features. Cover... |
| `lifecycle` | `LifecycleProfile \| None` | no | Software Bill of Materials (SBOM), update mechanisms, end-of-life policy, and installed packages.... |
| `cloud` | `CloudProfile \| None` | no | Cloud service dependencies, data residency requirements, and offline behavior. Covers cloud integ... |
| `ai_transparency` | `AITransparencyProfile \| None` | no | AI/ML model transparency, training data sources, and bias testing. Required for products using ar... |
| `compliance` | `ComplianceProfile \| None` | no | Security certifications, compliance standards, and vulnerability disclosure policies. Covers regu... |
| `data_classification` | `DataClassificationProfile \| None` | no | Data classification, sensitivity levels, retention policies, and data flow characteristics. Cover... |
| `vulnerability_assessment` | `VulnerabilityAssessment \| None` | no | Vulnerability scanning cadence, penetration testing, SAST/DAST/SCA practices. Covers proactive se... |
| `client_services` | `ClientServices \| None` | no | Client-side deployment requirements, supported devices, and installation methods. Covers end-user... |
| `network_infrastructure` | `NetworkInfrastructure \| None` | no | What the product needs from the site network: IP assignment, DHCP options, DNS, NAT, MTU, VLAN an... |

### Signature

One party's signature in meta.signatures.

Vendors, auditors, buyers and other parties each add an independent
signature. Each one covers the RFC 8785 canonical JSON of the artifact
(without meta.signatures) together with every field of this entry except
``value``, under the context string ``techfacts-artifact-signature-v1``.
``techfacts.crypto.signer`` documents the exact signing input.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `algorithm` | `SignatureAlgorithm` | yes | Cryptographic algorithm used for signature |
| `value` | `str` | yes | Base64-encoded signature (RFC 4648, with padding) |
| `public_key_ref` | `str` | yes | Where to get the signer's public key: a URL (e.g., .well-known/techfacts/pubkey.pem) or sha256:<f... |
| `role` | `SignerRole` | yes | Role of the signing party (vendor, auditor, buyer, integrator, third_party) |
| `signer_identity` | `str` | yes | Email address, DID, or organization identifier of signer |
| `timestamp` | `datetime` | yes | When this signature was created (UTC) |
| `public_key_fingerprint` | `str \| None` | no | Hex SHA-256 of the signer's DER SubjectPublicKeyInfo (lowercase when TechFacts writes it); verifi... |

### Supplier

Component supplier from MBOM.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `name` | `str` | yes | Supplier/manufacturer name |
| `partNumber` (part_number) | `str` | yes | Part number for this supplier |
| `componentName` (component_name) | `str` | yes | Component name |
| `location` | `str \| None` | no | Supplier location (city, country) |

### TimeSyncConfig

Time synchronization configuration.

Consolidates TimeSyncProfile with clearer structure.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `protocol` | `Literal['ntp', 'ntp_authenticated', 'ptp', 'gps', 'manual', 'system']` | yes | Time synchronization protocol (system = relies on OS clock) |
| `required_for_operation` | `bool` | no | Device requires accurate time to function (e.g., for certificate validation) |
| `accuracy_requirement_ms` | `int \| None` | no | Required time accuracy in milliseconds. Example: 100 (NTP typical), 1 (PTP) |
| `external_time_source` | `str \| None` | no | External time source requirement. Example: 'pool.ntp.org', 'GPS antenna', 'PTP grandmaster' |

### VendorGovernance

Vendor governance and certification information.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `certifications` | `list[str]` | no | Security and compliance certifications (ISO 27001, SOC 2, etc.) |
| `privacy_policy` | `str \| None` | no | Link to GDPR/CCPA privacy policy |
| `sdlc_attestation` | `bool` | yes | Confirms use of secure development lifecycle (SAST/DAST) |
| `background_checks` | `bool \| None` | no | Personnel screening for sensitive roles |
| `sdlc_practices` | `list[str] \| None` | no | Specific SDLC security practices. Example: ['threat_modeling', 'code_review', 'dependency_scanning'] |

### VulnerabilityAssessment

Vulnerability scanning, penetration testing, and code review practices.

Documents the vendor's proactive security testing practices. This profile
enables automated population of Technical Controls Assessment (TCA)
vulnerability management sections.

**Key questions answered:**
- How frequently is the solution scanned for vulnerabilities?
- Has the solution undergone penetration testing?
- What SAST/DAST/SCA tools are used in the development pipeline?

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `vulnerability_scan_frequency` | `str \| None` | no | How often vulnerability scans are performed. Example: 'weekly', 'on_every_release', 'continuous' |
| `vulnerability_scan_tools` | `list[str] \| None` | no | Vulnerability scanning tools used. Example: ['Qualys', 'Nessus', 'Trivy', 'Grype'] |
| `sast_enabled` | `bool` | no | Static Application Security Testing (SAST) is integrated into the development pipeline |
| `dast_enabled` | `bool` | no | Dynamic Application Security Testing (DAST) is performed against running instances |
| `sca_enabled` | `bool` | no | Software Composition Analysis (SCA) scans dependencies for known vulnerabilities |
| `pentest_performed` | `bool` | no | Solution has undergone penetration testing by internal or external team |
| `pentest_frequency` | `str \| None` | no | How often penetration testing is performed. Example: 'annually', 'on_major_release' |
| `pentest_scope` | `str \| None` | no | Scope of most recent penetration test. Example: 'full stack including API, web UI, and network' |
| `last_pentest_date` | `str \| None` | no | Date of most recent penetration test (ISO 8601). Example: '2025-06-15' |
| `remediation_sla_days` | `int \| None` | no | Target days to remediate vulnerabilities after discovery. Example: 30 for critical, 90 for medium |

### VulnerabilityDetail

Individual vulnerability details extracted from VEX.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `cve_id` | `str` | yes | CVE identifier or vendor vulnerability ID |
| `cwes` | `list[int] \| None` | no | CWE (Common Weakness Enumeration) IDs for attack pattern classification |
| `severity` | `str` | yes | Severity level: critical, high, medium, low, info |
| `cvss_score` | `float \| None` | no | CVSS base score (0.0-10.0) |
| `cvss_vector` | `str \| None` | no | CVSS vector string showing exploitability (AV, AC, PR, UI, etc.) |
| `threat_description` | `str \| None` | no | Detailed threat/impact description from VEX |
| `remediation_guidance` | `str \| None` | no | Vendor remediation guidance from VEX |
| `affected_versions` | `list[str] \| None` | no | Product versions affected by this vulnerability |
| `fixed_versions` | `list[str] \| None` | no | Product versions where vulnerability is fixed |
| `references` | `list[VulnerabilityReference] \| None` | no | External references (NVD, vendor advisories, ICS-CERT) |
| `analysis_state` | `str \| None` | no | Vendor analysis state: affected, not_affected, in_triage, resolved |
| `analysis_justification` | `str \| None` | no | Why vulnerability doesn't affect product: code_not_reachable, inline_mitigations_already_exist, etc. |
| `vendor_response` | `list[str] \| None` | no | Vendor response actions: will_not_fix, update, workaround_available, rollback, etc. |
| `advisory_urls` | `list[str] \| None` | no | URLs to vendor security advisories with patch details |
| `detection_tool` | `str \| None` | no | Tool used to detect vulnerability (Trivy, Grype, Snyk, etc.) |
| `affected_components` | `list[str] \| None` | no | Package URLs (PURLs) of components affected by this vulnerability |
| `affected_ecosystems` | `list[str] \| None` | no | Package ecosystems affected (extracted from PURLs): npm, golang, pypi, maven, etc. |

### VulnerabilityReference

External vulnerability reference (NVD, vendor advisory, ICS-CERT).

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `type` | `str` | yes | Reference type: nvd, vendor_advisory, ics_cert, cwe, other |
| `summary` | `str` | yes | Human-readable reference summary |
| `url` | `str` | yes | URL to external reference |

### VulnerabilitySummary

Summary of vulnerability status from VEX document.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `total_vulnerabilities` | `int` | no | Total number of vulnerabilities found |
| `affected` | `int` | no | Vulnerabilities that affect this product |
| `not_affected` | `int` | no | Vulnerabilities that do not affect this product |
| `under_investigation` | `int` | no | Vulnerabilities under vendor investigation |
| `fixed` | `int` | no | Vulnerabilities fixed in this version |
| `critical_count` | `int` | no | Critical severity count |
| `high_count` | `int` | no | High severity count |
| `medium_count` | `int` | no | Medium severity count |
| `low_count` | `int` | no | Low severity count |
| `sample_cves` | `list[str]` | no | Sample CVE IDs (limited to 10) |
| `detailed_vulnerabilities` | `list[VulnerabilityDetail] \| None` | no | Detailed vulnerability information with CVSS vectors, CWE classifications, and vendor analysis |
| `ecosystem_breakdown` | `dict[str, int] \| None` | no | Vulnerability count by package ecosystem (npm, golang, pypi, maven, etc.) |
| `ecosystem_mismatch_warnings` | `list[str] \| None` | no | Warnings when VEX vulnerabilities target ecosystems not matching the primary application stack. C... |

### WirelessCapability

Single wireless technology capability (Tier 1/2 - Simplified).

Replaces 30+ wifi_*/bluetooth_*/cellular_* fields with unified model.
Vendors specify as they write marketing specs: "WiFi 6E", "Bluetooth 5.4", etc.

| Field | Type | Required | Description |
|:--|:--|:--|:--|
| `technology` | `str` | yes | Wireless technology type |
| `enabled` | `bool` | no | Whether this wireless capability is enabled/present |
| `version` | `str` | yes | Human-readable version/standard. Match marketing specs. |
| `security_modes` | `list[str]` | no | Supported security/encryption modes |
| `frequency_bands` | `list[str]` | no | Supported frequency bands (for RF planning) |
| `regulatory_domain` | `str \| None` | no | Regional regulatory certification required |
| `notes` | `str \| None` | no | Free-text for edge cases, special requirements, or clarifications |

## Enumerations

### AssuranceLevel

Level of verification rigor applied to the artifact.

| Value |
|:--|
| `SELF_ATTESTED` |
| `LAB_VERIFIED` |
| `THIRD_PARTY_AUDITED` |

### ComponentType

Types of system components.

| Value |
|:--|
| `OPERATING_SYSTEM` |
| `APPLICATION` |
| `FIRMWARE` |
| `HARDWARE` |
| `AI_MODEL` |

### DeviationStatus

Status of a baseline deviation.

NON_COMPLIANT: the check ran and the control failed.
PARTIAL: the vendor states the product meets part of the control.
UNVERIFIED: nobody confirmed the control. The check needs a human
(MANUAL) or it raised (ERROR).

| Value |
|:--|
| `NON_COMPLIANT` |
| `PARTIAL` |
| `UNVERIFIED` |

### IPAssignmentMethod

How device obtains IP address (Tier 2 - Network Infrastructure).

| Value |
|:--|
| `DHCP` |
| `STATIC_REQUIRED` |
| `BOOTP` |
| `AUTOIP` |
| `SLAAC` |
| `DHCP_WITH_STATIC_FALLBACK` |

### IPProtocolSupport

IP protocol version support (Tier 2 - Network Infrastructure).

| Value |
|:--|
| `IPV4_ONLY` |
| `IPV6_ONLY` |
| `DUAL_STACK` |
| `IPV6_PREFERRED` |

### MulticastRequirement

Multicast/broadcast usage (Tier 2 - Network Infrastructure).

| Value |
|:--|
| `NOT_REQUIRED` |
| `MDNS` |
| `SSDP` |
| `IGMP_GENERAL` |
| `BROADCAST_REQUIRED` |

### NATCompatibility

NAT traversal capability (Tier 2 - Network Infrastructure).

| Value |
|:--|
| `NAT_COMPATIBLE` |
| `NAT_INCOMPATIBLE` |
| `NAT_WITH_PORT_FORWARDING` |
| `STUN_TURN_REQUIRED` |

### RiskLevel

Risk level assessment for deviations.

UNASSESSED: nobody rated the risk. tf-generate writes it for every deviation
a person did not rate, so an unreviewed deviation claims neither a low risk
nor an acceptance.

| Value |
|:--|
| `INFO` |
| `ACCEPTED_LOW` |
| `ACCEPTED_MEDIUM` |
| `CRITICAL` |
| `UNASSESSED` |

### SLConfidence

Confidence level for the SL-C assessment.

| Value |
|:--|
| `VERIFIED` |
| `ATTESTED` |
| `NOT_ASSESSED` |

### SignatureAlgorithm

Signature algorithms for meta.signatures (see techfacts.crypto.signer).

| Value |
|:--|
| `Ed25519` |
| `RSA-4096` |

### SignerRole

Role of the entity signing the artifact.

| Value |
|:--|
| `vendor` |
| `auditor` |
| `buyer` |
| `integrator` |
| `third_party` |

## Example

A short artifact the model accepts.
[`examples/artifacts/`](../examples/artifacts) holds artifacts `tf-generate`
wrote from the templates in [`examples/templates/`](../examples/templates).

```json
{
  "$schema": "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
  "meta": {
    "report_uuid": "550e8400-e29b-41d4-a716-446655440000",
    "generated_at": "2026-01-02T12:00:00Z",
    "assurance_level": "LAB_VERIFIED",
    "baseline_standards": [
      "TF_CORE_V1"
    ]
  },
  "product_identity": {
    "vendor": "Acme Corp",
    "product_name": "Smart Gateway",
    "version": "1.0.0"
  },
  "vendor_governance": {
    "certifications": [
      "ISO-27001"
    ],
    "sdlc_attestation": true
  },
  "components": [
    {
      "name": "Linux OS",
      "type": "OPERATING_SYSTEM",
      "inheritance": [
        "TF_CORE_V1"
      ],
      "security_profiles": {
        "connectivity": {
          "network_requirements": [
            {
              "direction": "outbound",
              "port_range": "443",
              "protocol": "TCP",
              "remote_endpoint": "metrics.example.com",
              "purpose": "Send device metrics and health telemetry to cloud monitoring",
              "business_critical": false,
              "frequency": "periodic (every 5 min)",
              "behavior_type": "TELEMETRY"
            },
            {
              "direction": "outbound",
              "port_range": "6379",
              "protocol": "TCP",
              "remote_endpoint": "redis.internal",
              "purpose": "Check Redis cache availability via PING",
              "frequency": "periodic (every 30 s)",
              "behavior_type": "DATABASE"
            }
          ]
        }
      }
    }
  ]
}
```

## Validation

1. **JSON Schema:** each artifact validates against <https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json>
   (`docs/schemas/v1.0/artifact.json` in the repository).
2. **Pydantic:** `TechFactsArtifact.model_validate(data)` also runs the model
   validators a JSON Schema cannot state, such as the wildcard network rule checks.
3. **Required members:** `$schema`, `meta`, `product_identity`, `vendor_governance`, `components`.
4. **Baselines:** `components[].inheritance` names the baselines each component was
   validated against; `components[].deviations` lists the controls that did not pass.
5. **Signatures:** each `meta.signatures` entry signs the RFC 8785 canonical JSON of
   `{"artifact": <artifact without meta.signatures>, "context": "techfacts-artifact-signature-v1", "signature": <the entry without value>}`.
   Ed25519 is the default; RSA-4096 (RSASSA-PSS, SHA-256) is the alternative.
   `tf-verify` checks each entry (see the
   [multi-signature workflow guide](guides/multi-signature-workflow.md)).
6. **Several components:** a consumer reads every entry of `components`. Each
   entry's `security_profiles.lifecycle.bom_references` names that component's BOM
   files only, and `iec62443_sl_capability` gives the lowest level any component
   reaches (see the [schema contributor guide](SCHEMA_GUIDE.md#artifacts-with-several-components)).
