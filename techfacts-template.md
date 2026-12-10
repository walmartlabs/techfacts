# TechFacts Vendor Template

> Fill in what applies to your product, delete sections that do not.
> Validate: `tf-validate-template this-file.md` (reports errors until the required fields are filled in)
> Generate: `tf-generate --input this-file.md --all-baselines --no-sign`
> Minimal start: `tf-init --minimal` (5 minutes, 15 fields)
> AI-guided: see [SKILL.md](https://github.com/walmartlabs/techfacts/blob/main/SKILL.md)

> **Which sections do I need?**
>
> | Product Type | Required Sections | Skip These |
> |---|---|---|
> | **SaaS / Cloud API** | Identity, Governance, Disclosure, Connectivity, Network Rules, Security, Observability, Lifecycle, Cloud, Compliance | Physical, Industrial Protocols, Wireless, Kernel Hardening, Network Infrastructure |
> | **IoT / OT device** | All sections apply | (none) |
> | **Software package** | Identity, Governance, Disclosure, Security, Lifecycle, Compliance | Physical, Wireless, Industrial Protocols, Cloud, Network Infrastructure |
> | **Network appliance** | Identity, Governance, Disclosure, Connectivity, Network Rules, Security, Observability, Lifecycle, Network Infrastructure, Compliance | Cloud, AI Transparency |

---

## Product Identity

> **Vendor** and **Product Name** and **Version** are required. CPE and SWID are optional
> but help buyers match your product to vulnerability databases.
>
> **CPE format:** `cpe:2.3:o:vendor:product:version:*:*:*:*:*:*:*`
> (see [NVD CPE Dictionary](https://nvd.nist.gov/products/cpe))
>
> **SWID:** ISO 19770-2 tag identifier (e.g., `com.vendor.product-1.0.0`)

- **Vendor:**
- **Product Name:**
- **Version:**
- **CPE:**
- **SWID:**

## Governance

> List certifications your organization holds (comma-separated).
> SDLC Attestation means your development process includes security practices
> (threat modeling, code review, dependency scanning, etc.).
>
> **Common certifications:** ISO 27001, SOC 2 Type II, IEC 62443-4-1, ISO 9001,
> NIST CSF, ISO 14001, FedRAMP

- **Certifications:**
- **Privacy Policy:**
- **SDLC Attestation:** No
- **Background Checks:** No

## Vulnerability Disclosure

> How security researchers report vulnerabilities to you. These fields fill
> the compliance profile, alongside the Compliance section below.
> ISO 29147 is the international standard for vulnerability disclosure processes.
>
> **Security Contact:** your PSIRT or security team address
>
> **Vulnerability Disclosure Policy URL:** link to your security.txt or disclosure policy page

- **Security Contact:**
- **Vulnerability Disclosure Policy URL:**
- **PGP Key ID:**
- **ISO 29147 Compliant:** No
- **CVE Publication Process:**
- **Coordinated Disclosure Window (days):**

## Connectivity

> Delete this section if your product has no network connectivity.
>
> 802.1x, MACsec, and IPsec are network-level security protocols.
> Set to Yes only if your product supports them natively.

- **Network Required:** Yes
- **Supports 802.1x:** No
- **Supports MACsec:** No
- **Supports IPsec:** No
- **Allows Unrestricted Outbound:** No
- **IPv6 Supported:** No
- **VPN Required:** No
- **Network Segmentation Required:** No
- **Multicast Required:** No
- **NAT Compatible:** Yes
- **Firewall Zone Recommendation:**

## Wireless Capabilities (if applicable)

> Delete this section if no wireless. Add one row per wireless technology.
>
> **Technology values:** wifi_2ghz, wifi_5ghz, wifi_6ghz, bluetooth, bluetooth_le,
> cellular_4g, cellular_5g, zigbee, zwave, lorawan, thread
>
> **Security Modes:** wpa2_personal, wpa2_enterprise, wpa3_sae, wpa3_enterprise, open

| Technology | Enabled | Bands | Security Modes | Notes |
|---|---|---|---|---|
| wifi_5ghz | Yes | 2.4GHz, 5GHz | wpa3_enterprise | |

## Industrial Protocols (if applicable)

> Delete this section if not applicable. Add one row per protocol.
>
> **Protocol values:** OPC UA, Modbus TCP, PROFINET, EtherNet/IP, MQTT, BACnet/IP,
> DNP3, S7comm, HART-IP, CAN bus, CANopen
>
> **Role values:** server, client, both, controller, adapter

| Protocol | Enabled | Role | Security | Auth Required | Notes |
|---|---|---|---|---|---|
| OPC UA | Yes | server | Yes | Yes | |

## Network Rules

> Add one row per port your product opens (inbound) or connects to (outbound).
> This is the most important section for network security teams.
>
> **Endpoint:** for an inbound row, the addresses that connect to the port; for
> an outbound row, the destination. Give an IP, CIDR or hostname. TF-NET-002
> fails an inbound management port open to any address (`*`, `any`, `0.0.0.0/0`),
> and TF-NET-003 fails an outbound row to any address.
>
> **Type values:** WEB_SERVICE, API, DATABASE, INDUSTRIAL_PROTOCOL, TELEMETRY,
> MANAGEMENT, TIME_SYNC, SOFTWARE_UPDATE, LICENSE_VALIDATION, NOTIFICATION,
> LOGGING, AUTHENTICATION, REMOTE_MANAGEMENT, HEALTH_CHECK, DNS_LOOKUP, OTHER
>
> **Auth values:** certificate, token, password, api_key, none
>
> **Encryption values:** TLS 1.2, TLS 1.3, DTLS, IPsec, SSH, none
>
> **Optional columns** you can append to each row:
> Critical, Freq, Classification, Max Conn, Bandwidth, Fallback

| Direction | Port | Protocol | Endpoint | Purpose | Type | Auth | Encryption |
|---|---|---|---|---|---|---|---|
| inbound | 443 | TCP | 10.20.0.0/24 | Web management interface | WEB_SERVICE | certificate | TLS 1.3 |
| outbound | 123 | UDP | pool.ntp.org | NTP time synchronization | TIME_SYNC | none | none |
| outbound | 443 | TCP | updates.example.com | Firmware update check | SOFTWARE_UPDATE | certificate | TLS 1.3 |

## Security

> Authentication, encryption, and system hardening settings.
>
> **TLS Versions:** comma-separated (e.g., `TLSv1.2, TLSv1.3`)
>
> **FIPS 140 values:** none, fips_140_2_level_1, fips_140_2_level_2,
> fips_140_3_level_1

- **Authentication Required:** Yes
- **Default Credentials:** No
- **Default Credentials Details:**
- **MFA Supported:** No
- **MFA Enforced by Default:** No
- **SSO Supported:** No
- **RBAC Supported:** No
- **Session Timeout (min):** 30
- **TLS Enforced:** Yes
- **TLS Versions:** TLSv1.2, TLSv1.3
- **Firewall Enabled:** No
- **Secure Boot:** No
- **Verified Boot:** No
- **Debug Interfaces Disabled:** Yes
- **Secure Erase Supported:** No
- **Encrypted Backups:** No
- **FIPS 140 Compliance:** none
- **WAF Enabled:** No
- **DDoS Protection:** No
- **Data Masking Supported:** No

### Authentication Methods

> Keep the rows that apply, delete the rest. Add rows for additional methods.
>
> **Method values:** local_password, ssh_key, radius, ldap, saml, oidc, x509_certificate, 802.1x
>
> **External Ports:** comma-separated list (e.g., `389, 636`)

| Method | Supported | Default Enabled | External Service | External Ports | MFA Compatible |
|---|---|---|---|---|---|
| local_password | Yes | Yes | No | - | No |
| ldap | No | No | Yes | 389, 636 | No |
| saml | No | No | Yes | 443 | Yes |
| x509_certificate | No | No | No | - | No |

### Certificate Policies (if applicable)

> Add one row per certificate use case. Delete this section if no certificates.
>
> **Use Case values:** tls_server, tls_client, code_signing, secure_boot, 802.1x_auth
>
> **Validation Mode values:** full_chain, pinned_ca, ca_trusted, self_signed_allowed, none
>
> **Key Algorithm values:** ECDSA-P256, ECDSA-P384, RSA-2048, RSA-4096, Ed25519

| Use Case | Required | Validation Mode | Rotation Days | Key Algorithm | Notes |
|---|---|---|---|---|---|
| tls_server | Yes | full_chain | 365 | ECDSA-P256 | |

### Encryption Capabilities

> Keep the rows that apply, delete the rest.
>
> **Encryption Type values:** in_transit, at_rest, backup, memory
>
> **Key Storage values:** software_keystore, tpm, hsm, hardware_backed

| Encryption Type | Enabled by Default | Algorithm | Key Storage | Key Rotation | FIPS 140 |
|---|---|---|---|---|---|
| in_transit | Yes | TLS 1.3 | software_keystore | No | No |
| at_rest | No | AES-256-GCM | software_keystore | No | No |

### Kernel Hardening Flags (Linux only)

> Delete this section for non-Linux products.
> Add one line per sysctl flag. Values are integers (0 = disabled, 1 or 2 = enabled).

- **kernel.randomize_va_space:** 2
- **kernel.dmesg_restrict:** 1

## Physical (hardware only)

> Delete this entire section for software-only products (SaaS, containers, VMs).
>
> **Form Factor values:** DIN rail, rack mount, desktop, embedded, panel mount, wall mount
>
> **FIPS 140 Level values:** level_1, level_2, level_3, level_4

- **Has Tamper Detection:** No
- **Tamper Evident Packaging:** No
- **Requires Physical Key:** No
- **Has Hardware Root of Trust:** No
- **Has TPM:** No
- **Supports Sleep Mode:** No
- **Form Factor:**
- **Deployment Environment:**
- **Hazardous Location Rated:** No
- **Has HSM:** No
- **FIPS 140 Level:**

### Power Requirements

> Add one row per power input type. Delete this section if not hardware.
>
> **Input Type values:** ac_mains, dc_supply, poe, battery, solar, usb_power,
> battery_and_external
>
> **PoE Standard values:** 802.3af, 802.3at, 802.3bt_type3, 802.3bt_type4,
> passive_24v, passive_48v

| Input Type | Voltage Range | Max Power (W) | Typical Power (W) | PoE Standard | PoE Watts |
|---|---|---|---|---|---|
| dc_supply | 9-36VDC | 25 | 12 | - | - |

### Environmental Specs

> Operating conditions for the hardware. Delete for software-only products.
>
> **IP Rating:** Ingress Protection rating (e.g., IP40, IP54, IP67)
>
> **Vibration Rating:** reference standard and level (e.g., IEC 60068-2-6: 5-500Hz, 2g)

- **Operating Temp Min (C):**
- **Operating Temp Max (C):**
- **Humidity Min (%):**
- **Humidity Max (%):**
- **IP Rating:**
- **Shock Rating (G):**
- **Vibration Rating:**

### Regulatory Certifications

> Add one row per certification. Delete this section if no hardware certifications.
>
> **Certification Type values:** radio_fcc, radio_ce_red, safety_iec_62368,
> environmental_rohs, environmental_reach, cyber_iec_62443, cyber_etsi_303_645

| Certification Type | Compliant | Certification ID | Region |
|---|---|---|---|
| radio_fcc | Yes | | USA |

## Observability

> Logging, monitoring, and time synchronization configuration.
>
> **Time Sync Protocol values:** ntp, ntp_authenticated, ptp, gps, manual, system
>
> **Time Source:** hostname or IP of your NTP/PTP server (e.g., `pool.ntp.org`)

- **Supports Remote Logging:** No
- **Time Sync Protocol:**
- **Time Source:**
- **Required for Operation:**
- **Default Management Disabled:** No
- **Supports Automation:** No
- **Read Only Monitoring Mode:** No

### Log Destinations

> Add one row per log destination. Most products have at least local logging.
>
> **Destination values:** local_file, remote_syslog, remote_siem, stdout, journal, event_log
>
> **Log Format values:** syslog, json, cef, leef, plain_text
>
> **Log Sources:** comma-separated (e.g., `system, security, application, audit, network`)

| Destination | Log Format | Log Sources | Tamper Proof | Retention Days | TLS Required |
|---|---|---|---|---|---|
| local_file | syslog | system, security | No | 90 | No |

### Management Interfaces

> Keep the rows that apply, delete the rest.
>
> **Interface values:** web_ui, ssh, rest_api, snmp, netconf, restconf, cli_serial,
> graphql_api, grpc_api, bios_firmware

| Interface | Enabled by Default | Listen Port | Requires Auth | RBAC |
|---|---|---|---|---|
| web_ui | Yes | 443 | Yes | No |
| ssh | No | 22 | Yes | No |

## Lifecycle

> Software update and end-of-life information. BOM file paths are relative
> to this template file.
>
> **Update Mechanism values:** manual_download, manual_update, automatic_check,
> automatic_install, automatic_update, enterprise_managed, airgap_usb, signed_package,
> container_registry, container_image, firmware_update, ota_encrypted
>
> **EOL Date:** use YYYY-MM-DD format

- **Update Mechanism:**
- **Rollback Supported:** No
- **EOL Date:**
- **SBOM:** ./bom/product-sbom.json
- **VEX:** ./bom/product-vex.json

> Additional BOMs (delete lines that do not apply):

- **CBOM:** ./bom/product-cbom.json
- **HBOM:** ./bom/product-hbom.json
- **MBOM:** ./bom/product-mbom.json
- **OBOM:** ./bom/product-obom.json
- **SaaSBOM:** ./bom/product-saasbom.json

## Cloud (if applicable)

> Delete this section if your product has no cloud dependency.

- **Cloud Required:** No
- **Offline Operation:** Yes

## AI Transparency (if applicable)

> Delete this section if your product has no AI/ML components.
> Required for EU AI Act compliance.
>
> **Training Data Source values:** public_dataset, vendor_proprietary, customer_data,
> synthetic, mixed
>
> **Model Update Mechanism values:** manual, automatic, federated, none

- **Model Purpose:**
- **Model Card URL:**
- **Training Data Source:**
- **Privacy Preserving:** No
- **Bias Testing Performed:** No
- **Adversarial Robustness Tested:** No
- **Model Update Mechanism:**

## Compliance

> Standards your product complies with and incident response commitments.
>
> **Security Standards:** comma-separated (e.g., `nist_800_53, iso_27001, iec_62443`)
>
> **Assurance Level values:** vendor_self_assessed, vendor_declared, self_attested,
> third_party_audited, certified, none
>
> **Patch SLAs:** hours from disclosure to patch availability

- **Security Standards:**
- **Assurance Level:**
- **Incident Response Plan URL:**
- **Incident Notification SLA (hours):**
- **Critical Patch SLA (hours):**
- **High Patch SLA (hours):**

## Network Infrastructure (if applicable)

> Delete this section if your product uses standard DHCP with no special requirements.
>
> **IP Assignment values:** DHCP, STATIC_REQUIRED, DHCP_WITH_STATIC_FALLBACK, BOOTP,
> AUTOIP, SLAAC
>
> **IP Protocol values:** IPV4_ONLY, IPV6_ONLY, DUAL_STACK, IPV6_PREFERRED
>
> **Multicast values:** NOT_REQUIRED, MDNS, SSDP, IGMP_GENERAL, BROADCAST_REQUIRED

- **IP Assignment:**
- **IP Protocol:**
- **VLAN Capable:**
- **MTU:**
- **Multicast:**

### DHCP Options

> Delete if not applicable.

- **Option 42 NTP Servers:**
- **Option 66 TFTP Server:**

### DNS Requirements

> DNS resolution and security settings. Most networked products require DNS.

- **Requires DNS:**
- **Requires Reverse DNS:**
- **DNSSEC Required:**

### QoS Requirements (if applicable)

> Delete if no QoS requirements. DSCP values: 0 (best effort), 46 (expedited forwarding).

- **DSCP Marking Required:**
- **Latency Sensitive:** No
- **Jitter Tolerance (ms):**
