# TechFacts Vendor Template: Siemens SIMATIC S7-1500 PLC

> Intent-Only Template: behavioral intent and governance only.
> All technical inventory comes from BOMs (SBOM, CBOM, VEX, HBOM, MBOM, OBOM, SaaSBOM).
> Run: tf-generate --input this-file.md --all-baselines --no-sign

---

## Product Identity

- **Vendor:** Siemens AG
- **Product Name:** SIMATIC S7-1500 Programmable Logic Controller
- **Version:** V2.9.4 (Firmware)
- **CPE:** cpe:2.3:h:siemens:simatic_s7-1500:2.9.4:*:*:*:*:*:*:*

## Governance

- **Certifications:** IEC 62443-4-1 (Secure Product Development), IEC 62443-4-2 (Technical Security Requirements), ISO 27001:2022
- **Privacy Policy:** https://www.siemens.com/global/en/general/privacy-notice.html
- **SDLC Attestation:** Yes
- **Background Checks:** Yes
- **SDLC Practices:** threat_modeling, code_review, static_analysis, pen_testing

## Vulnerability Disclosure

- **Security Contact:** productcert@siemens.com
- **Vulnerability Disclosure Policy URL:** https://www.siemens.com/cert/advisories
- **PGP Key ID:** 8E3A0F3F6E9C2D1B
- **ISO 29147 Compliant:** Yes

## Connectivity

- **Network Required:** Yes
- **Supports 802.1x:** No
- **Supports MACsec:** No
- **Supports IPsec:** No
- **Allows Unrestricted Outbound:** No
- **IPv6 Supported:** No

## Wireless Capabilities

| Technology | Enabled | Bands | Security Modes | Notes |
|---|---|---|---|---|

No wireless capabilities — wired-only industrial controller.

## Industrial Protocols

| Protocol | Enabled | Role | Security | Auth Required | Notes |
|---|---|---|---|---|---|
| PROFINET IO | Yes | io_controller | No | No | CC-C (IRT - Isochronous Real-Time), 1ms cycle time, line topology, redundancy supported |
| Modbus TCP | Yes | server | No | No | Function codes: 1,2,3,4,5,6,15,16,23. Max 8 connections. No authentication. |
| S7comm | Yes | server | Yes | Yes | Proprietary Siemens protocol. TLS 1.2/1.3 support. Role-based access control. |
| OPC UA | Yes | server | Yes | Yes | Security policy: Basic256Sha256. Authentication: username/password + X.509 certificates. |

## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Critical | Freq | Type | Auth | Encryption | Classification | Max Conn | Bandwidth | Fallback |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| inbound | 102 | TCP | 192.168.10.0/24 | Siemens S7 Communication (proprietary protocol for PLC programming and data exchange) | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | proprietary | TLS 1.2 | internal | 32 | low (<1Mbps) | fail-closed |
| inbound | 161 | UDP | 10.0.0.0/8 | SNMP monitoring for device status and diagnostics | No | CONTINUOUS | MONITORING | password | none | public | 10 | low (<1Mbps) | alert-only |
| inbound | 443 | TCP | 10.0.0.0/8 | HTTPS web server for TIA Portal configuration and HMI access — scoped to management VLAN; required for 24/7 production monitoring and TIA Portal remote diagnostics | Yes | CONTINUOUS | WEB_SERVICE | password | TLS 1.2 | confidential | 10 | low (<1Mbps) | fail-closed |
| inbound | 502 | TCP | 192.168.10.0/24 | Modbus TCP for third-party SCADA integration | No | CONTINUOUS | INDUSTRIAL_PROTOCOL | none | none | internal | 8 | low (<1Mbps) | degrade |
| inbound | 4840 | TCP | 192.168.10.0/24 | OPC UA Server for industrial IoT data collection | No | CONTINUOUS | INDUSTRIAL_PROTOCOL | certificate | TLS 1.2 | confidential | 20 | medium (1-10Mbps) | degrade |
| inbound | 20000 | TCP | 192.168.1.0/24 | Profinet DCP (Discovery and Configuration Protocol) | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | none | none | internal | 128 | medium (1-10Mbps) | fail-closed |
| outbound | 123 | UDP | time.siemens.com | NTP time synchronization for accurate PLC timestamping | Yes | PERIODIC | TIME_SYNC | none | none | public | 1 | low (<1Mbps) | degrade |
| outbound | 443 | TCP | support.industry.siemens.com | Firmware updates and security patches from Siemens Industry Online Support | Yes | ON_DEMAND | SOFTWARE_UPDATE | certificate | TLS 1.2 | internal | 2 | medium (1-10Mbps) | retry |
| outbound | 514 | UDP | syslog.customer.local | Syslog forwarding for centralized security event management | No | PERIODIC | LOGGING | none | none | public | 1 | low (<1Mbps) | alert-only |
| outbound | 1883 | TCP | mqtt.edge.customer.local | MQTT publish for edge analytics and predictive maintenance | No | PERIODIC | TELEMETRY | password | none | internal | 5 | low (<1Mbps) | retry |

## Security

- **Authentication Required:** Yes
- **Default Credentials:** No
- **Session Timeout (min):** 15
- **TLS Enforced:** Yes
- **TLS Versions:** TLSv1.2, TLSv1.3
- **Firewall Enabled:** Yes
- **Secure Boot:** Yes
- **MFA Supported:** No
- **Debug Interfaces Disabled:** Yes
- **Encrypted Backups:** No

### Authentication Methods

| Method | MFA Compatible | Default Enabled |
|---|---|---|
| local_password | No | Yes |
| x509_certificate | No | No |
| kerberos | No | No |

### Certificate Policies

| Use Case | Key Algorithm | Public Key Size | Rotation Days | Notes |
|---|---|---|---|---|
| tls_server | RSA | 2048 | 365 | Web server certificate |
| tls_client | RSA | 2048 | 1825 | OPC UA application certificate |

### Encryption Capabilities

| Encryption Type | Algorithm | Key Storage |
|---|---|---|
| in_transit | AES-256-GCM | Software Keystore |
| at_rest | AES-128-CBC | Software Keystore |

### Kernel Hardening Flags

- **nx_dep:** enabled (VxWorks memory protection)
- **aslr:** disabled (RTOS does not support ASLR)
- **stack_canaries:** enabled (Compiler hardening)

## Physical

- **Has Tamper Detection:** No
- **Has TPM:** No
- **Form Factor:** DIN Rail

### Power Requirements

| Input Type | Voltage Range | Max Power (W) | Typical Power (W) | PoE Standard | PoE Watts |
|---|---|---|---|---|---|
| dc_supply | 24VDC | 15.0 | 10.0 | - | - |

### Environmental Specs

- **Operating Temp Min (C):** -20
- **Operating Temp Max (C):** 60
- **Humidity Min (%):** 10
- **Humidity Max (%):** 95

### Regulatory Certifications

| Certification Type | Compliant | Certification ID | Region |
|---|---|---|---|
| radio_ce_red | Yes | - | EU |
| safety_iec_62368 | Yes | UL File E123456 | Global |
| cyber_iec_62443 | Yes | TUV Rheinland | Global |
| safety_ul | Yes | CSA File 123456 | Canada |
| environmental_rohs | Yes | - | EU |

## Observability

- **Supports Remote Logging:** Yes
- **Time Sync Protocol:** ptp
- **Time Source:** time.siemens.com
- **Required for Operation:** Yes
- **Default Management Disabled:** No
- **Log Retention:** 90 days

### Log Destinations

| Destination | Log Format | TLS Required |
|---|---|---|
| remote_syslog | syslog | No |
| local_file | text | No |

### Management Interfaces

| Interface | Listen Port | Requires Auth |
|---|---|---|
| web_ui | 443 | Yes |
| cli_serial | - | No |
| snmp | 161 | Yes |

## Lifecycle

- **Update Mechanism:** manual_update
- **Rollback Supported:** Yes
- **EOL Date:** 2035-12-31
- **SBOM:** ../bom/siemens-s7-1500-sbom.json
- **CBOM:** ../bom/siemens-s7-1500-cbom.json
- **HBOM:** ../bom/siemens-s7-1500-hbom.json
- **MBOM:** ../bom/siemens-s7-1500-mbom.json
- **OBOM:** ../bom/siemens-s7-1500-obom.json
- **SaaSBOM:** ../bom/siemens-s7-1500-saasbom.json
- **VEX:** ../bom/siemens-s7-1500-vex.json

## Cloud

- **Cloud Required:** No

## AI Transparency

- **Contains AI/ML:** No

## Compliance

- **Security Standards:** iec_62443, nist_800_53
- **Assurance Level:** third_party_audited
- **Incident Notification Hours:** 72

## Network Infrastructure

- **IP Assignment:** STATIC_REQUIRED
- **IP Protocol Support:** IPV4_ONLY
- **MTU Requirement:** 1500
- **Multicast Requirement:** IGMP_GENERAL

## DNS Requirements

- **Requires DNS:** No
- **DNSSEC Required:** No

## QoS Requirements

- **DSCP Marking Required:** 46
- **Latency Sensitive:** Yes
