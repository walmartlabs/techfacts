# TechFacts Vendor Template: Rockwell FactoryTalk View SE

> Intent-Only Template: behavioral intent and governance only.
> All technical inventory comes from BOMs (SBOM, CBOM, VEX, HBOM, MBOM, OBOM, SaaSBOM).
> Run: tf-generate --input this-file.md --all-baselines --no-sign

---

## Product Identity

- **Vendor:** Rockwell Automation, Inc.
- **Product Name:** FactoryTalk View SE (Supervisory Edition) HMI Server
- **Version:** 13.00.00
- **CPE:** cpe:2.3:a:rockwellautomation:factorytalk_view_se:13.00.00:*:*:*:*:*:*:*
- **SWID:** com.rockwellautomation.factorytalk-view-se-13.00.00

## Governance

- **Certifications:** IEC 62443-4-1 (Secure Product Development Lifecycle), ISO 9001:2015 (Quality Management), ISO 27001:2022 (Information Security Management), CMMI Level 3 (Capability Maturity Model Integration)
- **Privacy Policy:** https://www.rockwellautomation.com/en-us/company/about-us/legal-notices/privacy.html
- **SDLC Attestation:** Yes
- **Background Checks:** Yes
- **SDLC Practices:** threat_modeling, code_review, static_analysis, pen_testing, dependency_scanning

## Vulnerability Disclosure

- **Security Contact:** PSIRT@ra.rockwell.com
- **Vulnerability Disclosure Policy URL:** https://www.rockwellautomation.com/en-us/support/security-advisory.html
- **PGP Key ID:** 9F2D4B8A1C7E5F3A
- **ISO 29147 Compliant:** Yes

## Connectivity

- **Network Required:** Yes
- **Supports 802.1x:** Yes
- **Supports MACsec:** No
- **Supports IPsec:** Yes
- **Allows Unrestricted Outbound:** No
- **IPv6 Supported:** Yes

## Wireless Capabilities

| Technology | Enabled | Bands | Security Modes | Notes |
|---|---|---|---|---|
| wifi_5ghz | Yes | 2.4GHz, 5GHz | wpa2_enterprise, wpa3_enterprise | Optional 802.11ac WiFi for wireless HMI panels in mobile applications |

## Industrial Protocols

| Protocol | Enabled | Role | Security | Auth Required | Notes |
|---|---|---|---|---|---|
| EtherNet/IP | Yes | client | No | No | Implicit + explicit messaging. Max 256 connections. No CIP Safety support. |
| OPC UA | Yes | server | Yes | Yes | Security policy: Basic256Sha256. X.509 certificate authentication. Companion specs: UA for Machinery, PackML. |
| OPC DA (Classic) | Yes | server | No | Yes | Legacy protocol. DCOM required. Windows authentication. Deprecated - OPC UA preferred. |
| Modbus TCP | Yes | client | No | No | Function codes: 1,2,3,4,5,6,15,16. Max 32 connections. |

## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Critical | Freq | Type | Auth | Encryption | Classification | Max Conn | Bandwidth | Fallback |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| inbound | 443 | TCP | 10.0.0.0/8 | HTTPS web server for FactoryTalk View web-based HMI clients — scoped to management VLAN; required for 24/7 production-critical HMI monitoring and FactoryTalk remote diagnostics | Yes | CONTINUOUS | WEB_SERVICE | token | TLS 1.2 | confidential | 100 | medium (1-10Mbps) | fail-closed |
| inbound | 4840 | TCP | 192.168.10.0/24 | OPC UA server for third-party SCADA/MES integration and data collection | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | certificate | TLS 1.2 | confidential | 50 | medium (1-10Mbps) | degrade |
| inbound | 44818 | TCP | 192.168.1.0/24 | EtherNet/IP explicit messaging for PLC communication (ControlLogix/CompactLogix) | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | none | none | internal | 256 | medium (1-10Mbps) | fail-closed |
| inbound | 2222 | UDP | 192.168.1.0/24 | EtherNet/IP implicit messaging for I/O data (real-time control) | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | none | none | internal | 256 | high (>10Mbps) | fail-closed |
| inbound | 135 | TCP | 192.168.10.0/24 | Microsoft RPC Endpoint Mapper (for DCOM communication with FactoryTalk services) | Yes | CONTINUOUS | API | password | none | internal | 50 | low (<1Mbps) | degrade |
| inbound | 3389 | TCP | 10.0.0.0/8 | Remote Desktop Protocol for administrative access (operator HMI sessions) — scoped to management VLAN; required for production-critical remote administration of FactoryTalk View SE | Yes | CONTINUOUS | MANAGEMENT | password | TLS 1.2 | restricted | 5 | medium (1-10Mbps) | fail-closed |
| inbound | 1433 | TCP | 192.168.10.0/24 | Microsoft SQL Server for FactoryTalk historian data storage | Yes | CONTINUOUS | DATABASE | password | TLS 1.2 | confidential | 100 | high (>10Mbps) | fail-closed |
| inbound | 502 | TCP | 192.168.1.0/24 | Modbus TCP client for polling third-party devices (flowmeters, energy meters) | No | PERIODIC | INDUSTRIAL_PROTOCOL | none | none | internal | 32 | low (<1Mbps) | degrade |
| outbound | 123 | UDP | time.windows.com | NTP time synchronization for accurate HMI event timestamping | Yes | PERIODIC | TIME_SYNC | none | none | public | 1 | low (<1Mbps) | degrade |
| outbound | 443 | TCP | compatibility.rockwellautomation.com | Windows Update and FactoryTalk security patches | Yes | ON_DEMAND | SOFTWARE_UPDATE | certificate | TLS 1.2 | internal | 2 | medium (1-10Mbps) | retry |
| outbound | 443 | TCP | ftactivation.rockwellautomation.com | FactoryTalk Activation Manager for license validation and management | Yes | ON_DEMAND | LICENSE_VALIDATION | certificate | TLS 1.2 | internal | 1 | low (<1Mbps) | retry |
| outbound | 25 | TCP | smtp.customer.local | SMTP email notifications for alarm conditions and system events | No | ON_DEMAND | NOTIFICATION | none | none | internal | 5 | low (<1Mbps) | alert-only |
| outbound | 514 | UDP | syslog.customer.local | Syslog forwarding for centralized security event management | No | PERIODIC | LOGGING | none | none | public | 1 | low (<1Mbps) | alert-only |
| outbound | 389 | TCP | ad.customer.local | LDAP queries to Active Directory for user authentication and role-based access control | Yes | CONTINUOUS | AUTHENTICATION | password | TLS 1.2 | confidential | 10 | low (<1Mbps) | fail-closed |

## Security

- **Authentication Required:** Yes
- **Default Credentials:** No
- **Session Timeout (min):** 30
- **TLS Enforced:** Yes
- **TLS Versions:** TLSv1.2, TLSv1.3
- **Firewall Enabled:** Yes
- **Secure Boot:** No
- **MFA Supported:** Yes
- **Debug Interfaces Disabled:** Yes
- **Encrypted Backups:** No

### Authentication Methods

| Method | MFA Compatible | Default Enabled |
|---|---|---|
| local_password | Yes | Yes |
| ldap | Yes | No |
| saml | Yes | No |
| oidc | Yes | No |
| kerberos | No | No |

### Certificate Policies

| Use Case | Key Algorithm | Public Key Size | Rotation Days | Notes |
|---|---|---|---|---|
| tls_server | RSA | 2048 | 365 | IIS web server certificate |
| code_signing | RSA | 4096 | 730 | Rockwell Authenticode signing |
| tls_client | RSA | 2048 | 365 | EtherNet/IP CIP Security |

### Encryption Capabilities

| Encryption Type | Algorithm | Key Storage |
|---|---|---|
| at_rest | AES-256-CBC | TPM |
| in_transit | AES-256-GCM | Software Keystore |
| backup | AES-256-CBC | Software Keystore |

### Kernel Hardening Flags

- **aslr:** enabled (Windows ASLR, mandatory for all executables)
- **nx_dep:** enabled (Windows Data Execution Prevention)
- **relro:** disabled (Not applicable to Windows PE format)
- **stack_canaries:** enabled (/GS compiler flag in MSVC)

## Physical

- **Has Tamper Detection:** N/A (software product)
- **Has TPM:** No

### Power Requirements

| Input Type | Voltage Range | Max Power (W) | Typical Power (W) | PoE Standard | PoE Watts |
|---|---|---|---|---|---|

### Regulatory Certifications

| Certification Type | Compliant | Certification ID | Region |
|---|---|---|---|
| cyber_iec_62443 | Yes | - | Global |
| safety_ul | Yes | UL File E234567 | North America |
| environmental_rohs | Yes | - | EU |

## Observability

- **Supports Remote Logging:** Yes
- **Time Sync Protocol:** ntp
- **Time Source:** time.windows.com
- **Required for Operation:** Yes
- **Default Management Disabled:** No
- **Log Retention:** 90 days

### Log Destinations

| Destination | Log Format | TLS Required |
|---|---|---|
| remote_syslog | syslog | No |
| local_file | text | No |
| remote_siem | json | Yes |

### Management Interfaces

| Interface | Listen Port | Requires Auth |
|---|---|---|
| web_ui | 443 | Yes |
| cli_ssh | 22 | Yes |
| rest_api | 443 | Yes |
| snmp | 161 | Yes |

## Lifecycle

- **Update Mechanism:** manual_update
- **Rollback Supported:** Yes
- **EOL Date:** 2030-12-31
- **SBOM:** ../bom/rockwell-factorytalk-view-se-sbom.json
- **CBOM:** ../bom/rockwell-factorytalk-view-se-cbom.json
- **HBOM:** ../bom/rockwell-factorytalk-view-se-hbom.json
- **MBOM:** ../bom/rockwell-factorytalk-view-se-mbom.json
- **OBOM:** ../bom/rockwell-factorytalk-view-se-obom.json
- **SaaSBOM:** ../bom/rockwell-factorytalk-view-se-saasbom.json
- **VEX:** ../bom/rockwell-factorytalk-view-se-vex.json

## Cloud

- **Cloud Required:** No
- **Cloud Provider:** Azure
- **Data Residency:** US, EU

## AI Transparency

- **Contains AI/ML:** No

## Compliance

- **Security Standards:** iec_62443, nist_800_53, nist_csf, cis_benchmarks
- **Assurance Level:** third_party_audited
- **Incident Notification Hours:** 48

## Network Infrastructure

- **IP Assignment:** STATIC_REQUIRED
- **IP Protocol Support:** DUAL_STACK
- **MTU Requirement:** 1500
- **Multicast Requirement:** NOT_REQUIRED

## DNS Requirements

- **Requires DNS:** Yes
- **Custom DNS Servers:** Active Directory DNS
- **DNSSEC Required:** No

## QoS Requirements

- **DSCP Marking Required:** 26
- **Latency Sensitive:** Yes
