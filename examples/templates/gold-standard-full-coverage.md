# TechFacts Vendor Template: Acme EdgeGuard X9 (Gold Standard)

> Gold-Standard Reference Template: every field populated, designed to achieve
> near-perfect baseline compliance across all 5 active baselines.
> Use as vendor reference for the art of the possible.
> Run: tf-generate --input this-file.md --all-baselines --no-sign

---

## Product Identity

- **Vendor:** Acme Industrial Systems
- **Product Name:** EdgeGuard X9 Industrial Edge Controller
- **Version:** 5.4.2 (Ubuntu 22.04 LTS)
- **CPE:** cpe:2.3:o:acme:edgeguard_x9_firmware:5.4.2:*:*:*:*:*:*:*
- **SWID:** com.example.edgeguard-x9-5.4.2

## Governance

- **Certifications:** IEC 62443-4-1 (Secure Product Development Lifecycle), IEC 62443-4-2 SL 3 (Technical Security Requirements), ISO 27001:2022 (Information Security Management), ISO 9001:2015 (Quality Management System), ISO 14001:2015 (Environmental Management), SOC 2 Type II (Service Organization Controls), NIST CSF 2.0 (Cybersecurity Framework Alignment)
- **Privacy Policy:** https://www.example.com/privacy-policy
- **SDLC Attestation:** Yes
- **Background Checks:** Yes
- **SDLC Practices:** threat_modeling, code_review, dependency_scanning, sast_in_ci, security_training, bug_bounty, red_team_exercises

## Vulnerability Disclosure

- **Security Contact:** psirt@example.com
- **Vulnerability Disclosure Policy URL:** https://www.example.com/security/report
- **PGP Key ID:** 7F3A9B2C1D4E6F80
- **ISO 29147 Compliant:** Yes
- **CVE Publication Process:** CNA authority. CVE assigned within 24 hours of confirmation. Advisory published within 72 hours. CVSS v3.1 scoring. Coordinated with CISA ICS-CERT.
- **Coordinated Disclosure Window (days):** 90

## Connectivity

- **Network Required:** Yes
- **Supports 802.1x:** Yes
- **Supports MACsec:** Yes
- **Supports IPsec:** Yes
- **Allows Unrestricted Outbound:** No
- **IPv6 Supported:** Yes
- **VPN Required:** No
- **Remote Access Methods:** SSH, IPsec VPN, WireGuard
- **Network Segmentation Required:** Yes
- **Multicast Required:** Yes
- **Multicast Purpose:** mDNS for zero-configuration device discovery on local segment, IGMP for OPC UA PubSub multicast transport
- **NAT Compatible:** Yes
- **Firewall Zone Recommendation:** OT/DMZ boundary — place between Level 2 (Control) and Level 3 (Site Operations) per IEC 62443 zone model
- **Notes:** EdgeGuard X9 operates at the Purdue Model Level 3/3.5 boundary. All management interfaces restricted to 10.0.0.0/8 management VLAN. OT traffic segmented to 192.168.0.0/16. No direct internet access — all cloud traffic routed through DMZ proxy.

## Wireless Capabilities

| Technology | Version | Enabled | Bands | Security Modes | Notes |
|---|---|---|---|---|---|
| wifi | WiFi 6E (802.11ax) | Yes | 2.4GHz, 5GHz, 6GHz | WPA3-SAE, WPA3-Enterprise, WPA2-Enterprise | Tri-band WiFi for high-density industrial environments. WPA3 enforced by default. |
| bluetooth | Bluetooth 5.4 LE | Yes | 2.4GHz | Secure Connections, LESC Pairing, AES-128-CCM | BLE for local sensor mesh and commissioning. Bluetooth Classic disabled. |
| cellular | 5G NR Sub-6GHz + LTE Cat-M1 Fallback | Yes | Sub-6GHz, 700MHz-2600MHz | 5G-AKA, EAP-AKA, SUPI encryption | Dual-mode 5G/LTE with eSIM. Private 5G network support via PLMN configuration. |

## Industrial Protocols

| Protocol | Enabled | Role | Security | Auth Required | Notes |
|---|---|---|---|---|---|
| OPC UA | Yes | both | Yes | Yes | Client + Server. Security policy: Aes256-Sha256-RsaPss. X.509 mutual certificate authentication. GDS certificate management. Companion specs: UA for IIoT, PackML, MTConnect. |
| Modbus TCP | Yes | both | No | No | Dual role: Client for polling PLCs (registers 40001-49999), Server for SCADA. Function codes: 1-6,15,16,23. Max 64 concurrent connections. Recommend Modbus/TCP Security (TLS wrapper) when available. |
| PROFINET | Yes | controller | Yes | Yes | PROFINET IO Controller. Real-time Class 1 (RT). Security Class 1 (authentication + integrity). GSD file included in firmware. |
| EtherNet/IP | Yes | both | Yes | Yes | Scanner + Adapter. CIP Security with TLS/DTLS. Implicit (I/O) + Explicit messaging. EDS file included. |
| MQTT | Yes | both | Yes | Yes | Broker + Client. MQTT v5.0. QoS 0/1/2. Retained messages. Shared subscriptions. TLS 1.3 mandatory. X.509 client certificates. |
| BACnet/IP | Yes | client | Yes | Yes | BACnet Secure Connect (BACnet/SC) over WebSocket/TLS. Device profile: B-AAC (Advanced Application Controller). |
| DNP3 | Yes | both | Yes | Yes | Master + Outstation. DNP3 Secure Authentication v5. Over TCP/TLS. IEEE 1815-2012 compliant. |

## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Critical | Freq | Type | Auth | Encryption | Classification | Max Conn | Bandwidth | Fallback |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| inbound | 22 | TCP | 10.0.0.0/8 | SSH administrative access restricted to management network (key-based auth only, password disabled) | Yes | ON_DEMAND | REMOTE_MANAGEMENT | certificate | TLS 1.3 | restricted | 5 | low | fail-closed |
| inbound | 443 | TCP | 10.0.0.0/8 | HTTPS web management UI and REST API (TLS 1.3 enforced, HSTS enabled) | Yes | ON_DEMAND | WEB_SERVICE | certificate | TLS 1.3 | confidential | 50 | medium | fail-closed |
| inbound | 4840 | TCP | 192.168.0.0/16 | OPC UA server for MES/SCADA integration and historian data collection | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | certificate | TLS 1.2 | confidential | 100 | medium | degrade |
| inbound | 502 | TCP | 192.168.0.0/16 | Modbus/TCP Security server for SCADA polling (tag read/write operations) wrapped in TLS per IEC 62351 | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | certificate | TLS 1.2 | internal | 64 | low | degrade |
| inbound | 8883 | TCP | 192.168.0.0/16 | MQTT-TLS broker for local sensor data ingestion (X.509 client cert required) | Yes | CONTINUOUS | TELEMETRY | certificate | TLS 1.3 | confidential | 500 | medium | retry |
| inbound | 161 | UDP | 10.0.0.0/8 | SNMPv3 agent for network monitoring (AuthPriv mode, AES-256 encryption) | No | ON_DEMAND | HEALTH_CHECK | password | TLS 1.2 | internal | 10 | low | alert-only |
| inbound | 1883 | TCP | 192.168.0.0/16 | MQTT broker (plaintext) for legacy OT devices that do not support TLS — network-segmented on dedicated VLAN | Yes | CONTINUOUS | TELEMETRY | password | none | public | 200 | low | retry |
| inbound | 20000 | TCP | 192.168.0.0/16 | DNP3 outstation for SCADA telemetry and control (Secure Authentication v5 enabled) | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | certificate | TLS 1.2 | confidential | 32 | low | degrade |
| inbound | 47808 | UDP | 192.168.0.0/16 | BACnet/IP device for building automation integration (BACnet Secure Connect where supported) | No | CONTINUOUS | INDUSTRIAL_PROTOCOL | none | none | public | 50 | low | degrade |
| outbound | 123 | UDP | ntp.example.com | NTP time synchronization for accurate industrial event timestamping and log correlation | Yes | PERIODIC | TIME_SYNC | none | none | public | 1 | low | degrade |
| outbound | 8883 | TCP | telemetry.example.com | MQTT-TLS northbound telemetry to Acme CloudBridge (device health, sensor readings, alerts) | Yes | CONTINUOUS | TELEMETRY | certificate | TLS 1.3 | confidential | 5 | medium | retry |
| outbound | 443 | TCP | updates.example.com | Firmware and security patch OTA updates (signed packages, rollback supported) | No | PERIODIC | SOFTWARE_UPDATE | certificate | TLS 1.3 | internal | 2 | medium | retry |
| outbound | 53 | UDP | 10.0.0.1 | DNS resolution via internal resolver (no public DNS, split-horizon enforced) | Yes | ON_DEMAND | DNS_LOOKUP | none | none | public | 5 | low | fail-closed |
| outbound | 514 | TCP | siem.internal.example.com | Remote syslog (RFC 5424 TLS) for centralized SIEM ingestion and audit trail | Yes | CONTINUOUS | TELEMETRY | certificate | TLS 1.3 | confidential | 2 | low | retry |
| outbound | 502 | TCP | 192.168.1.0/24 | Modbus/TCP Security client for polling downstream PLCs (read holding registers, write coils) wrapped in TLS per IEC 62351 | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | certificate | TLS 1.2 | internal | 32 | low | retry |

## Security

- **Authentication Required:** Yes
- **Default Credentials:** No
- **Default Credentials Details:** No default credentials. First-boot setup wizard requires administrator to set initial credentials before any network services activate.
- **MFA Supported:** Yes
- **MFA Enforced by Default:** Yes
- **SSO Supported:** Yes
- **RBAC Supported:** Yes
- **Session Timeout (min):** 15
- **TLS Enforced:** Yes
- **TLS Versions:** TLSv1.2, TLSv1.3
- **Firewall Enabled:** Yes
- **Secure Boot:** Yes
- **Verified Boot:** Yes
- **Debug Interfaces Disabled:** Yes
- **Security Modules:** selinux, seccomp
- **Secure Erase Supported:** Yes
- **Encrypted Backups:** Yes
- **FIPS 140 Compliance:** fips_140_3_level_1
- **Identity Provisioning:** scim
- **Identity Deprovisioning:** Yes
- **Access Review Frequency:** quarterly
- **Privileged Access Management:** Yes
- **Service Account Supported:** Yes
- **WAF Enabled:** No
- **DDoS Protection:** No
- **Data Masking Supported:** Yes
- **Third Party Security Tools:** CrowdStrike Falcon Sensor (EDR), Nozomi Networks Guardian (OT IDS), Qualys Cloud Agent (vulnerability scanner)

### Authentication Methods

| Method | Supported | Default Enabled | External Service | External Ports | MFA Compatible | Config Example |
|---|---|---|---|---|---|---|
| local_password | Yes | Yes | No | - | Yes | Minimum 14 characters, complexity enforced, 90-day rotation, 10 password history. Account lockout after 5 failures for 30 minutes. |
| ssh_key | Yes | Yes | No | - | No | Ed25519 or RSA-4096 keys. Password authentication disabled by default. Key-only SSH access. |
| radius | Yes | No | Yes | 1812, 1813 | Yes | RADIUS with EAP-TLS. Shared secret minimum 32 characters. Failover to local auth if RADIUS unavailable. |
| ldap | Yes | No | Yes | 636 | Yes | LDAPS (port 636) only, plaintext LDAP disabled. Bind DN with service account. Group-to-role mapping via memberOf. |
| saml | Yes | No | Yes | - | Yes | SAML 2.0 SP-initiated SSO. Assertion signing required (RSA-SHA256). NameID format: email. Supports Azure AD, Okta, PingFederate. |
| oidc | Yes | No | Yes | - | Yes | OpenID Connect with PKCE. Supports Authorization Code flow. ID token claims: sub, email, groups. Token lifetime: 1 hour. |
| x509_certificate | Yes | No | No | - | No | Mutual TLS (mTLS) for API and OPC UA. Client certificate validated against internal CA chain. OCSP stapling supported. |
| 802.1x | Yes | No | Yes | 1812 | No | 802.1X EAP-TLS for wired network access. Supplicant built into firmware. Machine certificate auto-enrollment via EST. |

### Certificate Policies

| Use Case | Required | Validation Mode | Rotation Days | Key Algorithm | Signature Algorithm | Notes |
|---|---|---|---|---|---|---|
| tls_server | Yes | full_chain | 365 | ECDSA-P256 | ECDSA-SHA256 | Auto-renewed via ACME protocol (RFC 8555). Supports Let's Encrypt and private CA. |
| tls_client | Yes | full_chain | 365 | ECDSA-P256 | - | Mutual TLS for northbound cloud connectivity and inter-device communication. |
| code_signing | Yes | pinned_ca | 730 | RSA-4096 | - | Firmware packages signed with RSA-4096. Public key pinned in bootloader eFuse. |
| secure_boot | Yes | pinned_ca | - | RSA-4096 | - | UEFI Secure Boot with vendor-enrolled PK/KEK/db. No shim — direct firmware signature verification. |
| 802.1x_auth | No | full_chain | 365 | ECDSA-P256 | - | Device identity certificate for 802.1X EAP-TLS. Enrolled via EST (RFC 7030). |

### Encryption Capabilities

| Encryption Type | Enabled by Default | Algorithm | Key Storage | Key Rotation | FIPS 140 | Key Generation | Key Destruction | BYOK |
|---|---|---|---|---|---|---|---|---|
| at_rest | Yes | AES-256-XTS | tpm | Yes | Yes | hardware_rng | crypto_erase | Yes |
| in_transit | Yes | TLS 1.3 (AES-256-GCM, ChaCha20-Poly1305) | tpm | Yes | Yes | hardware_rng | - | - |
| backup | Yes | AES-256-GCM | tpm | Yes | Yes | hardware_rng | nist_sp_800_88_purge | - | - |
| memory | Yes | AES-256 (AMD SME / Intel TME) | hardware_backed | - | No | - | - | - | Total Memory Encryption active when supported by CPU. Transparent to applications. |

### Kernel Hardening Flags

- **kernel.dmesg_restrict:** 1
- **kernel.kptr_restrict:** 2
- **kernel.randomize_va_space:** 2
- **net.ipv4.conf.all.rp_filter:** 1
- **net.ipv4.conf.all.accept_redirects:** 0
- **net.ipv4.conf.all.send_redirects:** 0
- **net.ipv4.icmp_ignore_bogus_error_responses:** 1
- **net.ipv6.conf.all.accept_ra:** 0
- **kernel.yama.ptrace_scope:** 2
- **fs.protected_hardlinks:** 1
- **fs.protected_symlinks:** 1

## Physical

- **Has Tamper Detection:** Yes
- **Tamper Response Actions:** Zeroize TPM keys, Log tamper event to SIEM, Assert hardware alarm relay, Disable debug interfaces
- **Tamper Evident Packaging:** Yes
- **Requires Physical Key:** No
- **Has Hardware Root of Trust:** Yes
- **Secure Enclave Technology:** ARM TrustZone + TPM 2.0 (Infineon SLB9670)
- **Supports Sleep Mode:** Yes
- **Sleep Power (mW):** 500
- **Supports Wake on LAN:** Yes
- **Form Factor:** DIN rail (9 TE width)
- **Deployment Environment:** Edge Device, DIN Rail Cabinet, Control Panel
- **Intended Deployment Regions:** USA, EU, Canada, UK, Australia, Japan
- **Hazardous Location Rated:** Yes
- **Hardware Certifications:** FCC, CE, UL, RoHS, REACH, IECEx
- **HazLoc Classification:** Class I Division 2 Groups A-D (NEC 500) / ATEX Zone 2 (Gas Group IIC)
- **Meets CRA:** Yes
- **Has TPM:** Yes
- **Has HSM:** No
- **FIPS 140 Level:** level_2

### Power Requirements

| Input Type | Voltage Range | Max Power (W) | Typical Power (W) | PoE Standard | PoE Watts |
|---|---|---|---|---|---|
| dc_supply | 9-36VDC (wide-range industrial) | 25.0 | 18.0 | - | - |
| poe | - | 25.5 | 18.0 | 802.3at | 25.5 |

### Environmental Specs

- **Operating Temp Min (C):** -40
- **Operating Temp Max (C):** 70
- **Humidity Min (%):** 5
- **Humidity Max (%):** 95
- **IP Rating:** IP40 (DIN rail enclosure, no liquid ingress protection)
- **Shock Rating (G):** 50
- **Vibration Rating:** IEC 60068-2-6: 5-500Hz, 2g sinusoidal

### Regulatory Certifications

| Certification Type | Compliant | Certification ID | Region |
|---|---|---|---|
| radio_fcc | Yes | FCC ID: 2AXYZ-EGX9 | USA |
| radio_ce_red | Yes | CE 2024/0147 | EU |
| safety_iec_62368 | Yes | TUV SUD Certificate 12345678 | Global |
| environmental_rohs | Yes | - | EU |
| environmental_reach | Yes | - | EU |
| cyber_iec_62443 | Yes | IEC 62443-4-2 SL 3 (TUV Rheinland) | Global |
| cyber_etsi_303_645 | Yes | ETSI EN 303 645 V2.2.1 | EU |

## Observability

- **Supports Remote Logging:** Yes
- **Log Retention Policy:** 90 days local (tamper-evident), 365 days remote SIEM, 7 years compliance archive
- **Default Management Disabled:** Yes
- **Supports Automation:** Yes
- **Read Only Monitoring Mode:** Yes
- **Time Sync Protocol:** ntp_authenticated
- **Time Source:** ntp.example.com
- **Required for Operation:** Yes
- **Time Zone Configurable:** Yes
- **Clock Drift Tolerance (ppm):** 25
- **Health Check Endpoint:** https://device-ip:443/api/v2/health
- **Metrics Export Formats:** prometheus, statsd, snmp_traps
- **Supports Distributed Tracing:** Yes
- **Alerting Mechanisms:** snmp_trap, syslog, webhook, email

### Log Destinations

| Destination | Log Format | Log Sources | Tamper Proof | Retention Days | TLS Required |
|---|---|---|---|---|---|
| local_file | json | system, application, security, audit, network | Yes | 90 | No |
| remote_syslog | syslog | system, application, security, audit, network | No | 365 | Yes |
| remote_siem | cef | security, audit | No | - | Yes |

### Management Interfaces

| Interface | Enabled by Default | Listen Port | Requires Auth | RBAC | API Docs | Data Models |
|---|---|---|---|---|---|---|
| web_ui | No | 443 | Yes | Yes | https://docs.example.com/edgeguard-x9/api/v2 | - |
| ssh | Yes | 22 | Yes | Yes | - | - |
| rest_api | No | 443 | Yes | Yes | https://docs.example.com/edgeguard-x9/api/v2 | OpenAPI 3.1 |
| snmp | No | 161 | Yes | No | - | MIB-II, IF-MIB, HOST-RESOURCES-MIB, ACME-EDGEGUARD-MIB |
| netconf | No | 830 | Yes | Yes | - | YANG (ietf-system, ietf-interfaces, acme-edgeguard) |
| cli_serial | No | - | Yes | No | - | - |

## Lifecycle

- **Update Mechanism:** automatic_update
- **Rollback Supported:** Yes
- **EOL Date:** 2036-12-31
- **Update Frequency:** Monthly security patches, quarterly feature releases
- **SBOM:** ../bom/acme-edgeguard-x9-sbom.json
- **CBOM:** ../bom/acme-edgeguard-x9-cbom.json
- **HBOM:** ../bom/acme-edgeguard-x9-hbom.json
- **MBOM:** ../bom/acme-edgeguard-x9-mbom.json
- **OBOM:** ../bom/acme-edgeguard-x9-obom.json
- **SaaSBOM:** ../bom/acme-edgeguard-x9-saasbom.json
- **VEX:** ../bom/acme-edgeguard-x9-vex.json

## Cloud

- **Cloud Required:** No
- **Cloud Providers:** AWS IoT Core, Azure IoT Hub, Google Cloud IoT
- **Offline Operation:** Yes
- **Backup Supported:** Yes
- **Backup Frequency:** Daily incremental, weekly full
- **Backup Encrypted:** Yes
- **Backup Storage:** Local eMMC + optional remote NFS/SMB
- **RTO (hours):** 4
- **RPO (hours):** 1
- **DR Plan URL:** https://docs.example.com/edgeguard-x9/disaster-recovery

## AI Transparency

- **Contains AI/ML:** Yes
- **Model Purpose:** On-device anomaly detection for predictive maintenance and network intrusion detection. No generative AI, no LLMs, no external model training.
- **Model Card:** https://docs.example.com/edgeguard-x9/model-card
- **Training Data Source:** vendor_proprietary
- **Privacy Preserving:** Yes
- **Bias Testing Performed:** Yes
- **Adversarial Robustness Tested:** Yes
- **Model Update Mechanism:** federated

## Compliance

- **Security Standards:** iec_62443, nist_800_53, nist_csf, cis_benchmarks, nerc_cip, etsi_303_645, iso_27001, owasp_asvs, soc2, common_criteria
- **Regulatory Certifications:** FCC Part 15, CE (RED, LVD, EMC), UL 62368-1, IEC 62368-1, RoHS Directive 2011/65/EU, REACH Regulation (EC) 1907/2006, WEEE Directive 2012/19/EU
- **Assurance Level:** third_party_audited
- **Incident Notification Hours:** 24
- **Critical Patch SLA (hours):** 48
- **High Patch SLA (hours):** 168
- **Third Party Attestations:** TUV Rheinland IEC 62443-4-2 SL 3 Certificate, Bishop Fox Penetration Test Report (Annual), Deloitte SOC 2 Type II Audit Report

## Network Infrastructure

- **IP Assignment:** DHCP_WITH_STATIC_FALLBACK
- **IP Protocol:** DUAL_STACK
- **VLAN Capable:** Yes
- **Native VLAN ID:** 100
- **MTU:** 1500
- **Multicast:** MDNS
- **NAT Compatibility:** NAT_COMPATIBLE
- **DHCP Client Identifier:** MAC
- **Infrastructure Notes:** Requires 802.1Q trunk port. VLAN 100=OT data, VLAN 200=management, VLAN 300=DMZ. PROFINET requires Layer 2 adjacency (no routing). TSN (IEEE 802.1AS/Qbv) supported on eth0.

### DHCP Options

- **Option 42 NTP Servers:** time.example.com

```json
{"custom_options": {"12": "Hostname edgeguard-x9"}}
```

### DNS Requirements

- **Requires DNS:** Yes
- **Requires Reverse DNS:** No
- **DNSSEC Required:** Yes
- **Custom DNS Servers:** 10.0.0.1, 10.0.0.2
- **DNS Search Domains:** ot.example.com, mgmt.example.com

### QoS Requirements

- **DSCP Marking Required:** 46
- **Latency Sensitive:** Yes
- **Jitter Tolerance (ms):** 10
