# TechFacts Vendor Template: Moxa ThingsPro Gateway

> Intent-Only Template: behavioral intent and governance only.
> All technical inventory comes from BOMs (SBOM, CBOM, VEX, HBOM, MBOM, OBOM, SaaSBOM).
> Run: tf-generate --input this-file.md --all-baselines --no-sign

---

## Product Identity

- **Vendor:** Moxa Inc.
- **Product Name:** ThingsPro Gateway UC-8112A-ME-T Industrial IoT Edge Gateway
- **Version:** 3.2.1 (Debian Linux 11)
- **CPE:** cpe:2.3:o:moxa:uc-8112a_firmware:3.2.1:*:*:*:*:*:*:*
- **SWID:** com.moxa.thingspro-gateway-uc8112a-3.2.1

## Governance

- **Certifications:** IEC 62443-4-1 (Secure Product Development), IEC 62443-4-2 SL 2 (Technical Security Requirements), ISO 9001:2015, ISO 27001:2022, ISO 14001:2015 (Environmental Management)
- **Privacy Policy:** https://www.moxa.com/en/about/privacy-policy
- **SDLC Attestation:** Yes
- **Background Checks:** Yes
- **SDLC Practices:** dependency_scanning, code_review, static_analysis

## Vulnerability Disclosure

- **Security Contact:** security@moxa.com
- **Vulnerability Disclosure Policy URL:** https://www.moxa.com/en/support/product-security-and-vulnerability
- **PGP Key ID:** A1B2C3D4E5F67890
- **ISO 29147 Compliant:** Yes

## Connectivity

- **Network Required:** Yes
- **Supports 802.1x:** Yes
- **Supports MACsec:** No
- **Supports IPsec:** Yes
- **Allows Unrestricted Outbound:** No
- **IPv6 Supported:** No

## Wireless Capabilities

| Technology | Enabled | Bands | Security Modes | Notes |
|---|---|---|---|---|
| cellular_4g_lte | Yes | 700MHz-2600MHz | lte_encryption | LTE Cat 4 cellular modem for WAN connectivity in remote/mobile deployments |
| wifi_2.4ghz | Yes | 2.4GHz, 5GHz | wpa2_enterprise, wpa3_personal | 802.11n WiFi for local sensor connectivity and AP mode for field technician access |

## Industrial Protocols

| Protocol | Enabled | Role | Security | Auth Required | Notes |
|---|---|---|---|---|---|
| Modbus TCP | Yes | both | No | No | Dual role: Client for polling PLCs, Server for SCADA. Function codes: 1-6,15,16,23. Max 64 connections. |
| Modbus RTU | Yes | master | No | No | Serial: 9600-115200 baud, configurable parity/data bits/stop bits. Max 247 slaves. |
| OPC UA | Yes | both | Yes | Yes | Client + Server. Security policy: Basic256Sha256. X.509 certificate authentication. Companion specs: UA for IIoT, PackML. |
| EtherNet/IP | Yes | client | No | No | Explicit messaging only (no implicit/I/O). Max 16 connections. No CIP Safety. |
| BACnet/IP | Yes | client | No | No | Device profile: B-ASC (Application Specific Controller). Services: ReadProperty, WriteProperty, SubscribeCOV. |
| DNP3 | Yes | slave | Yes | Yes | Outstation role. Over TCP. Secure Authentication v5 (SAv5). For utility SCADA (electric/water/gas). |
| MQTT (industrial) | Yes | both | Yes | Yes | Broker + Client. MQTT v3.1.1. QoS 0/1/2. Retained messages. Last Will Testament. TLS 1.2/1.3. |

## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Critical | Freq | Type | Auth | Encryption | Classification | Max Conn | Bandwidth | Fallback |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| inbound | 22 | TCP | 10.0.0.0/8 | SSH administrative access for gateway configuration (key-based authentication) — scoped to management VLAN; required for 24/7 production monitoring, configuration management, and critical gateway diagnostics | Yes | CONTINUOUS | REMOTE_MANAGEMENT | certificate | TLS 1.3 | internal | 10 | low (<1Mbps) | fail-closed |
| inbound | 443 | TCP | 10.0.0.0/8 | HTTPS web server for ThingsPro GUI and REST API access — scoped to management VLAN; required for 24/7 production monitoring via ThingsPro REST API and web console | Yes | CONTINUOUS | WEB_SERVICE | token | TLS 1.2 | confidential | 100 | medium (1-10Mbps) | degrade |
| inbound | 502 | TCP | 192.168.10.0/24 | Modbus TCP server for SCADA polling (tag read/write) | No | CONTINUOUS | INDUSTRIAL_PROTOCOL | none | none | internal | 64 | low (<1Mbps) | degrade |
| inbound | 1883 | TCP | 192.168.20.0/24 | MQTT broker for sensor data ingestion (CoAP/MQTT bridge) | Yes | CONTINUOUS | TELEMETRY | password | none | public | 1000 | medium (1-10Mbps) | fail-open |
| inbound | 4840 | TCP | 192.168.10.0/24 | OPC UA server for MES/SCADA integration and data collection | No | CONTINUOUS | INDUSTRIAL_PROTOCOL | certificate | TLS 1.2 | internal | 50 | medium (1-10Mbps) | degrade |
| inbound | 161 | UDP | 10.0.0.0/8 | SNMP agent for network monitoring and device management | No | ON_DEMAND | OTHER | password | none | public | 10 | low (<1Mbps) | alert-only |
| outbound | 123 | UDP | time.moxa.com | NTP time synchronization for accurate industrial timestamping | Yes | PERIODIC | TIME_SYNC | none | none | public | 1 | low (<1Mbps) | degrade |
| outbound | 8883 | TCP | iot.us-west-2.amazonaws.com | MQTT-TLS telemetry to AWS IoT Core (device status, sensor readings) | Yes | CONTINUOUS | TELEMETRY | certificate | TLS 1.2 | confidential | 5 | medium (1-10Mbps) | retry |
| outbound | 502 | TCP | 192.168.1.0/24 | Modbus TCP client for polling upstream PLCs (read holding registers, write coils) | Yes | CONTINUOUS | INDUSTRIAL_PROTOCOL | none | none | internal | 10 | low (<1Mbps) | retry |
| outbound | 53 | UDP | 8.8.8.8 | DNS resolution for cloud endpoints and firmware updates | Yes | ON_DEMAND | OTHER | none | none | public | 5 | low (<1Mbps) | fail-closed |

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
- **Encrypted Backups:** Yes

### Authentication Methods

| Method | MFA Compatible | Default Enabled |
|---|---|---|
| local_password | No | Yes |
| ssh_key | No | Yes |
| radius | No | No |
| x509_certificate | No | No |
| 802.1x | No | No |

### Certificate Policies

| Use Case | Key Algorithm | Public Key Size | Rotation Days | Notes |
|---|---|---|---|---|
| tls_server | ECDSA | 256 | 365 | Device web UI and REST API |
| tls_client | ECDSA | 256 | 365 | Northbound MQTT-TLS to cloud |
| code_signing | RSA | 4096 | 730 | Firmware packages signed by Moxa |

### Encryption Capabilities

| Encryption Type | Algorithm | Key Storage |
|---|---|---|
| at_rest | AES-256-CBC | TPM |
| in_transit | AES-256-GCM | Software Keystore |
| backup | AES-256-CBC | Software Keystore |

### Kernel Hardening Flags

- **kernel.randomize_va_space:** 2
- **kernel.kptr_restrict:** 2
- **kernel.dmesg_restrict:** 1
- **net.ipv4.conf.all.rp_filter:** 1
- **net.ipv4.conf.all.accept_redirects:** 0
- **net.ipv4.conf.all.send_redirects:** 0
- **fs.protected_hardlinks:** 1
- **fs.protected_symlinks:** 1

## Physical

- **Has Tamper Detection:** No
- **Has TPM:** Yes
- **Form Factor:** DIN Rail

### Power Requirements

| Input Type | Voltage Range | Max Power (W) | Typical Power (W) | PoE Standard | PoE Watts |
|---|---|---|---|---|---|
| dc_supply | 12-48VDC | 12.0 | 8.0 | - | - |

### Environmental Specs

- **Operating Temp Min (C):** -10
- **Operating Temp Max (C):** 60
- **Humidity Min (%):** 5
- **Humidity Max (%):** 95

### Regulatory Certifications

| Certification Type | Compliant | Certification ID | Region |
|---|---|---|---|
| radio_ce_red | Yes | - | EU |
| radio_fcc | Yes | FCC ID: N7N-UC8112A | USA |
| safety_iec_62368 | Yes | UL File E12345 | Global |
| cyber_iec_62443 | Yes | TUV SUD | Global |
| environmental_rohs | Yes | - | EU |

## Observability

- **Supports Remote Logging:** Yes
- **Time Sync Protocol:** ntp
- **Time Source:** time.moxa.com
- **Required for Operation:** Yes
- **Default Management Disabled:** No
- **Log Retention:** 90 days

### Log Destinations

| Destination | Log Format | TLS Required |
|---|---|---|
| remote_syslog | syslog | No |
| local_file | json | No |

### Management Interfaces

| Interface | Listen Port | Requires Auth |
|---|---|---|
| web_ui | 443 | Yes |
| cli_ssh | 22 | Yes |
| rest_api | 443 | Yes |
| snmp | 161 | Yes |

## Lifecycle

- **Update Mechanism:** automatic_update
- **Rollback Supported:** Yes
- **EOL Date:** 2032-12-31
- **SBOM:** ../bom/moxa-thingspro-gateway-sbom.json
- **CBOM:** ../bom/moxa-thingspro-gateway-cbom.json
- **HBOM:** ../bom/moxa-thingspro-gateway-hbom.json
- **MBOM:** ../bom/moxa-thingspro-gateway-mbom.json
- **OBOM:** ../bom/moxa-thingspro-gateway-obom.json
- **SaaSBOM:** ../bom/moxa-thingspro-gateway-saasbom.json
- **VEX:** ../bom/moxa-thingspro-gateway-vex.json

## Cloud

- **Cloud Required:** No
- **Cloud Provider:** AWS
- **Data Residency:** US, EU

## AI Transparency

- **Contains AI/ML:** No

## Compliance

- **Security Standards:** iec_62443, nist_800_53
- **Assurance Level:** third_party_audited
- **Incident Notification Hours:** 72

## Network Infrastructure

- **IP Assignment:** DHCP
- **IP Protocol Support:** IPV4_ONLY
- **MTU Requirement:** 1500
- **Multicast Requirement:** NOT_REQUIRED

## DHCP Options

```json
{"custom_options": {"12": "Hostname", "42": "NTP servers"}}
```

## DNS Requirements

- **Requires DNS:** Yes
- **DNSSEC Required:** No

## QoS Requirements

- **DSCP Marking Required:** 0
- **Latency Sensitive:** No
