# TechFacts OT Product Showcase

This walkthrough covers the three operational technology (OT) examples in this directory: a Siemens PLC, a Rockwell HMI server and a Moxa edge gateway. For each product it shows what `tf-generate` wrote to the artifact and what a buyer can read from it. Each JSON block is an excerpt of a shipped artifact in [`artifacts/`](artifacts/), with some keys and list items left out. Field names follow artifact format 1.0; [docs/SCHEMA.md](../docs/SCHEMA.md) is the field reference.

The example products and their data are illustrative. They are not security statements by the named vendors.

## Overview

| Product | Vendor | Type | Industrial protocols in the artifact |
|---------|--------|------|--------------------------------------|
| SIMATIC S7-1500 PLC | Siemens AG | Programmable logic controller | PROFINET IO, Modbus TCP, S7comm, OPC UA |
| FactoryTalk View SE HMI Server | Rockwell Automation | SCADA/HMI server | EtherNet/IP, OPC UA, OPC DA (Classic), Modbus TCP |
| ThingsPro Gateway UC-8112A | Moxa Inc. | Industrial IoT edge gateway | Modbus TCP, Modbus RTU, OPC UA, EtherNet/IP, BACnet/IP, DNP3, MQTT |

Each template states the product's network intent: the ports it opens and reaches, who may connect, the protocols it speaks and the purpose of each rule, plus governance answers and the paths of its BOM files. The BOM files that each template lists in its Lifecycle section supply the certificates (CBOM), hardware (HBOM), vulnerabilities (VEX) and cloud services (SaaSBOM). [docs/TEMPLATE_PHILOSOPHY.md](../docs/TEMPLATE_PHILOSOPHY.md) explains the split.

## Siemens S7-1500 PLC

### Network rules

From [`artifacts/siemens-plc-techfacts.json`](artifacts/siemens-plc-techfacts.json), two of the ten rules in `security_profiles.connectivity`:

```json
"network_requirements": [
  {
    "direction": "inbound",
    "port_range": "102",
    "protocol": "TCP",
    "remote_endpoint": "192.168.10.0/24",
    "purpose": "Siemens S7 Communication (proprietary protocol for PLC programming and data exchange)",
    "encryption_method": "TLS 1.2",
    "max_connections": 32
  },
  {
    "direction": "inbound",
    "port_range": "502",
    "protocol": "TCP",
    "remote_endpoint": "192.168.10.0/24",
    "purpose": "Modbus TCP for third-party SCADA integration",
    "authentication_method": "none",
    "encryption_method": "none",
    "data_classification": "internal",
    "max_connections": 8
  }
]
```

Direction, port, protocol and source network sit in separate fields, so a firewall team can write allow rules before the PLC arrives without parsing free text. Siemens gives the Modbus rule no authentication and no encryption for internal data. TF-NET-008 fails it, and a security reviewer knows to keep port 502 inside the control network.

### Industrial protocols

From [`artifacts/siemens-plc-techfacts.json`](artifacts/siemens-plc-techfacts.json), `security_profiles.connectivity`:

```json
"industrial_protocols": [
  {
    "protocol": "PROFINET IO",
    "role": "io_controller",
    "security_enabled": false,
    "notes": "CC-C (IRT - Isochronous Real-Time), 1ms cycle time, line topology, redundancy supported"
  },
  {
    "protocol": "OPC UA",
    "role": "server",
    "security_enabled": true,
    "authentication_required": true,
    "notes": "Security policy: Basic256Sha256. Authentication: username/password + X.509 certificates."
  }
]
```

An automation engineer finds the PROFINET conformance class and cycle time in the notes. A security reviewer sees that PROFINET runs without protocol security while OPC UA requires authentication.

### Physical and environmental

From [`artifacts/siemens-plc-techfacts.json`](artifacts/siemens-plc-techfacts.json), `security_profiles.physical`:

```json
"environmental_specs": {
  "operating_temp_min_celsius": -20.0,
  "operating_temp_max_celsius": 60.0,
  "operating_humidity_min_percent": 10.0,
  "operating_humidity_max_percent": 95.0
},
"power_requirements": [
  {
    "input_type": "dc_supply",
    "voltage_range": "24VDC",
    "max_power_watts": 15.0,
    "typical_power_watts": 10.0
  }
],
"hazardous_location_rated": false
```

Facilities staff can check the -20 to 60 °C range and the 24 VDC supply against the panel. `hazardous_location_rated` is false: Siemens makes no hazardous-location claim for this PLC.

### Certificates

From [`artifacts/siemens-plc-techfacts.json`](artifacts/siemens-plc-techfacts.json), `security_profiles.security`, which `tf-generate` filled from the CBOM:

```json
"certificates": [
  {
    "subject": "CN=s7-1500.siemens.local",
    "issuer": "CN=Siemens Industrial CA",
    "notAfter": "2030-01-01T00:00:00Z",
    "signatureAlgorithm": "RSA with SHA-256",
    "keySize": 2048
  }
]
```

A buyer can compare key sizes and expiry dates with their crypto policy. The second certificate in the artifact uses a 4096-bit key and expires in 2035. TF-CRYPTO-003 fails any certificate that has expired or expires within 90 days; neither Siemens certificate does.

## Rockwell FactoryTalk View SE HMI

### Network infrastructure

From [`artifacts/rockwell-hmi-techfacts.json`](artifacts/rockwell-hmi-techfacts.json), `security_profiles.network_infrastructure`:

```json
"ip_assignment_method": "STATIC_REQUIRED",
"ip_protocol_support": "DUAL_STACK",
"dns_requirements": {
  "requires_dns": true,
  "custom_dns_servers": ["Active Directory DNS"]
},
"qos_requirements": {
  "dscp_marking_required": 26,
  "latency_sensitive": true
}
```

The network team learns before installation that the server needs a static address, IPv4 and IPv6, Active Directory DNS and DSCP 26 marking for latency-sensitive traffic.

### Hardware

From [`artifacts/rockwell-hmi-techfacts.json`](artifacts/rockwell-hmi-techfacts.json), `security_profiles.physical`, which `tf-generate` filled from the HBOM:

```json
"hardwareComponents": [
  {
    "name": "FactoryTalk View SE Server - Industrial PC",
    "version": "VersaView 5400",
    "specifications": {
      "processor": "Intel Xeon E-2278GE @ 3.3 GHz (8 cores)",
      "ram": "32 GB DDR4-2666 ECC",
      "storage_primary": "512 GB NVMe SSD (OS and applications)",
      "storage_secondary": "2 TB SATA SSD (Database and logs)"
    }
  }
]
```

IT can size the server from this entry without asking the vendor.

### Industrial protocols

From [`artifacts/rockwell-hmi-techfacts.json`](artifacts/rockwell-hmi-techfacts.json), `security_profiles.connectivity`:

```json
"industrial_protocols": [
  {
    "protocol": "EtherNet/IP",
    "role": "client",
    "security_enabled": false,
    "notes": "Implicit + explicit messaging. Max 256 connections. No CIP Safety support."
  },
  {
    "protocol": "OPC DA (Classic)",
    "role": "server",
    "security_enabled": false,
    "authentication_required": true,
    "notes": "Legacy protocol. DCOM required. Windows authentication. Deprecated - OPC UA preferred."
  }
]
```

From the OPC DA entry, a security reviewer learns that the server needs DCOM. For it, Rockwell opens TCP 135 (the RPC endpoint mapper) to 192.168.10.0/24 in the network rules.

### Logging

From [`artifacts/rockwell-hmi-techfacts.json`](artifacts/rockwell-hmi-techfacts.json), `security_profiles.observability`:

```json
"log_destinations": [
  {
    "destination_type": "remote_siem",
    "log_format": "json",
    "tamper_proof": false,
    "tls_required": true
  }
],
"log_retention_policy": "90 days"
```

The server sends JSON logs to a SIEM over TLS and keeps them for 90 days. None of its three log destinations is tamper-proof, which an auditor who needs write-once logs can see without asking.

## Moxa ThingsPro Gateway

### Industrial protocols

From [`artifacts/moxa-gateway-techfacts.json`](artifacts/moxa-gateway-techfacts.json), `security_profiles.connectivity`:

```json
"industrial_protocols": [
  {"protocol": "Modbus TCP", "role": "both", "security_enabled": false},
  {"protocol": "Modbus RTU", "role": "master", "security_enabled": false},
  {"protocol": "OPC UA", "role": "both", "security_enabled": true},
  {"protocol": "EtherNet/IP", "role": "client", "security_enabled": false},
  {"protocol": "BACnet/IP", "role": "client", "security_enabled": false},
  {"protocol": "DNP3", "role": "slave", "security_enabled": true},
  {"protocol": "MQTT (industrial)", "role": "both", "security_enabled": true}
]
```

The gateway speaks seven protocols, and three of them run with protocol security: OPC UA, DNP3 and MQTT. The DNP3 notes in the artifact name the outstation role and Secure Authentication v5.

### Wireless

From [`artifacts/moxa-gateway-techfacts.json`](artifacts/moxa-gateway-techfacts.json), `security_profiles.connectivity`:

```json
"wireless_capabilities": [
  {
    "technology": "cellular_4g_lte",
    "security_modes": ["lte_encryption"],
    "frequency_bands": ["700MHz-2600MHz"],
    "notes": "LTE Cat 4 cellular modem for WAN connectivity in remote/mobile deployments"
  },
  {
    "technology": "wifi_2.4ghz",
    "security_modes": ["wpa2_enterprise", "wpa3_personal"],
    "notes": "802.11n WiFi for local sensor connectivity and AP mode for field technician access"
  }
]
```

A security team at a site that bans radios sees both of them before purchase. Where radios are allowed, the team can check the Wi-Fi security modes against its policy.

### Physical and addressing

From [`artifacts/moxa-gateway-techfacts.json`](artifacts/moxa-gateway-techfacts.json), `security_profiles.physical`:

```json
"environmental_specs": {
  "operating_temp_min_celsius": -10.0,
  "operating_temp_max_celsius": 60.0
},
"power_requirements": [
  {
    "input_type": "dc_supply",
    "voltage_range": "12-48VDC",
    "max_power_watts": 12.0
  }
],
"has_tpm": true
```

From [`artifacts/moxa-gateway-techfacts.json`](artifacts/moxa-gateway-techfacts.json), `security_profiles.network_infrastructure`:

```json
"ip_assignment_method": "DHCP",
"dhcp_options": {
  "custom_options": {"12": "Hostname", "42": "NTP servers"}
}
```

The gateway has a TPM, runs from 12 to 48 VDC, and takes its address from DHCP with options 12 (host name) and 42 (NTP servers). Its artifact also sets `secure_boot_enabled` to true.

## Where the artifact answers common questions

| Question a buyer asks | Where the artifact answers it |
|-----------------------|-------------------------------|
| Which ports does the product open, and to whom? | `connectivity.network_requirements`: direction, port, protocol, remote endpoint and purpose of each rule |
| Which encryption does it use? | `security.tls_versions`, `security.encryption_capabilities` and, from the CBOM, `security.certificates` |
| What temperature range does it run in? | `physical.environmental_specs` |
| Does it support VLAN tagging? | `network_infrastructure.vlan_capable` |
| How does it update, and can an update be rolled back? | `lifecycle.update_mechanism` and `lifecycle.rollback_supported` |
| Which vulnerabilities affect it? | `observability.vulnerability_summary`, from the VEX |

## Network rules export

`tf-generate --export-network-rules rules.json` writes the network rules of the artifact's component to a separate JSON file: one firewall rule per network requirement, with direction, port, protocol, endpoint and purpose, and an outbound allowlist of `endpoint:port/protocol` entries. A network automation tool can read that file without the rest of the artifact. TechFacts does not write vendor firewall, DHCP or QoS configuration.

## Deviations

An artifact lists a deviation for each control that fails, needs manual review, raised an error, or the vendor disclosed. A control without a deviation passed. NON_COMPLIANT marks a failed control; UNVERIFIED marks one that a person still has to confirm.

| Control | What it checks | Siemens | Rockwell | Moxa |
|---------|----------------|---------|----------|------|
| TF-CORE-007 | Signed software update mechanism | UNVERIFIED | UNVERIFIED | no deviation |
| TF-CRYPTO-003 | No certificate expired or expiring within 90 days | no deviation | NON_COMPLIANT | NON_COMPLIANT |
| TF-CRYPTO-005 | Keys stored in hardware (HSM, TPM, secure enclave or KMS) | UNVERIFIED | UNVERIFIED | no deviation |
| TF-NET-008 | Encryption matches the data classification of each rule | NON_COMPLIANT | NON_COMPLIANT | NON_COMPLIANT |
| TF-VEX-002 | No unpatched vulnerability with CVSS 9.0 or higher | NON_COMPLIANT | NON_COMPLIANT | no deviation |
| TF-VEX-003 | No vulnerability under investigation for more than 90 days | NON_COMPLIANT | NON_COMPLIANT | no deviation |
| TF-VEX-004 | VEX document updated within 180 days | NON_COMPLIANT | NON_COMPLIANT | NON_COMPLIANT |

TF-NET-008 fails on each product because each has rules that carry internal data without encryption, such as the Siemens Modbus rule above. The VEX and certificate deviations come from dates in the example BOMs; [Why the examples show deviations](README.md#why-the-examples-show-deviations) explains them.

## IEC 62443 capability

`TF_IEC62443_SL_V1` scores the capability security level (SL-C) of each IEC 62443-4-2 foundational requirement from the artifact's fields. From `iec62443_sl_capability.per_fr` in each artifact:

| Foundational requirement | Siemens | Rockwell | Moxa |
|--------------------------|---------|----------|------|
| FR1 Identification and Authentication Control | 2 | 2 | 2 |
| FR2 Use Control | 1 | 1 | 1 |
| FR3 System Integrity | 2 | 1 | 2 |
| FR4 Data Confidentiality | 3 | 3 | 3 |
| FR5 Restricted Data Flow | 4 | 4 | 4 |
| FR6 Timely Response to Events | 3 | 3 | 3 |
| FR7 Resource Availability | 3 | 3 | 3 |
| Overall SL-C | 1 | 1 | 1 |

`limiting_factor` is FR2 for all three products. Each FR result below SL 4 names the gap to the next level: for FR2 it is role-based access control, and `rbac_supported` is false in all three artifacts. Rockwell's FR3 gap is secure boot, which its artifact reports as off.

The vendor states the answers behind these scores, and `meta.assurance_level` is SELF_ATTESTED in all three artifacts. An SL-C score is not an IEC 62443 certification.

## HTML labels

Each artifact renders to an HTML label that summarizes the product for procurement, NetOps and security readers:

- [labels/siemens-plc-label.html](labels/siemens-plc-label.html)
- [labels/rockwell-hmi-label.html](labels/rockwell-hmi-label.html)
- [labels/moxa-gateway-label.html](labels/moxa-gateway-label.html)

A throwaway demo key signed the artifacts. To check a signature:

```bash
tf-verify examples/artifacts/moxa-gateway-techfacts.json \
  --public-key vendor=examples/keys/demo-vendor-public.pem
```

## File Structure

```
examples/
├── templates/
│   ├── ot-siemens-s7-1500-plc-intent-only.md         (with a .json copy)
│   ├── ot-rockwell-factorytalk-hmi-intent-only.md    (with a .json copy)
│   └── ot-moxa-iot-gateway-intent-only.md            (with a .json copy)
├── bom/
│   ├── siemens-s7-1500-<type>.json                   (7 BOM files)
│   ├── rockwell-factorytalk-view-se-<type>.json      (7 BOM files)
│   └── moxa-thingspro-gateway-<type>.json            (7 BOM files)
├── artifacts/
│   ├── siemens-plc-techfacts.json
│   ├── rockwell-hmi-techfacts.json
│   └── moxa-gateway-techfacts.json
└── labels/
    ├── siemens-plc-label.html
    ├── rockwell-hmi-label.html
    └── moxa-gateway-label.html
```

## Generating Artifacts

### Step 1: Generate TechFacts Artifacts

Run these commands from the repository root. Each template lists its BOM files in its Lifecycle section, so `tf-generate` reads them without a `--bom-file` option. The commands write to `/tmp` and leave the signed artifacts in `examples/artifacts/` as they are.

```bash
# Siemens S7-1500 PLC
tf-generate \
  --input examples/templates/ot-siemens-s7-1500-plc-intent-only.md \
  --all-baselines --no-interactive --no-sign \
  --output /tmp/siemens-plc-techfacts.json \
  --export-label /tmp/siemens-plc-label.html

# Rockwell FactoryTalk HMI
tf-generate \
  --input examples/templates/ot-rockwell-factorytalk-hmi-intent-only.md \
  --all-baselines --no-interactive --no-sign \
  --output /tmp/rockwell-hmi-techfacts.json \
  --export-label /tmp/rockwell-hmi-label.html

# Moxa IoT Gateway
tf-generate \
  --input examples/templates/ot-moxa-iot-gateway-intent-only.md \
  --all-baselines --no-interactive --no-sign \
  --output /tmp/moxa-gateway-techfacts.json \
  --export-label /tmp/moxa-gateway-label.html
```

### Step 2: Open HTML Labels

```bash
# Preview in browser
open /tmp/siemens-plc-label.html
open /tmp/rockwell-hmi-label.html
open /tmp/moxa-gateway-label.html
```

The labels that ship with the repository are in `examples/labels/`.

## What vendors can take from these examples

- Give each inbound rule a source network. The three templates scope their inbound rules to subnets such as 192.168.10.0/24, and TF-NET-002 fails a management port open to any address.
- Classify the data each rule carries and encrypt to match. TF-NET-008 fails all three examples on rules that carry internal data without encryption.
- Keep the VEX current. TF-VEX-004 fails a VEX document older than 180 days.
- Record each gap you cannot fix under `## Disclosures` in the template, with a reason and a mitigation. The deviation stays NON_COMPLIANT and still counts against compliance, and it carries your reason and mitigation.

## Next Steps

1. Regenerate the shipped artifacts and labels: `./examples/regenerate_templates.sh` (see [Regenerate the examples](README.md#regenerate-the-examples))
2. Open the HTML labels in a browser.
3. Start your own template from [templates/minimal-template.md](templates/minimal-template.md) or with `tf-init --minimal` (see [Build your own](README.md#build-your-own)).

**License:** Documentation, including this walkthrough: Creative Commons Attribution 4.0 International (CC BY 4.0), see [LICENSE-DOCS](../LICENSE-DOCS). Code: Apache 2.0, see [LICENSE.txt](../LICENSE.txt) and [NOTICE](../NOTICE).

**Questions and corrections:** https://github.com/walmartlabs/techfacts/issues
