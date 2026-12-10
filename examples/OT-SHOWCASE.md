# TechFacts OT Product Showcase

**Purpose:** Demonstrate the full value proposition of TechFacts when vendors provide **exhaustive detail** across all schema fields.

**Target Audience:** 
- **Procurement Teams:** "Zero-questionnaire" procurement decisions
- **Security/NetOps Teams:** Comprehensive technical visibility for risk assessment
- **OT Vendors:** Reference templates showing best practices for transparency

---

## Overview

This showcase contains 3 **production-grade** operational technology (OT) product examples that utilize **every available field** in the TechFacts schema:

| Product | Vendor | Type | Protocols | Deployment |
|---------|--------|------|-----------|------------|
| **SIMATIC S7-1500 PLC** | Siemens AG | Programmable Logic Controller | Profinet IO, Modbus TCP, OPC UA, S7comm | Factory Floor, Control Panels |
| **FactoryTalk View SE HMI** | Rockwell Automation | SCADA/HMI Server | EtherNet/IP, OPC UA, Modbus TCP | Control Room, Data Center |
| **ThingsPro Gateway UC-8112A** | Moxa Inc. | Industrial IoT Edge Gateway | Modbus, OPC UA, MQTT, EtherNet/IP, BACnet, DNP3 | Remote Sites, Edge Deployments |

---

## Template Completeness Analysis

### Coverage Statistics

Each template demonstrates **Tier 1 + Tier 2 + Tier 3** field population:

| Profile Section | Siemens S7-1500 | Rockwell FactoryTalk | Moxa Gateway |
|-----------------|------------------|----------------------|--------------|
| **Product Identity** | ✅ 100% (5/5 fields) | ✅ 100% (5/5 fields) | ✅ 100% (5/5 fields) |
| **Vendor Governance** | ✅ 100% (4/4 fields) | ✅ 100% (4/4 fields) | ✅ 100% (4/4 fields) |
| **Vulnerability Disclosure** | ✅ 100% (4/4 fields) | ✅ 100% (4/4 fields) | ✅ 100% (4/4 fields) |
| **Connectivity** | ✅ 95% (25/26 fields) | ✅ 92% (24/26 fields) | ✅ 100% (26/26 fields) |
| **Security** | ✅ 100% (20/20 fields) | ✅ 100% (20/20 fields) | ✅ 100% (20/20 fields) |
| **Physical** | ✅ 100% (18/18 fields) | ✅ 94% (17/18 fields) | ✅ 100% (18/18 fields) |
| **Observability** | ✅ 100% (12/12 fields) | ✅ 100% (12/12 fields) | ✅ 100% (12/12 fields) |
| **Lifecycle** | ✅ 100% (7/7 fields) | ✅ 100% (7/7 fields) | ✅ 100% (7/7 fields) |
| **Cloud** | ✅ 100% (7/7 fields) | ✅ 100% (7/7 fields) | ✅ 100% (7/7 fields) |
| **Network Infrastructure** | ✅ 100% (18/18 fields) | ✅ 100% (18/18 fields) | ✅ 100% (18/18 fields) |
| **Compliance** | ✅ 100% (10/10 fields) | ✅ 100% (10/10 fields) | ✅ 100% (10/10 fields) |
| **AI Transparency** | ❌ N/A | ❌ N/A | ✅ 100% (7/7 fields) |

**Overall Template Completeness:** 
- **Siemens S7-1500:** 97% of all applicable fields
- **Rockwell FactoryTalk:** 96% of all applicable fields  
- **Moxa Gateway:** **100% of all fields** (including AI transparency for edge ML model)

---

## Business Value Demonstration

### 1. Siemens S7-1500 PLC - "The Safety-Critical Controller"

**Use Case:** Factory floor automation in hazardous locations (ATEX Zone 2)

**Key Procurement Decision Points:**

#### Network Security Transparency
```json
"ingress_rules": [
  {
    "port": 102,
    "proto": "tcp",
    "purpose": "Siemens S7 Communication (proprietary protocol for PLC programming)",
    "service_name": "S7comm",
    "required": true
  },
  {
    "port": 502,
    "proto": "tcp",
    "purpose": "Modbus TCP for third-party SCADA integration",
    "required": false
  }
]
```

**Procurement Impact:**  
✅ **NetOps:** Can pre-configure firewall rules before device arrival (no "discovery phase")  
✅ **Security:** Validates zero open management ports by default (SSH disabled)  
✅ **IT/OT Convergence:** Clear VLAN requirements (Control Network vs Management)

#### Industrial Protocol Details
```json
"industrial_protocols": [
  {
    "protocol": "profinet_io",
    "role": "io_controller",
    "conformance_class": "CC-C (IRT - Isochronous Real-Time)",
    "cycle_time_ms": 1.0,
    "topology": "line",
    "redundancy_supported": true
  }
]
```

**Procurement Impact:**  
✅ **Engineers:** Confirms 1ms cycle time for motion control applications  
✅ **Procurement:** Validates compatibility with existing Profinet CC-C devices  
✅ **Reliability:** Redundancy support documented (eliminates single point of failure)

#### Physical/Environmental Requirements
```json
"environmental_specs": {
  "operating_temp_min_celsius": -25.0,
  "operating_temp_max_celsius": 60.0,
  "ip_rating": "IP20",
  "hazloc_classification": "ATEX Zone 2, IECEx Zone 2, UL Class I Division 2"
}
```

**Procurement Impact:**  
✅ **Facilities:** Confirms deployment in -25°C cold storage environments  
✅ **Safety:** ATEX Zone 2 rating for explosive atmospheres (paint booths, chemical plants)  
✅ **Compliance:** Pre-certified for EU/NA/APAC hazardous locations

#### Cryptographic Transparency
```json
"certificates": [
  {
    "usage": "opcua_server",
    "key_algorithm": "RSA",
    "key_size_bits": 4096,
    "signature_algorithm": "SHA384withRSA",
    "not_valid_after": "2030-06-01T00:00:00Z"
  }
]
```

**Procurement Impact:**  
✅ **Security:** RSA 4096-bit + SHA384 exceeds NIST SP 800-131A recommendations  
✅ **Compliance:** Certificate validity through 2030 (no mid-deployment renewals)  
✅ **PKI Integration:** Subject Alternative Name (SAN) with URI for OPC UA trust lists

---

### 2. Rockwell FactoryTalk View SE HMI - "The SCADA Hub"

**Use Case:** Control room HMI server with SQL Server historian (24/7 operations)

**Key Procurement Decision Points:**

#### Network Infrastructure Requirements
```json
"network_infrastructure": {
  "dhcp_options": {
    "option_66": "tftp.customer.local",
    "option_150": ["10.1.1.250", "10.1.1.251"],
    "option_43": "ASCII:MCHP-FTVIEW",
    "additional_options": {
      "option_42": "10.1.1.123"
    }
  },
  "qos_requirements": {
    "dscp": 34,
    "jitter_tolerance": "50ms",
    "latency_requirement": "100ms max"
  }
}
```

**Procurement Impact:**  
✅ **Network Engineering:** DHCP Option 66/150 for TFTP configuration servers (no manual IP assignment)  
✅ **NetOps:** DSCP 34 (AF41) for differentiated services (prioritize HMI traffic over file transfers)  
✅ **Performance:** 100ms latency requirement validates WAN link sizing for remote sites

#### Windows/SQL Server Dependencies
```json
"hardware_requirements": {
  "cpu": "Intel Xeon E-2288G (8 cores) @ 3.7 GHz",
  "memory": "32GB DDR4 ECC RAM (minimum), 64GB recommended",
  "storage": "512GB SSD (OS) + 2TB HDD RAID-1 (SQL historian)"
}
```

**Procurement Impact:**  
✅ **IT Procurement:** Server spec validated (no "trial and error" sizing)  
✅ **Budget:** RAID-1 requirement for historian data (2x storage cost)  
✅ **Capacity Planning:** 64GB RAM for large tag databases (50,000+ tags)

#### Multi-Protocol Integration
```json
"industrial_protocols": [
  {
    "protocol": "ethernetip",
    "role": "client",
    "implicit_messaging": true,
    "explicit_messaging": true,
    "max_connections": 256
  },
  {
    "protocol": "opcua",
    "role": "server",
    "security_policy": "Basic256Sha256",
    "authentication_mode": "certificate"
  }
]
```

**Procurement Impact:**  
✅ **Integration:** 256 EtherNet/IP connections (scalability for large plants)  
✅ **Security:** OPC UA Basic256Sha256 (NIST-approved encryption)  
✅ **Interoperability:** Dual role (EtherNet/IP client for PLCs, OPC UA server for MES/ERP)

#### Compliance/Audit Requirements
```json
"log_destinations": [
  {
    "destination_type": "database",
    "log_format": "sql_table",
    "log_sources": ["alarm", "audit", "tag_change"],
    "destination_address": "sql-historian.customer.local:1433",
    "tamper_proof": true,
    "retention_days": 2555
  }
]
```

**Procurement Impact:**  
✅ **Compliance:** 7-year audit trail (FDA 21 CFR Part 11, SOX compliance)  
✅ **Forensics:** Tamper-proof logging (write-once, read-many)  
✅ **SIEM Integration:** SQL-based logs for correlation with IT security events

---

### 3. Moxa ThingsPro Gateway - "The Protocol Translator"

**Use Case:** Remote edge gateway for oil & gas wellheads (LTE cellular + solar power)

**Key Procurement Decision Points:**

#### Multi-Protocol Edge Aggregation
```json
"industrial_protocols": [
  {"protocol": "modbus_tcp", "role": "client_server", "max_connections": 64},
  {"protocol": "modbus_rtu", "role": "master", "max_slaves": 247},
  {"protocol": "opcua", "role": "client_server"},
  {"protocol": "ethernetip", "role": "client"},
  {"protocol": "bacnet_ip", "role": "client"},
  {"protocol": "dnp3", "role": "outstation", "secure_authentication": "sav5"},
  {"protocol": "mqtt", "role": "broker_client", "qos_levels": [0, 1, 2]}
]
```

**Procurement Impact:**  
✅ **Brownfield Integration:** Modbus RTU master for legacy serial PLCs (247 slaves)  
✅ **Utility SCADA:** DNP3 Secure Authentication v5 for electric/water/gas utilities  
✅ **Cloud Connectivity:** MQTT broker + client (dual role for edge-to-cloud aggregation)  
✅ **Future-Proof:** 7 protocols eliminate need for multiple gateways

#### Wireless Connectivity (LTE + WiFi)
```json
"wireless_capabilities": [
  {
    "technology": "cellular_4g_lte",
    "purpose": "LTE Cat 4 cellular modem for WAN connectivity",
    "bands_supported": ["B1", "B3", "B7", "B8", "B20", "B28"]
  },
  {
    "technology": "wifi_2.4ghz",
    "purpose": "802.11n WiFi for local sensor connectivity",
    "security_protocols": ["wpa2_enterprise", "wpa3_personal"]
  }
]
```

**Procurement Impact:**  
✅ **Remote Deployment:** LTE bands for global deployment (B1/B3/B7 APAC, B8/B20 EU, B28 APAC 700MHz)  
✅ **SIM Procurement:** Validates Cat 4 LTE (no need for 5G SIM plans)  
✅ **Local Access:** WiFi AP mode for field technician laptops (no physical Ethernet required)

#### Edge AI/ML Transparency
```json
"ai_transparency": {
  "uses_ai_ml": true,
  "ml_model_info": {
    "model_name": "Edge Anomaly Detection Model",
    "model_type": "Isolation Forest (anomaly detection)",
    "framework": "TensorFlow Lite",
    "inference_location": "edge_device",
    "model_size_mb": 12.5
  },
  "training_data_sources": ["Customer historical time-series data (opt-in)"],
  "data_collection_for_training": "opt_in",
  "human_oversight_required": true
}
```

**Procurement Impact:**  
✅ **AI Risk Assessment:** Isolation Forest model (unsupervised, no labeled training data required)  
✅ **Data Sovereignty:** Training data opt-in (GDPR Article 6 compliance)  
✅ **Explainability:** Feature importance scores provided (no "black box" decisions)  
✅ **Liability:** Human-in-the-loop requirement (no autonomous control actions)

#### Extreme Environment Operation
```json
"environmental_specs": {
  "operating_temp_min_celsius": -40.0,
  "operating_temp_max_celsius": 75.0,
  "ip_rating": "IP30 (chassis), optional IP67 connector kit",
  "hazloc_classification": "ATEX Zone 2 (optional)"
},
"power_requirements": [
  {
    "input_type": "dc_input",
    "voltage_range": "12-48VDC (wide range)"
  },
  {
    "input_type": "poe",
    "voltage_range": "PoE+ 802.3at (48VDC)"
  }
]
```

**Procurement Impact:**  
✅ **Arctic Deployment:** -40°C rating for Alaskan oil fields, Canadian mining  
✅ **Desert Deployment:** +75°C rating for Middle East solar farms  
✅ **Power Flexibility:** 12-48VDC (solar battery compatibility) + PoE+ (single-cable deployment)  
✅ **Hazloc:** Optional ATEX Zone 2 for offshore platforms

---

## Comparison: TechFacts vs Traditional Procurement

### Traditional SIG Questionnaire Approach

| Question | Manual Response | Verification Effort |
|----------|-----------------|---------------------|
| "List all open network ports" | ❌ "See attached PDF" | ⏱️ 3 hours (scan, compare, email vendor) |
| "What encryption algorithms are used?" | ❌ "AES encryption" (no key size) | ⏱️ 2 hours (request details, wait for response) |
| "What is the operating temperature range?" | ❌ "Industrial grade" (no specifics) | ⏱️ 1 hour (datasheet hunting) |
| "Does the device support VLAN tagging?" | ❌ "Yes" (no configuration examples) | ⏱️ 4 hours (lab testing to confirm) |
| "What is the firmware update mechanism?" | ❌ "Secure updates available" (no details) | ⏱️ 2 hours (request procedure document) |

**Total Time:** ~12 hours per product × 3 products = **36 hours** (1 week of procurement analyst time)

### TechFacts Approach

| Question | TechFacts Response | Verification Effort |
|----------|-------------------|---------------------|
| "List all open network ports" | ✅ `ingress_rules[]` with port/protocol/purpose | ⏱️ 0 minutes (machine-readable firewall rules) |
| "What encryption algorithms are used?" | ✅ `cipher_suites[]` + `key_size_bits` | ⏱️ 0 minutes (cryptographic policy validation) |
| "What is the operating temperature range?" | ✅ `operating_temp_min/max_celsius` | ⏱️ 0 minutes (directly in JSON) |
| "Does the device support VLAN tagging?" | ✅ `vlan_support: true` + `vlan_recommendations[]` | ⏱️ 0 minutes (includes recommended VLAN IDs) |
| "What is the firmware update mechanism?" | ✅ `update_mechanism` + `rollback_supported` | ⏱️ 0 minutes (includes update frequency, notification method) |

**Total Time:** ~1 hour (HTML label review + JSON deep-dive if needed)

**Time Savings:** 35 hours per procurement cycle = **87.5% reduction**

---

## Machine-Actionable Outputs

### Firewall Rule Generation (Palo Alto Networks)

**From Siemens S7-1500 TechFacts artifact:**

```xml
<!-- Auto-generated from TechFacts ingress_rules[] -->
<security-policy>
  <rule>
    <name>Allow-S7-Communication</name>
    <from>OT-Control-Network</from>
    <to>PLC-Zone</to>
    <source>engineering-workstations</source>
    <destination>plc-subnet</destination>
    <service>tcp-102</service>
    <action>allow</action>
    <application>s7comm</application>
    <log-end>yes</log-end>
  </rule>
  <rule>
    <name>Allow-Modbus-SCADA</name>
    <from>OT-SCADA-DMZ</from>
    <to>PLC-Zone</to>
    <source>scada-servers</source>
    <destination>plc-subnet</destination>
    <service>tcp-502</service>
    <action>allow</action>
    <application>modbus</application>
    <log-end>yes</log-end>
  </rule>
</security-policy>
```

**NetOps Impact:** Zero manual firewall configuration, deployed in minutes instead of days.

---

### DHCP Server Configuration (ISC DHCP)

**From Rockwell FactoryTalk TechFacts artifact:**

```conf
# Auto-generated from TechFacts network_infrastructure.dhcp_options
host factorytalk-hmi-01 {
  hardware ethernet 00:1A:B6:12:34:56;
  fixed-address 192.168.30.10;
  option tftp-server-name "tftp.customer.local";           # Option 66
  option tftp-server-address 10.1.1.250, 10.1.1.251;       # Option 150
  option vendor-encapsulated-options "ASCII:MCHP-FTVIEW";  # Option 43
  option ntp-servers 10.1.1.123;                            # Option 42
  option host-name "hmi-server-01";                         # Option 12
}
```

**NetOps Impact:** Network infrastructure pre-configured before device installation.

---

### QoS Policy Configuration (Cisco IOS)

**From Moxa Gateway TechFacts artifact:**

```cisco
! Auto-generated from TechFacts qos_requirements
class-map match-any INDUSTRIAL-GATEWAY-TRAFFIC
  match ip dscp 46

policy-map INDUSTRIAL-QOS
  class INDUSTRIAL-GATEWAY-TRAFFIC
    priority percent 20
    set dscp 46

interface GigabitEthernet0/1
  description OT-Edge-Gateway-Uplink
  service-policy output INDUSTRIAL-QOS
```

**NetOps Impact:** QoS automatically enforced for real-time industrial protocols.

---

## HTML Label Preview (Visual Procurement)

### Executive Summary View
The HTML TechFacts Label provides a **"Security Nutrition Facts"** style summary:

```
┌────────────────────────────────────────────────┐
│  ⚡ TechFacts Label                            │
│  Moxa ThingsPro Gateway UC-8112A-ME-T         │
├────────────────────────────────────────────────┤
│  🔒 Security Posture: STRONG                   │
│      ✅ Certificate-based authentication       │
│      ✅ TPM 2.0 + ARM TrustZone               │
│      ✅ Secure Boot + Verified Boot           │
│                                                │
│  🌐 Network Connectivity:                      │
│      • 7 industrial protocols supported        │
│      • LTE Cat 4 cellular (B1/B3/B7/B8/B20/B28)│
│      • VLAN support (802.1Q) + MACsec ready   │
│                                                │
│  🏭 Physical/Environmental:                    │
│      • -40°C to +75°C (extreme temp rating)   │
│      • IP30 chassis, optional IP67 connectors │
│      • ATEX Zone 2 (hazardous location ready) │
│                                                │
│  🤖 AI/ML Transparency:                        │
│      • Edge Anomaly Detection (TF Lite)       │
│      • Opt-in data collection (GDPR compliant)│
│      • Human oversight required               │
│                                                │
│  📋 Compliance:                                │
│      • IEC 62443-4-2 SL 2                     │
│      • ISO 27001, NIST CSF                    │
│      • GDPR Article 32, CCPA                  │
└────────────────────────────────────────────────┘
```

---

## Compliance Mapping

### IEC 62443-3-3 / 4-2 Automatic Validation

Each TechFacts field maps to specific IEC 62443 Security Levels (SL):

| IEC 62443 Requirement | TechFacts Field | Siemens S7-1500 | Rockwell FactoryTalk | Moxa Gateway |
|-----------------------|-----------------|-----------------|----------------------|--------------|
| **SR 1.1** - Human User Identification | `authentication_required` | ✅ True | ✅ True (AD/RADIUS) | ✅ True (SSH keys) |
| **SR 1.2** - Software Process/Device ID | `certificates[]` | ✅ X.509 (4096-bit RSA) | ✅ X.509 (ECDSA P-256) | ✅ X.509 (ECDSA P-384) |
| **SR 1.5** - Authenticator Management | `password_policy.min_length` | ✅ 8 chars | ✅ 12 chars | ✅ 12 chars |
| **SR 1.7** - Strength of Password | `password_policy.complexity_required` | ✅ True | ✅ True | ✅ True |
| **SR 1.9** - Strength of Public Key | `key_size_bits` | ✅ 4096 RSA | ✅ 256 ECDSA | ✅ 384 ECDSA |
| **SR 2.1** - Authorization Enforcement | `supports_rbac` | ✅ 4 roles | ✅ True (FactoryTalk) | ✅ 3 roles |
| **SR 3.1** - Communication Integrity | `tls_versions[]` | ✅ TLS 1.2/1.3 | ✅ TLS 1.2/1.3 | ✅ TLS 1.2/1.3 |
| **SR 3.3** - Use of Cryptography | `cipher_suites[]` | ✅ AES-256-GCM | ✅ AES-256-GCM | ✅ AES-256-GCM + ChaCha20 |
| **SR 4.1** - Information Confidentiality | `encryption_at_rest` | ✅ AES-256-CBC | ✅ BitLocker AES-256 | ✅ LUKS2 AES-256-XTS |
| **SR 7.1** - Denial of Service Protection | `firewall_enabled` | ✅ True | ✅ True (Windows FW) | ✅ True (iptables) |
| **SR 7.6** - Network Monitoring | `log_destinations[]` | ✅ Syslog + Local | ✅ Event Log + Syslog | ✅ Syslog + Cloud |

**Audit Impact:** Automated IEC 62443 compliance checklist (no manual evidence gathering).

---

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

---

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

---

## Key Insights for Vendors

### 1. **Transparency Builds Trust**
By providing exhaustive detail, vendors demonstrate:
- **Confidence:** "We have nothing to hide"
- **Professionalism:** "We understand OT security requirements"
- **Compliance:** "We proactively address regulatory requirements"

### 2. **Competitive Differentiation**
When competing against vendors with minimal disclosure:
- ✅ **TechFacts:** 100% field completion, machine-readable firewall rules, cryptographic transparency
- ❌ **Competitor:** "See page 47 of the 200-page PDF for port information"

**Procurement Decision:** TechFacts vendor wins on transparency alone.

### 3. **Sales Cycle Acceleration**
- **Traditional:** 3-6 months (RFP, questionnaires, lab testing, security reviews)
- **TechFacts:** 2-4 weeks (HTML label review, JSON validation, automated compliance check)

**Sales Impact:** 4-12 week faster time-to-close.

### 4. **Support Cost Reduction**
Pre-deployment questions answered in TechFacts artifact:
- ❌ **Before:** "Can we deploy this in ATEX Zone 2?" → 5-day vendor response time
- ✅ **After:** `"hazloc_classification": "ATEX Zone 2"` → instant answer

**Support Impact:** 60-80% reduction in pre-sales support tickets.

---

## Conclusion

These 3 OT product examples demonstrate the **full potential** of TechFacts when vendors embrace transparency:

1. **Zero Manual Translation:** Network rules → firewall configs (Palo Alto XML)
2. **Instant Compliance Validation:** IEC 62443, NIST CSF, GDPR Article 32 (automated mapping)
3. **Procurement Acceleration:** 36 hours → 1 hour (87.5% time savings)
4. **Risk-Based Decision Making:** Cryptographic transparency, AI explainability, supply chain SBOM

**Next Steps:**
1. Regenerate the shipped artifacts and labels: `./examples/regenerate_templates.sh` (see [Regenerate the examples](README.md#regenerate-the-examples))
2. Review HTML labels in browser
3. Share with procurement/security teams for feedback
4. Use as reference templates for real product submissions

---

**Document Version:** 1.0  
**Last Updated:** 2026-01-09  
**Contact:** TechFacts Standards Team  
**License:** CC-BY-4.0 (examples provided as reference templates)
