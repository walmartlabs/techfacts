# TechFacts Multi-BOM Suite

This directory contains comprehensive Bill of Materials (BOM) files for three representative OT/IIoT products, demonstrating TechFacts' ability to aggregate security insights from multiple BOM types.

## BOM Types (CycloneDX 1.6 + CSAF VEX)

### SBOM (Software Bill of Materials)
- **Format:** CycloneDX 1.6
- **Content:** Software components, libraries, firmware, OS packages
- **Purpose:** Track software dependencies and license compliance
- **Regulatory:** Required by EO 14028, NIS2, Cyber Resilience Act

### CBOM (Cryptography Bill of Materials)
- **Format:** CycloneDX 1.6
- **Content:** Certificates, keys, algorithms, crypto protocols
- **Purpose:** Assess cryptographic agility and post-quantum readiness
- **Example Components:**
  - TLS certificates (RSA, ECDSA)
  - Encryption algorithms (AES-256-GCM, ChaCha20-Poly1305)
  - Key storage (TPM, HSM, secure elements)
  - Certificate chains (CA hierarchy)

### HBOM (Hardware Bill of Materials)
- **Format:** CycloneDX 1.6
- **Content:** Physical components (CPUs, memory, sensors, network controllers)
- **Purpose:** Supply chain provenance, hardware security validation
- **Example Components:**
  - CPUs (ARM Cortex-A9, Intel Atom)
  - Network controllers (PROFINET ASIC, Intel i210)
  - Security modules (TPM 2.0, secure elements)
  - Sensors (temperature, voltage, tamper detection)

### MBOM (Manufacturing Bill of Materials)
- **Format:** CycloneDX 1.6
- **Content:** PCB assemblies, component sourcing, manufacturing processes
- **Purpose:** Supply chain transparency, counterfeit detection
- **Example Components:**
  - PCB assemblies (6-layer main board, I/O boards)
  - Component suppliers (Wurth Elektronik, Infineon, STMicroelectronics)
  - Manufacturing processes (SMT assembly, conformal coating, environmental qualification)

### OBOM (Operations Bill of Materials)
- **Format:** CycloneDX 1.6
- **Content:** Operational configuration, IP addresses, firewall rules, service configs
- **Purpose:** Network transparency, compliance verification
- **Example Components:**
  - Network configuration (IP addresses, VLANs, gateway)
  - Service configurations (scan cycles, watchdog timers, protocols)
  - Security settings (firewall rules, TLS certificates, user accounts)
  - PLC logic references (ladder logic programs, data blocks)

### SaaSBOM (Software-as-a-Service Bill of Materials)
- **Format:** CycloneDX 1.6
- **Content:** Cloud services, APIs, external dependencies
- **Purpose:** Cloud dependency transparency, data residency tracking
- **Example Components:**
  - Industrial IoT platforms (MindSphere, FactoryTalk Hub, ThingsPro Cloud)
  - Cloud platforms (AWS IoT Core, Azure IoT Hub)
  - External services (NTP, firmware update servers, license servers)

### VEX (Vulnerability Exploitability eXchange)
- **Format:** CSAF 2.0
- **Content:** CVE vulnerabilities, CVSS scores, remediation status
- **Purpose:** Vulnerability management, risk assessment
- **Example Data:**
  - CVE IDs (CVE-2023-46284, CVE-2023-2071)
  - CVSS scores (Base, temporal, environmental)
  - Vendor advisories (Siemens ProductCERT, Rockwell PSIRT, Moxa PSIRT)
  - Remediation status (Fixed, workaround available, under investigation)

## Products

### Siemens S7-1500 PLC (7 BOMs, ~51KB)
- **Technology:** ARM Cortex-A9, VxWorks RTOS, PROFINET, IEC 62443
- **Crypto:** IEC 62443-3-3 certificates, AES-256-GCM, RSA-4096, TPM 2.0
- **Hardware:** PROFINET ASIC, secure element, industrial sensors (-40°C to 70°C)
- **Manufacturing:** Conformal coating, wide-temp components, NIST-traceable calibration
- **Operations:** 1ms scan cycle, PROFINET device name, ladder logic references
- **Cloud:** Siemens MindSphere, AWS IoT Core, Industrial Edge
- **Vulnerabilities:** CVE-2023-46284 (PROFINET DoS), CVE-2023-46679 (XSS)

### Rockwell FactoryTalk View SE HMI (7 BOMs, ~52KB)
- **Technology:** Intel Atom, Windows 10 IoT, FactoryTalk, Allen-Bradley PLCs
- **Crypto:** Windows CNG, RSA-2048, AES-256-CBC, ActiveX code signing
- **Hardware:** Intel Atom E3845, 15" industrial touchscreen, Allen-Bradley connectors
- **Manufacturing:** Industrial motherboard (Advantech), display integration, Windows install
- **Operations:** Tag database (1000 tags), alarm config, RSLogix runtime, 3 PLC connections
- **Cloud:** FactoryTalk Hub, Azure IoT Hub, PTC ThingWorx, Remote Access VPN
- **Vulnerabilities:** CVE-2023-2071 (auth bypass), CVE-2023-29464 (RSLinx RCE)

### Moxa ThingsPro Gateway (7 BOMs, ~49KB)
- **Technology:** ARM Cortex-A7, Embedded Linux, LTE modem, Modbus gateway
- **Crypto:** OpenSSL 1.1.1, ECDSA P-256, AES-256-GCM, cellular authentication
- **Hardware:** Quectel EC25 LTE modem, WiFi/Bluetooth, RS-232/RS-485, isolated I/O
- **Manufacturing:** Cellular module integration, RF testing (LTE/WiFi/BT), environmental qual
- **Operations:** Modbus TCP gateway, MQTT broker, OpenVPN tunnels, iptables rules
- **Cloud:** ThingsPro Cloud, AWS IoT Core, Azure IoT Hub, S3 firmware updates
- **Vulnerabilities:** CVE-2023-5137 (command injection), CVE-2023-33228 (firmware vuln)

## File Naming Convention

```
{vendor}-{product}-{bom-type}.json
```

Examples:
- `siemens-s7-1500-sbom.json` - Software BOM
- `siemens-s7-1500-cbom.json` - Cryptography BOM
- `rockwell-factorytalk-view-se-hbom.json` - Hardware BOM
- `moxa-thingspro-gateway-vex.json` - Vulnerability data

## Usage in TechFacts Templates

Templates reference multiple BOM files in the `lifecycle` section:

```json
{
  "lifecycle": {
    "sbom_ref": "./bom/siemens-s7-1500-sbom.json",
    "sbom_format": "cyclonedx",
    "cbom_ref": "./bom/siemens-s7-1500-cbom.json",
    "hbom_ref": "./bom/siemens-s7-1500-hbom.json",
    "mbom_ref": "./bom/siemens-s7-1500-mbom.json",
    "obom_ref": "./bom/siemens-s7-1500-obom.json",
    "saasbom_ref": "./bom/siemens-s7-1500-saasbom.json",
    "vex_ref": "./bom/siemens-s7-1500-vex.json"
  }
}
```

## Generating TechFacts Artifacts with Multi-BOM Input

```bash
# Generate artifact with all BOM types
cd examples
tf-generate \
  --template templates/ot-siemens-s7-1500-plc-exhaustive.json \
  --output artifacts/siemens-s7-1500-techfacts.json \
  --export-label labels/siemens-s7-1500-label.html

# The CLI automatically resolves BOM references and aggregates data:
# - Hardware components from HBOM
# - Cryptographic algorithms from CBOM
# - Operational configs from OBOM
# - Vulnerabilities from VEX
# - Cloud dependencies from SaaSBOM
# - Manufacturing provenance from MBOM
```

## Validation

All BOM files are validated against:
- **CycloneDX 1.6 JSON Schema** (for SBOM, CBOM, HBOM, MBOM, OBOM, SaaSBOM)
- **CSAF 2.0 JSON Schema** (for VEX)
- **Product-specific accuracy** (components match real hardware/software)
- **Realistic vulnerability data** (actual CVEs with vendor advisories)

## Benefits of Multi-BOM Approach

### For Vendors
- **Single artifact generation:** One `tf-generate` command aggregates all BOMs
- **Comprehensive security story:** Hardware + software + crypto + operations transparency
- **Supply chain provenance:** Manufacturing details satisfy NIS2 Article 21

### For Buyers
- **Holistic risk assessment:** Evaluate hardware security, crypto agility, operational posture
- **Automated validation:** Scripts can parse CycloneDX/CSAF without custom parsers
- **Vulnerability correlation:** Match CVEs to specific hardware/software components

### For Regulators
- **Standards compliance:** CycloneDX 1.6 (NTIA minimum elements), CSAF 2.0 (CISA VEX)
- **Audit trail:** Manufacturing BOM shows component sourcing and assembly process
- **Transparency:** Operations BOM reveals actual network behavior vs marketing claims

## Related Standards

- **NTIA SBOM Minimum Elements:** Name, version, supplier, dependencies, timestamps
- **CycloneDX 1.6:** Component metadata, external references, evidence, crypto assets
- **CSAF 2.0:** Vulnerability data exchange with product tree and remediation
- **IEC 62443-4-2:** Industrial security requirements (referenced in Siemens crypto)
- **EO 14028:** US federal SBOM requirement
- **NIS2 Article 21:** EU supply chain security measures

## File Sizes

```
Total BOM suite per product: ~50KB (7 files)
Individual BOM sizes:
- SBOM: 4-7KB (software components)
- CBOM: 3-4KB (crypto assets)
- HBOM: 5-6KB (hardware components)
- MBOM: 5-7KB (manufacturing data)
- OBOM: 5-10KB (operational configs - largest due to detailed settings)
- SaaSBOM: 3-4KB (cloud services)
- VEX: 9-12KB (vulnerability data - largest due to CSAF structure)
```

## Future Enhancements

- **TBOM (Test BOM):** Test results, compliance certifications, penetration test reports
- **EBOM (Energy BOM):** Power consumption, energy efficiency, carbon footprint
- **AIBOM (AI BOM):** ML models, training data provenance, bias testing
- **SBOM Delta:** Differential updates between firmware versions
- **BOM Aggregation API:** REST endpoint for real-time BOM queries

---

**Generated:** 2025-01-XX  
**TechFacts Version:** 1.1.0  
**CycloneDX Spec:** 1.6  
**CSAF Spec:** 2.0
