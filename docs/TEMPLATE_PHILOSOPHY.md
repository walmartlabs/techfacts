# TechFacts Template Philosophy: Intent vs. Inventory

**Status:** Production Standard

> **Note:** Markdown (`.md`) is the default vendor template format. The JSON
> examples in this document illustrate the *internal data structure* for
> architectural comparison. Vendors create templates using the Markdown format
> described in [techfacts-template.md](../techfacts-template.md). JSON templates are supported for backward
> compatibility via `tf-convert`.

---

## Core Principle: Separation of Intent and Inventory

```
TechFacts Artifact = Human-Declared Intent + Machine-Discovered Facts (BOMs)
```

This document sets out the design rule that **BOMs hold the technical inventory** that tools can extract, and templates hold only data that cannot be extracted from BOMs.

---

## Background: Why This Matters

Several template fields describe data that a BOM already carries:
- Certificates (also in CBOM)
- Hardware components (also in HBOM)
- Vulnerabilities (also in VEX)
- Cloud services (also in SaaSBOM)
- Suppliers (also in MBOM)

**Result when a vendor lists them in both places:** two copies that drift apart. A template copy goes stale as soon as a certificate renews or a component changes, and the template value overrides the BOM value in the artifact (see [Precedence](#precedence-template-over-bom)).

---

## Template Philosophy

### What Templates SHOULD Contain (Intent & Governance)

✅ **Behavioral Intent:**
- `network_requirements`: Expected network connectivity (ports, protocols, endpoints, purpose)
- `industrial_protocols`: OT/ICS protocol configuration (PROFINET, Modbus, S7comm, OPC UA)

✅ **Governance & Policy:**
- `product_identity`: Vendor, product name, version, CPE
- `vendor_governance`: Certifications (IEC 62443, ISO 27001), SDLC attestation
- `compliance`: Security contact, disclosure policy URL, PGP key, standards, patch SLAs

✅ **Configuration Intent:**
- `authentication_methods`: Supported auth mechanisms (password, x509, LDAP)
- `password_policy`: Min length, complexity, expiration
- `management_interfaces`: Web UI, CLI, SNMP (enabled by default?)
- `time_sync_config`: Protocol (NTP/PTP), required for operation
- `network_infrastructure`: IP assignment (DHCP/static), NAT compatibility

✅ **Deviations & Justifications:**
- Why the device deviates from baseline controls
- Compensating controls or mitigations

### What Templates SHOULD NOT Contain (Inventory)

❌ **Machine-Discoverable Facts (come from BOMs):**
- `certificates` → CBOM
- `hardware_components` → HBOM
- `vulnerability_summary.detailed_vulnerabilities` → VEX
- `cloud_services_used` → SaaSBOM
- `suppliers` → MBOM
- `software_components` → SBOM

**Rationale:** These fields change frequently (new vulnerabilities, cert renewals, component revisions). Templates are for **design intent**, BOMs are for **current state**.

---

## Template Comparison

### ❌ Exhaustive Template Approach
```json
{
  "security_profiles": {
    "security": {
      "certificates": [
        {
          "usage": "web_server",
          "subject_name": "CN=S7-1500-PLC.customer.local",
          "issuer": "CN=Customer Internal CA",
          "key_algorithm": "RSA",
          "key_size_bits": 2048,
          ...
        }
      ]
    },
    "physical": {
      "hardware_components": [
        {
          "name": "CPU 1515-2 PN",
          "part_number": "6ES7515-2AM02-0AB0",
          ...
        }
      ]
    }
  }
}
```
**Problems:**
- Duplicates CBOM and HBOM content
- Requires manual updates when certs or hardware change
- The template copy overrides the BOM copy, so a stale template hides current BOM data

### ✅ Intent-Only Template
```json
{
  "product_identity": {
    "vendor": "Siemens AG",
    "product_name": "SIMATIC S7-1500 PLC",
    "version": "V2.9.4"
  },
  "vendor_governance": {
    "certifications": ["IEC 62443-4-2", "ISO 27001:2022"]
  },
  "security_profiles": {
    "connectivity": {
      "network_requirements": [
        {
          "direction": "inbound",
          "port_range": "102",
          "protocol": "TCP",
          "purpose": "Siemens S7 Communication for PLC programming"
        }
      ]
    },
    "lifecycle": {
      "bom_references": {
        "cbom": "./bom/siemens-s7-1500-cbom.json",
        "hbom": "./bom/siemens-s7-1500-hbom.json",
        "vex": "./bom/siemens-s7-1500-vex.json"
      }
    }
  }
}
```
**Benefits:**
- No redundant data (BOMs are referenced, not duplicated)
- BOMs supply the inventory
- The template changes only when design intent changes

---

## Precedence: Template Over BOM

`tf-generate` builds each security profile from BOM data first, then applies the template. When both set the same field, the template value wins. The profile factory (`src/techfacts/cli/profile_factory.py`) does this per field for the connectivity, security, physical, cloud and compliance profiles.

**Consequence:** a `certificates` list in the template replaces the certificates read from the CBOM. If you want the BOM data in the artifact, leave the field out of the template. If the BOM is wrong, fix the BOM.

---

## Content Guidelines

**Keep intent:**
```json
{
  "security_profiles": {
    "security": {
      "tls_versions": ["TLSv1.2", "TLSv1.3"]  // ✅ Keep this (intent)
    },
    "lifecycle": {
      "bom_references": {"cbom": "./bom/product-cbom.json"}  // ✅ Reference BOMs
    }
  }
}
```

**Leave out inventory:**
- `certificates` → CBOM
- `hardware_components` → HBOM
- `cloud_services_used` → SaaSBOM

`tf-validate-template` does not flag inventory fields in a template. Review your template against the list above.

---

## Field-by-Field Mapping

| Template Field | Source | Action | Rationale |
|---|---|---|---|
| **product_identity** | Template | ✅ KEEP | Vendor declares product name/version |
| **vendor_governance** | Template | ✅ KEEP | Vendor declares certifications |
| **network_requirements** | Template | ✅ KEEP | Vendor declares expected network behavior |
| **industrial_protocols** | Template | ✅ KEEP | Vendor declares protocol configuration |
| **authentication_methods** | Template | ✅ KEEP | Vendor declares supported auth |
| **password_policy** | Template | ✅ KEEP | Vendor declares policy enforcement |
| **time_sync_config** | Template | ✅ KEEP | Vendor declares time sync requirements |
| **certificates** | CBOM | ❌ LEAVE OUT | A CBOM lists them |
| **hardware_components** | HBOM | ❌ LEAVE OUT | An HBOM lists them |
| **vulnerability_summary** | VEX | ❌ LEAVE OUT | A VEX document lists them |
| **cloud_services_used** | SaaSBOM | ❌ LEAVE OUT | A SaaSBOM lists them |
| **suppliers** | MBOM | ❌ LEAVE OUT | An MBOM lists them |
| **software_components** | SBOM | ❌ LEAVE OUT | An SBOM lists them |

---

## Benefits

### For Vendors
1. **Smaller templates**: the example intent-only templates run 207 to 229 lines
2. **Less maintenance**: the template changes only when design intent changes
3. **No duplication errors**: each fact lives in one place
4. **Faster onboarding**: provide BOMs and a short template

### For Consumers (Buyers)
1. **Current data**: BOMs update independently of the template
2. **Clear intent**: the template shows what the vendor designed, the BOMs show what ships

### For TechFacts Ecosystem
1. **Simple tooling**: one source for each fact
2. **Separation of concerns**: intent vs. inventory
3. **Extensible**: adding a BOM type does not change templates

---

## Example: Siemens S7-1500 PLC

### Intent-Only Template (`examples/templates/ot-siemens-s7-1500-plc-intent-only.md`)
- **Size:** 207 lines
- **Contents:** Network requirements (10 rules), industrial protocols, governance, and `bom_references` to the BOM files
- **NO:** Certificates, hardware, vulnerabilities, cloud services

### BOMs (`examples/bom/siemens-s7-1500-*.json`)
- **CBOM:** 11 components, including 2 certificates
- **HBOM:** 10 hardware components
- **VEX:** 4 vulnerabilities
- **SaaSBOM:** 8 cloud services

### Result
**Template + BOMs → Complete TechFacts Artifact**
- Technical inventory from BOMs
- Behavioral intent from the template

---

## FAQ

**Q: What if I don't have BOMs?**  
A: `tf-generate` needs at least one BOM file. It stops with `No BOM file to read` when neither the template's `bom_references` nor `--sbom` or `--bom-file` supply one. See [BOM_QUICKSTART.md](BOM_QUICKSTART.md) to generate an SBOM in a few minutes.

**Q: Can I override BOM data in the template?**  
A: Yes. For a field both sources set, the template value wins (see [Precedence](#precedence-template-over-bom)). Do this only for a fact the BOM cannot carry. If BOM data is wrong, fix the BOM.

**Q: What if my CBOM has incomplete data?**  
A: The artifact holds what the CBOM holds. An incomplete CBOM gives an incomplete artifact. Fix the CBOM at its source.

**Q: How do I migrate an existing template?**  
A: Remove the inventory fields listed above, add `bom_references` under `lifecycle` (or `- **SBOM:**`-style lines in the Lifecycle section of a Markdown template), and run `tf-validate-template` and then `tf-generate`.

---

## Template Checklist

**Before you submit a TechFacts template:**

- [ ] No `certificates` array (use CBOM)
- [ ] No `hardware_components` array (use HBOM)
- [ ] No `detailed_vulnerabilities` array (use VEX)
- [ ] No `cloud_services_used` array (use SaaSBOM)
- [ ] No `suppliers` array (use MBOM)
- [ ] Contains `lifecycle.bom_references` for each BOM you ship
- [ ] Contains `network_requirements` (behavioral intent)
- [ ] Contains `industrial_protocols` if OT/ICS device
- [ ] Contains `vendor_governance` (certifications, policies)
- [ ] `tf-validate-template` reports no errors

---

## References

- **NTIA SBOM Minimum Elements:** https://www.ntia.gov/sbom
- **EO 14028 (US):** Secure Software Development Attestation
- **CycloneDX Standard:** https://cyclonedx.org/
- **CSAF VEX:** https://oasis-open.github.io/csaf-documentation/
- **HBOM Proposal:** https://www.ntia.gov/files/ntia/publications/hbom_framing_2nd_edition_20211022.pdf

---

**Conclusion:** Templates should hold what humans must declare: behavioral intent, governance policies, and design decisions. BOMs hold the facts that tools can extract.
