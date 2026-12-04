# Certification Pre-Fill Mapping
**For:** Procurement Teams, TechFacts Wizard Development  
**Status:** Draft  
**Version:** 1.0

When a vendor provides their existing certifications, the TechFacts wizard (and procurement teams manually) can use this table to pre-fill applicable sections of the vendor template. This reduces the vendor's completion burden and avoids asking for information that is already verified by a third party.

---

## How to Use This Document

1. Collect the vendor's certification list before sending the template.
2. Find each certification in the tables below.
3. Mark the listed fields as pre-filled in the vendor's template.
4. Send the vendor only the remaining sections that require manual input.
5. Note the confidence level: `Confirmed` means the certification directly attests the field; `Implied` means the field follows logically but is not explicitly audited.

For the TechFacts wizard, the `prefill-map.json` file in `registry/certification-prefill/` (repository root) implements this logic programmatically.

Field paths in this document use the artifact layout from [SCHEMA.md](../SCHEMA.md). `vendor_governance.*` is a top-level object. Paths that start with `security_profiles.` sit under each entry of `components[]`.

---

## Organizational / Governance Certifications

### SOC 2 Type II (AICPA Trust Services Criteria)

**Scope:** Company-wide governance: HR, change management, access controls, and operational policies.

| TechFacts Field | Pre-filled Value | Confidence | Basis |
|---|---|---|---|
| `vendor_governance.sdlc_attestation` | `true` | Confirmed | CC8.1: Change management and SDLC controls are required for SOC 2 Type II |
| `vendor_governance.background_checks` | `true` | Confirmed | CC1.4: Personnel screening is a required Trust Service Criterion |
| `security_profiles.compliance.iso_29147_compliant` | `true` | Implied | CC7: Risk assessment and monitoring imply a structured disclosure process |
| `vendor_governance.certifications` | `["SOC 2 Type II"]` | Confirmed | Direct |

**Sections that still require manual input:** Network intent, component inventory (SBOM), hardware/wireless configuration, cryptographic algorithm specifics, product-level security controls.

---

### ISO 27001:2022 (Information Security Management System)

**Scope:** Organizational ISMS: information security policies, risk management, and operational controls.

| TechFacts Field | Pre-filled Value | Confidence | Basis |
|---|---|---|---|
| `vendor_governance.sdlc_attestation` | `true` | Confirmed | A.8.26: Application security in development and support processes |
| `vendor_governance.background_checks` | `true` | Confirmed | A.6.1: Screening requirements for personnel in security roles |
| `security_profiles.compliance.vulnerability_disclosure_policy_url` | *Exists* | Confirmed | A.5.24: Information security incident management requires a disclosure process |
| `security_profiles.compliance.iso_29147_compliant` | `true` | Implied | A.5.7 and A.5.24 together imply ISO 29147 alignment |
| `vendor_governance.certifications` | `["ISO 27001"]` | Confirmed | Direct |

**Sections that still require manual input:** Network intent, component inventory, hardware/wireless, cryptographic specifics.

---

### IEC 62443-4-1 (Product Security Development Lifecycle)

**Scope:** Secure product development practices: not a product security certification, but a development process certification.

| TechFacts Field | Pre-filled Value | Confidence | Basis |
|---|---|---|---|
| `vendor_governance.sdlc_attestation` | `true` | Confirmed | The entire standard is a secure SDLC framework |
| `security_profiles.compliance.vulnerability_disclosure_policy_url` | *Exists* | Confirmed | Practice 6 (Security Update Management) requires a documented disclosure process |
| `security_profiles.compliance.iso_29147_compliant` | `true` | Confirmed | Practice 7 (Security Communications) aligns directly with ISO 29147 |
| `vendor_governance.certifications` | `["IEC 62443-4-1"]` | Confirmed | Direct |

**Sections that still require manual input:** All product-specific fields: network intent, SBOM, hardware, security profile controls.

---

## Product Security Certifications

### IEC 62443-4-2 (Product Technical Security Requirements)

**Scope:** Product-level security capabilities at a declared Security Level (SL1–SL4).

**Requires knowing the Security Level achieved.** Ask the vendor: "What Security Level (SL1, SL2, SL3, or SL4) was certified under IEC 62443-4-2?"

| SL | TechFacts Fields Pre-fillable | Notes |
|---|---|---|
| SL1 | Basic authentication present, some observability | Weak baseline: most fields still manual |
| SL2 | Authentication methods, communication encryption, secure update mechanism | Confirms encrypted comms, authenticated access |
| SL3 | All SL2 fields plus: segregation capabilities, audit logging | Most security profile fields can be pre-filled |
| SL4 | Full security profile: all controls independently audited | Highest confidence pre-fill across security profile |

| TechFacts Field | SL1 | SL2 | SL3 | SL4 | Basis |
|---|---|---|---|---|---|
| `security_profiles.security.authentication_methods` | Partial | Confirmed | Confirmed | Confirmed | SR 1.1 (Identification and Authentication) |
| `security_profiles.security.encryption_capabilities` (entry with `encryption_type: "in_transit"`) | No | Confirmed | Confirmed | Confirmed | SR 4.1 (Information Confidentiality) |
| `security_profiles.observability.log_destinations` | No | Partial | Confirmed | Confirmed | SR 2.8 (Auditable Events) |
| `security_profiles.compliance.security_standards_compliance` | `["iec_62443"]` | `["iec_62443"]` | `["iec_62443"]` | `["iec_62443"]` | Direct |
| `vendor_governance.certifications` | `["IEC 62443-4-2 SL1"]` | `[... SL2]` | `[... SL3]` | `[... SL4]` | Direct |

The artifact has no field for a secure update claim (SR 3.4). `lifecycle.update_mechanism` records how updates arrive, not whether they are integrity-checked.

---

### FIPS 140-2 / FIPS 140-3 (Cryptographic Module Validation)

**Scope:** Cryptographic module security: specific algorithms and key sizes validated by NIST CMVP.

**Requires the CMVP certificate number.** Pull the certificate from [csrc.nist.gov/projects/cryptographic-module-validation-program](https://csrc.nist.gov/projects/cryptographic-module-validation-program) to confirm the exact validated algorithms.

| TechFacts Field | Pre-filled Value | Confidence | Basis |
|---|---|---|---|
| `security_profiles.security.fips_140_compliance` | `fips_140_2_level_1`, `fips_140_2_level_2`, or `fips_140_3_level_1` (take the level from the CMVP certificate) | Confirmed | Direct |
| `vendor_governance.certifications` | `["FIPS 140-2"]` or `["FIPS 140-3"]` | Confirmed | Direct |
| `security_profiles.security.encryption_capabilities` (entries with `encryption_type: "at_rest"` and `"in_transit"`) | `fips_140_validated: true` | Confirmed | FIPS validation requires validated cryptography in use |
| `security_profiles.security.tls_versions` | No entry below `TLSv1.2` | Implied | FIPS 140-3 approved algorithms require TLS 1.2+ |

**From the CMVP certificate:** The certificate lists specific validated algorithms (AES-256, SHA-384, ECDH P-384, etc.). These can populate `security_profiles.security.cryptoAlgorithms` directly.

---

### FCC Equipment Authorization (FCC ID)

**Scope:** Radio frequency emissions compliance for wireless-capable devices.

**Requires the FCC ID number.** Look up device details at [fccid.io](https://fccid.io) or [apps.fcc.gov/oetcf/eas/reports/GenericSearch.cfm](https://apps.fcc.gov/oetcf/eas/reports/GenericSearch.cfm).

| TechFacts Field | Pre-filled Value | Confidence | Basis |
|---|---|---|---|
| `security_profiles.physical.regulatory_certifications` | One entry with `certification_type: "radio_fcc"` | Confirmed | Direct |
| `security_profiles.connectivity.wireless_capabilities` | *Present* | Confirmed | Device has at least one radio if FCC-certified |

**From the FCC ID record:** The grant of authorization lists the specific radio frequencies and technologies tested (WiFi 2.4GHz/5GHz, Bluetooth, LTE, etc.). These populate `security_profiles.connectivity.wireless_capabilities` with specific protocol entries.

**Sections that still require manual input:** Cybersecurity controls, network ports, SBOM, governance.

---

### Common Criteria (ISO/IEC 15408)

**Scope:** Security functionality of a product against a defined Security Target and Protection Profile.

**Requires knowing the EAL level and Protection Profile.** EAL1–EAL7; higher EALs cover more security functions with greater assurance rigor.

| TechFacts Field | Pre-filled Value | Confidence | Basis |
|---|---|---|---|
| `security_profiles.compliance.security_standards_compliance` | `["common_criteria"]` | Confirmed | Direct |
| `vendor_governance.certifications` | `["Common Criteria EAL-X"]` | Confirmed | Direct |
| Security profile fields | *Depends on Protection Profile* | Varies | The Security Target lists the specific security functions evaluated |

**Note:** Common Criteria evaluation results are product-specific. The Protection Profile determines which security functions were evaluated: check the issued Security Target document for specific field values.

---

### FedRAMP (US Federal Risk and Authorization Management Program)

**Scope:** Cloud services security for US federal government deployment.

| TechFacts Field | Pre-filled Value | Confidence | Basis |
|---|---|---|---|
| `vendor_governance.certifications` | `["FedRAMP Moderate"]` or `["FedRAMP High"]` | Confirmed | Direct |
| `security_profiles.compliance.security_standards_compliance` | `["nist_800_53"]` | Confirmed | FedRAMP baselines map to NIST 800-53 impact levels |
| `vendor_governance.sdlc_attestation` | `true` | Confirmed | SA-15 (Development Process) is a required control |
| `vendor_governance.background_checks` | `true` | Confirmed | PS-3 (Personnel Screening) is required |
| `security_profiles.security.encryption_capabilities` (entry with `encryption_type: "in_transit"`) | present | Confirmed | SC-8 (Transmission Confidentiality) is required |
| `security_profiles.security.encryption_capabilities` (entry with `encryption_type: "at_rest"`) | present | Confirmed | SC-28 (Protection of Information at Rest) is required |

---

## Certification Interaction Rules

When a vendor provides multiple certifications, apply all relevant pre-fills and take the most permissive confirmed value. Do not downgrade a confirmed `true` to `implied` because of a weaker secondary certification.

| Scenario | Result |
|---|---|
| SOC 2 + ISO 27001 | `sdlc_attestation: true` (Confirmed from both); `background_checks: true` (Confirmed from both): no duplication issue |
| ISO 27001 + IEC 62443-4-1 | All ISO 27001 pre-fills apply; IEC 62443-4-1 additionally confirms `iso_29147_compliant: true` |
| FCC + FIPS 140-3 | Physical certifications from FCC; cryptographic fields from FIPS; these cover different sections and do not conflict |
| IEC 62443-4-2 SL2 + SOC 2 | SL2 pre-fills security profile fields; SOC 2 pre-fills governance fields: combine both |

---

## Wizard Implementation Notes

The `registry/certification-prefill/prefill-map.json` file implements this mapping for the `tf-wizard` pre-fill feature. `tf-generate` does not read it. When the wizard receives a certification list in the Governance section, it:

1. Matches each entry against `prefill-map.json` using normalized name matching
2. Applies all `confirmed` fields with values from the map
3. Marks `implied` fields as suggested with a confidence indicator
4. Displays a summary showing which fields were auto-populated and from which certification
5. Allows the vendor to override any auto-filled value before export

Fields auto-populated by certifications display a lock icon in the wizard UI with the source certification noted. Vendors can unlock and override any field.

---

## Mapping File Location

`registry/certification-prefill/prefill-map.json`

See that file for the machine-readable version of this mapping used by the wizard.
