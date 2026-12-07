# TF_CORE_V1 Baseline Reference

**Baseline ID**: `TF_CORE_V1`  
**Version**: 3.0.0  
**Controls**: 5  
**Definition**: [`tf-core-v1.json`](./tf-core-v1.json)

---

## Overview

The TechFacts Core Baseline checks the supply chain and governance facts that a vendor can prove from static files: the vendor template and the BOM files it references. It does not inspect a running device.

Version 3.0.0 removed the controls that needed runtime inspection (TF-CORE-001 through TF-CORE-004, TF-CORE-008, TF-CORE-010 and TF-CORE-012). Cryptographic checks live in `TF_CRYPTO_ASSURANCE_V1` and vulnerability checks live in `TF_VEX_VALIDATION_V1`.

| Control | Title | Severity | Category |
| :--- | :--- | :--- | :--- |
| `TF-CORE-007` | Software Update Mechanism | CRITICAL | LIFECYCLE |
| `TF-CORE-009` | Vulnerability Disclosure Policy | HIGH | GOVERNANCE |
| `TF-CORE-013` | SBOM Generation & Publication | CRITICAL | SUPPLY_CHAIN |
| `TF-CORE-014` | VEX Publication for Known Vulnerabilities | HIGH | SUPPLY_CHAIN |
| `TF-CORE-015` | Cryptographic Asset Transparency (CBOM) | MEDIUM | SUPPLY_CHAIN |

A control result is PASS, FAIL, MANUAL (a human must confirm), ERROR (the checker raised) or DISCLOSED (the vendor acknowledged a FAIL). The artifact records FAIL, MANUAL, ERROR and DISCLOSED results as deviations. A control that passes appears only through `TF_CORE_V1` in `meta.baseline_standards`.

---

## Controls

### TF-CORE-007: Software Update Mechanism

**Severity**: CRITICAL  
**References**: NIST SI-2, CRA (EU), ETSI EN 303 645 5.3-1

**Requirement**: The device must support a secure (signed) mechanism for Over-the-Air (OTA) updates.

**Data source**: `security_profiles.lifecycle.update_mechanism` in the vendor template, with SBOM and MBOM data as fallbacks.

**Result**:
- PASS: the template declares a signed mechanism (`automatic_update`, `ota_signed`, `a_b_partition`, or a value containing `sign`).
- PASS without a template value: the SBOM lists an update package (a component name containing `swupdate`, `mender`, `rauc`, `fwupd` or `ostree`) and an MBOM update workflow (task type `update`, `deploy` or `release`) has a signing or verification step (a step name containing `sign` or `verify`, or a command containing `gpg` or `signature`).
- MANUAL: the template declares another mechanism, or declares none and the SBOM and MBOM do not meet the PASS condition above. Confirm that signature verification is on.

**Template field**:
```markdown
## Lifecycle

- **Update Mechanism:** automatic_update
- **Rollback Supported:** Yes
```

---

### TF-CORE-009: Vulnerability Disclosure Policy

**Severity**: HIGH  
**References**: ISO 29147, NIS2 Art 21, RFC 9116

**Requirement**: The vendor must publish a contact point for security researchers (PSIRT address, `security.txt` or a disclosure policy).

**Data source**: `security_profiles.compliance` in the vendor template: `security_contact`, `vulnerability_disclosure_policy_url`, `iso_29147_compliant`.

**Result**:
- PASS: a security contact plus a policy URL or `iso_29147_compliant: true`.
- FAIL: disclosure fields without a `security_contact`.
- MANUAL: no disclosure fields, or a contact with neither a policy URL nor ISO 29147.

**Template fields**:
```markdown
## Vulnerability Disclosure

- **Security Contact:** security@vendor.example
- **Vulnerability Disclosure Policy URL:** https://vendor.example/.well-known/security.txt
- **ISO 29147 Compliant:** Yes
```

---

### TF-CORE-013: SBOM Generation & Publication

**Severity**: CRITICAL  
**References**: EO 14028, NIS2 Art 21, CRA (EU) Annex I

**Requirement**: The vendor must publish a machine-readable SBOM in CycloneDX or SPDX format that lists components.

**Data source**: the SBOM file named in `bom_references` (or passed with `-B`).

**Result**:
- FAIL: no SBOM, an unrecognized format, or an SBOM with zero components.
- MANUAL: an SBOM that the loader could not summarize.
- PASS: a CycloneDX or SPDX SBOM with at least one component. The result notes a low component count (under 5) or missing license data as quality concerns.

Generate an SBOM with syft:
```bash
syft scan <target> -o cyclonedx-json > bom/product-sbom.json
```

---

### TF-CORE-014: VEX Publication for Known Vulnerabilities

**Severity**: HIGH  
**References**: CISA VEX, NTIA Minimum Elements for SBOM

**Requirement**: When the SBOM components carry known vulnerabilities, the vendor must publish a VEX document with exploit status and remediation guidance.

**Data source**: the VEX file named in `bom_references`. TechFacts counts known vulnerabilities from the VEX only; it does not look them up for the SBOM components.

**Result**:
- PASS: the VEX lists no vulnerabilities, or it covers at least 80% of the known vulnerabilities.
- FAIL: the VEX has zero statements for known vulnerabilities, or it covers under 80%.
- MANUAL: no VEX is supplied, so TechFacts cannot tell whether the SBOM components carry known vulnerabilities.

VEX freshness is checked by `TF-VEX-004` in `TF_VEX_VALIDATION_V1`.

---

### TF-CORE-015: Cryptographic Asset Transparency (CBOM)

**Severity**: MEDIUM  
**References**: NIST SP 800-175B, CNSA 2.0, BSI TR-02102-1

**Requirement**: The vendor must disclose cryptographic algorithms, protocols and certificates in a Cryptography Bill of Materials.

**Data source**: the CBOM file named in `bom_references`.

**Result**:
- MANUAL: no CBOM provided. A CBOM is recommended, not required.
- FAIL: a CBOM with zero cryptographic assets, or one that lists only weak algorithms (DES, 3DES, RC4, MD5, SHA1).
- PASS: otherwise. The result notes weak algorithms alongside strong ones and the absence of post-quantum algorithms as concerns.

---

## Usage

Run the baseline with the other seven:

```bash
tf-generate --input techfacts-template.md --all-baselines --no-interactive --no-sign
```

Run this baseline alone:

```bash
tf-generate --input techfacts-template.md --baseline TF_CORE_V1 --no-interactive --no-sign
```

Validate the artifact and review the baseline:

```bash
tf-validate techfacts-artifact.json --no-strict
tf-baselines show TF_CORE_V1
```

`tf-validate` takes one artifact file. It checks the schema, the format version, the signatures (with `--public-key`) and that each baseline in `meta.baseline_standards` exists in the registry.

---

## Related baselines

- `TF_CRYPTO_ASSURANCE_V1`: cipher strength, key sizes, certificate expiry, key storage
- `TF_VEX_VALIDATION_V1`: KEV status, unpatched critical vulnerabilities, response time, VEX freshness
- `TF_NETWORK_INTENT_V1`: network transparency and egress control
- `TF_LIFECYCLE_V1`: EOL date, backups, log retention, supplier transparency
- `TF_IDENTITY_ACCESS_V1`: default credentials, MFA, session timeout, secure boot declarations

To add controls of your own, see [docs/CUSTOM_BASELINES.md](../../../../docs/CUSTOM_BASELINES.md).

---

**Questions?** https://github.com/walmartlabs/techfacts/issues  
**Documentation**: https://github.com/walmartlabs/techfacts/tree/main/docs
