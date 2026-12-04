# TF_CRYPTO_ASSURANCE_V1 Baseline

> **Baseline ID:** `TF_CRYPTO_ASSURANCE_V1`  
> **Version:** 1.0.0  
> **Controls:** 5 (TF-CRYPTO-001 through TF-CRYPTO-005)  
> **Validation type:** BOM-based (CBOM, the Cryptography Bill of Materials)  
> **Definition:** [`tf-crypto-assurance-v1.json`](./tf-crypto-assurance-v1.json)

---

## Purpose

This baseline checks a product's cryptographic posture from its CBOM. It flags weak ciphers, small key sizes, expiring certificates, quantum-vulnerable algorithms and insecure key storage. It reads the CBOM file only. It does not inspect a running system and works offline.

| Control | Title | Severity |
| :--- | :--- | :--- |
| `TF-CRYPTO-001` | No Weak or Deprecated Ciphers | CRITICAL |
| `TF-CRYPTO-002` | Minimum Key Sizes | HIGH |
| `TF-CRYPTO-003` | Certificate Expiration Monitoring | HIGH |
| `TF-CRYPTO-004` | Quantum-Safe Cryptography Awareness | INFO (informational only) |
| `TF-CRYPTO-005` | Secure Key Storage | HIGH |

Every control returns MANUAL when the template names no CBOM. The artifact records FAIL, MANUAL, ERROR and DISCLOSED results as deviations. `TF-CRYPTO-004` returns INFO and never fails.

---

## Controls

### TF-CRYPTO-001: No Weak or Deprecated Ciphers
**Severity:** CRITICAL  
**References:** NIST SP 800-131A Rev. 2, IEC 62443-4-2 CR 3.1

**Requirement:** The product must not use broken algorithms: DES, 3DES, RC4, MD5, SHA1, RSA-1024 and NULL ciphers.

**Check:** `CbomParser.get_weak_ciphers(cbom_path)` scans the component names and algorithm primitives in the CBOM.
- PASS: no weak or deprecated cipher found.
- FAIL: one or more found. The message gives the count.

**Common legitimate deviation:** a legacy system needs 3DES or TLS 1.0 for one endpoint. Document the isolation (for example a management VLAN and a firewall rule for one address) in the justification and mitigation.

---

### TF-CRYPTO-002: Minimum Key Sizes
**Severity:** HIGH  
**References:** NIST SP 800-57 Part 1 Rev. 5, IEC 62443-4-2 CR 3.1

**Requirement:** Keys must meet these minimums:

| Algorithm type | Minimum |
| :--- | :--- |
| Symmetric (AES, ChaCha20) | 128 bits |
| Asymmetric (RSA, DH) | 2048 bits |
| Elliptic curve (P-256, Curve25519) | 256 bits |
| Hash | 256 bits |

**Check:** `CbomParser.get_key_sizes(cbom_path)` reads the key sizes in the CBOM.
- PASS: every algorithm meets its minimum.
- FAIL: one or more algorithms fall below it.
- MANUAL: the CBOM holds no key size data.

**Deviation example:** a resource-constrained device uses a 192-bit elliptic curve. State the hardware limit and the compensating controls, such as an air-gapped network and a key rotation period.

---

### TF-CRYPTO-003: Certificate Expiration Monitoring
**Severity:** HIGH  
**References:** RFC 5280, IEC 62443-4-2 CR 3.1

**Requirement:** No certificate may be expired or expire within 90 days.

**Check:** `CbomParser.get_expiring_certificates(cbom_path, days_threshold=90)`.
- PASS: no certificate expires within 90 days.
- FAIL: one or more certificates are already expired.
- MANUAL: one or more certificates expire within 90 days.

**Deviation example:** short-lived certificates with automated renewal. Describe the renewal mechanism and the alert threshold.

---

### TF-CRYPTO-004: Quantum-Safe Cryptography Awareness
**Severity:** INFO (`informational_only`)  
**References:** NIST IR 8413, NIST SP 800-208

**Purpose:** Identify quantum-vulnerable algorithms (RSA, ECDSA and similar) so that products with long lifecycles can plan a post-quantum migration.

**Check:** `CbomParser.get_quantum_security_level(cbom_path)`. The result is always INFO. It lists the quantum-vulnerable algorithms, or says that the CBOM has no quantum security data. This control raises no compliance failure.

---

### TF-CRYPTO-005: Secure Key Storage
**Severity:** HIGH  
**References:** NIST SP 800-57 Part 2, IEC 62443-4-2 CR 3.9

**Requirement:** Keys must live in hardware or managed key storage (HSM, TPM, Secure Enclave, cloud KMS), not in the filesystem, environment variables or application memory.

**Check:** `CbomParser.get_key_storage_locations(cbom_path)`.
- PASS: every key is in secure storage.
- FAIL: one or more keys are in insecure storage.
- MANUAL: the CBOM holds no key storage information.

**Deviation example:** a device has no TPM or HSM. Describe how the key is protected (encrypted storage, a key derived from hardware identity, full disk encryption) and why the hardware cannot support secure storage.

---

## CBOM generation

List the CBOM in the Lifecycle section of the vendor template, or pass it with `-B`:

```markdown
## Lifecycle

- **CBOM:** ./bom/product-cbom.json
```

See [docs/BOM_QUICKSTART.md](../../../../docs/BOM_QUICKSTART.md) for CBOM generation. The CBOM must use the CycloneDX format with `cryptoProperties` on its components.

---

## Reading the CBOM in Python

`CbomParser` has static methods that take the CBOM path:

```python
from techfacts.parsers import CbomParser

weak = CbomParser.get_weak_ciphers("./bom/product-cbom.json")
sizes = CbomParser.get_key_sizes("./bom/product-cbom.json")
expiring = CbomParser.get_expiring_certificates("./bom/product-cbom.json", days_threshold=90)
```

---

## Integration with TechFacts artifacts

The artifact references the CBOM under `security_profiles.lifecycle.bom_references` of each component. Each deviation sits in the component's `deviations` list, and its `id` carries the baseline ID.

```json
{
  "meta": {
    "baseline_standards": ["TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"],
    "assurance_level": "SELF_ATTESTED"
  },
  "components": [
    {
      "name": "Gateway firmware",
      "security_profiles": {
        "lifecycle": {
          "bom_references": {
            "cbom": { "path": "./bom/product-cbom.json", "format": "cyclonedx" }
          }
        }
      },
      "deviations": [
        {
          "id": "TF_CRYPTO_ASSURANCE_V1-TF-CRYPTO-001",
          "requirement": "Device must not use cryptographically broken algorithms (DES, 3DES, RC4, MD5, SHA1, RSA-1024, NULL ciphers).",
          "status": "NON_COMPLIANT",
          "justification": "Legacy SCADA integration requires 3DES for Modbus/TCP",
          "mitigation": {
            "control": "TF-CRYPTO-001",
            "description": "3DES isolated to management VLAN 100, firewall rules restrict to 192.168.100.10 only"
          },
          "risk_level": "ACCEPTED_MEDIUM"
        }
      ]
    }
  ]
}
```

`risk_level` takes one of `INFO`, `ACCEPTED_LOW`, `ACCEPTED_MEDIUM`, `CRITICAL` or `UNASSESSED` (nobody rated the risk). This excerpt omits the other required fields.

---

## Running the baseline

```bash
tf-generate \
  --input techfacts-template.md \
  --baseline TF_CRYPTO_ASSURANCE_V1 \
  --no-interactive \
  --no-sign \
  --output techfacts-artifact.json
```

The console ends with a compliance table such as this (from the Moxa example template):

```
┏━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Baseline               ┃ Compliance ┃ Deviations ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━┩
│ TF_CRYPTO_ASSURANCE_V1 │      80.0% │          1 │
└────────────────────────┴────────────┴────────────┘
```

With `--no-interactive`, each deviation gets risk level `UNASSESSED` and the justification "Auto-generated: Review required". Edit the risk level, justification and mitigation before you sign and publish the artifact.

---

## References

- **CycloneDX CBOM:** https://cyclonedx.org/capabilities/cbom/
- **NIST SP 800-131A Rev. 2:** Transitioning the Use of Cryptographic Algorithms and Key Lengths
- **NIST SP 800-57 Part 1 Rev. 5:** Recommendation for Key Management
- **IEC 62443-4-2:** Technical security requirements for IACS components
- **NIST Post-Quantum Cryptography:** https://csrc.nist.gov/projects/post-quantum-cryptography

---

**Feedback & Issues:** https://github.com/walmartlabs/techfacts/issues  
**Baseline JSON:** [tf-crypto-assurance-v1.json](./tf-crypto-assurance-v1.json)
