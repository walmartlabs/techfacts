# TechFacts Integration Guide

> **Position TechFacts as the "Security Nutrition Label" that wraps existing standards**  
> **Audience:** Security architects, DevOps teams, tool vendors

---

## Executive Summary

**TechFacts is NOT a replacement for CycloneDX, OSCAL, or OVAL. It is the operational wrapper that makes them actionable.**

```
╔═══════════════════════════════════════════════════════════════╗
║                    THE TECHFACTS STRATEGY                     ║
║             Reference Existing Standards, Add Context         ║
╚═══════════════════════════════════════════════════════════════╝

  ┌─────────────────────────────────────────────────────────┐
  │         TECHFACTS ARTIFACT (tens of KB)                 │
  │                                                         │
  │   ┌─────────────────────────────────────────────┐     │
  │   │ DECISION LAYER (What TechFacts Adds)        │     │
  │   │  • connectivity → Firewall rules            │     │
  │   │  • deviations → Exception reporting         │     │
  │   │  • HTML Label → Procurement gateway         │     │
  │   │  • meta.signatures → Cryptographic trust    │     │
  │   └─────────────────────────────────────────────┘     │
  │                         ↓                               │
  │   ┌─────────────────────────────────────────────┐     │
  │   │ REFERENCE LAYER (Points to Standards)       │     │
  │   │  lifecycle.bom_references.sbom → CycloneDX  │     │
  │   │  lifecycle.bom_references.vex → VEX Document│     │
  │   └─────────────────────────────────────────────┘     │
  └─────────────────────────────────────────────────────────┘
                          ↓
              ┌───────────┴────────────┐
              ↓                        ↓
        ┌──────────┐          ┌──────────────┐
        │ SBOM     │          │ VEX          │
        │ CycloneDX│          │ Exploitability│
        └──────────┘          └──────────────┘
```

---

## When to Use TechFacts vs Other Standards

### TechFacts vs CycloneDX SBOM

| Aspect | CycloneDX SBOM | TechFacts |
|--------|----------------|-----------|
| **Purpose** | Detailed inventory (what's installed) | Operational context (how to deploy) |
| **Audience** | Vulnerability scanners, license compliance | Procurement, NetOps, Security teams |
| **Size** | Grows with component count | Summary data plus BOM file paths |
| **Content** | Every package, library, dependency | Exceptions, firewall rules, network intent |
| **Use Case** | "What CVEs affect this?" | "Is this safe to buy and deploy?" |
| **Relationship** | **Data source** (referenced by TechFacts) | **Decision artifact** (references SBOM) |

**Integration:** TechFacts references the external SBOM through `lifecycle.bom_references.sbom` and stores a summary in `lifecycle.sbom_data`. It does not embed the full SBOM JSON.

```json
{
  "components": [{
    "security_profiles": {
      "lifecycle": {
        "bom_references": {
          "sbom": {"path": "./sbom.cyclonedx.json", "format": "cyclonedx"}
        },
        "sbom_data": {
          "component_count": 243,
          "licenses": ["MIT", "Apache-2.0"]
        }
      }
    }
  }]
}
```

---

### TechFacts vs VEX (Vulnerability Exploitability Exchange)

| Aspect | VEX Document | TechFacts |
|--------|--------------|-----------|
| **Purpose** | Vulnerability context (exploitable or not) | Security attestation (overall posture) |
| **Audience** | Security analysts, vulnerability management tools | Procurement, risk management |
| **Size** | Grows with CVE statements | VEX reference only |
| **Content** | CVE IDs, affected products, exploitability status | VEX file path/URL |
| **Use Case** | "CVE-2023-1234 is not exploitable because X" | "Vulnerability data is at `bom_references.vex`" |
| **Relationship** | **Evidence** (detailed vulnerability analysis) | **Pointer** (references VEX) |

**Integration:** TechFacts references the VEX document from `bom_references` in the lifecycle profile.

```json
{
  "components": [{
    "security_profiles": {
      "lifecycle": {
        "bom_references": {
          "vex": {"path": "./vex.cyclonedx.json", "format": "cyclonedx"}
        }
      }
    }
  }]
}
```

---

### TechFacts vs OSCAL (Compliance)

| Aspect | OSCAL | TechFacts |
|--------|-------|-----------|
| **Purpose** | Compliance documentation (NIST 800-53, ISO 27001) | Operational security posture |
| **Audience** | Auditors, GRC teams, compliance officers | Procurement, NetOps, Buyers |
| **Size** | Large (control implementations) | Compliance percentages and deviations |
| **Content** | Control responses, evidence, audit trails | Pass/Fail status, deviations |
| **Use Case** | "How do you implement AC-2 (Account Management)?" | "Are you compliant with baseline X?" |
| **Relationship** | **Audit trail** (detailed compliance evidence) | **Summary** (compliance badges) |

**Integration:** TechFacts validates against baselines (e.g., `TF_CORE_V1`). Each component lists the baselines it was validated against in `inheritance` and the per-baseline score in `baseline_compliance`. TechFacts has no OSCAL reference field.

```json
{
  "components": [{
    "inheritance": ["TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"],
    "baseline_compliance": {
      "TF_CORE_V1": 87.5,
      "TF_CRYPTO_ASSURANCE_V1": 92.3
    }
  }]
}
```

---

### TechFacts vs OVAL (Vulnerability Definitions)

| Aspect | OVAL | TechFacts |
|--------|------|-----------|
| **Purpose** | System state checks (is patch X installed?) | Security attestation (is device hardened?) |
| **Audience** | Vulnerability scanners, compliance tools | Procurement, deployment teams |
| **Size** | Thousands of checks | Baseline IDs plus deviations |
| **Content** | XML definitions for every possible check | Baseline ID + deviations only |
| **Use Case** | "Check if CVE-2023-1234 patch is installed" | "Device passes TF_CORE_V1 baseline" |
| **Relationship** | **Scanner input** (detailed test definitions) | **Scanner output** (attestation result) |

**Integration:** TechFacts validation engine internally uses checks similar to OVAL but reports only deviations (exception-based reporting).

---

## Architecture: Reference-Based vs Embedded

### ❌ Anti-Pattern: The "Bloated Artifact"

```json
{
  "components": [{
    "installed_packages": ["openssl-3.0.2", "nginx-1.24.0", "...200 more"],
    "vulnerabilities": [
      {"cve": "CVE-2023-1234", "cvss": 7.5, "...": "full CVE data"},
      "...100 more CVEs"
    ]
  }]
}
```

The Component model has no `installed_packages` or `vulnerabilities` field. The example shows what to avoid.

**Problems:**
- Large artifact (too large for procurement review)
- Duplicates SBOM data (maintenance nightmare)
- Embeds CVE database (stale immediately)
- Not human-readable

---

### ✅ TechFacts Pattern: The "Lightweight Reference"

```json
{
  "components": [{
    "security_profiles": {
      "lifecycle": {
        "bom_references": {
          "sbom": {"path": "./sbom.cyclonedx.json", "format": "cyclonedx"}
        },
        "sbom_data": {
          "component_count": 243,
          "licenses": ["MIT", "Apache-2.0"]
        }
      },
      "connectivity": {
        "network_required": true,
        "network_requirements": [
          {
            "direction": "inbound",
            "port_range": "443",
            "protocol": "TCP",
            "remote_endpoint": "10.0.0.0/8",
            "purpose": "HTTPS management UI"
          }
        ]
      }
    }
  }]
}
```

**Benefits:**
- Human-readable, git-friendly artifact
- References external detailed data
- SBOM/VEX maintained by specialized tools
- Clear separation of concerns

---

## Integration Examples

### Example 1: Generate from Existing SBOM and VEX

```bash
# Step 1: Build and scan with existing tools
syft scan docker:myapp:1.0.0 -o cyclonedx-json > sbom.json
grype sbom:sbom.json -o cyclonedx-json > vex.json

# Step 2: Generate TechFacts (loads the existing files, does not scan)
tf-generate \
  --baseline TF_CORE_V1 \
  --bom-file sbom.json \
  --vex vex.json \
  --no-interactive \
  --output techfacts-artifact.json

# Step 3: Sign with the default Ed25519 key and verify
tf-sign techfacts-artifact.json --key ~/.techfacts/keys/ed25519-private.pem
tf-validate techfacts-artifact.json --public-key ~/.techfacts/keys/ed25519-public.pem
```

`tf-generate` writes one artifact file. The artifact references the SBOM and VEX paths in `lifecycle.bom_references`. Publish the BOM files next to the artifact.

### Example 2: Publish to Vendor Website

```bash
# Directory structure for vendor hosting
example.com/
  products/
    smart-gateway/
      v1.2.3/
        techfacts-artifact.json        # main artifact, signatures in meta.signatures
        techfacts-artifact.html        # HTML "Nutrition Label"
        sbom.cyclonedx.json            # SBOM
        vex.cyclonedx.json             # VEX

# Buyers retrieve via:
curl https://example.com/products/smart-gateway/v1.2.3/techfacts-artifact.json
```

Generate the HTML label with `tf-generate --export-label techfacts-artifact.html`.

### Example 3: Integrate with Dependency-Track

TechFacts has no Dependency-Track option. Use Dependency-Track to produce the SBOM and VEX files, then pass them to `tf-generate`.

```bash
# 1. Upload SBOM to Dependency-Track
curl -X "POST" "https://dtrack.example.com/api/v1/bom" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" \
  -F "project=${PROJECT_UUID}" \
  -F "bom=@sbom.json"

# 2. Export VEX from Dependency-Track
curl -X GET "https://dtrack.example.com/api/v1/vex/cyclonedx/project/${PROJECT_UUID}" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" > vex.json

# 3. Generate TechFacts from the exported files
tf-generate \
  --baseline TF_CORE_V1 \
  --bom-file sbom.json \
  --vex vex.json \
  --no-interactive
```

---

## Comparison Matrix

| Standard | TechFacts Role | Integration Method | Audience |
|----------|----------------|-------------------|----------|
| **CycloneDX SBOM** | References via `lifecycle.bom_references.sbom` | Generated by syft/trivy/cdxgen, passed with `--bom-file` | Vulnerability scanners |
| **SPDX SBOM** | References via `lifecycle.bom_references.sbom` | Generated by syft/scancode, passed with `--bom-file` | License compliance |
| **VEX** | References via `lifecycle.bom_references.vex` | Generated by grype/trivy, passed with `--vex` | Security analysts |
| **OSCAL** | Not referenced | No artifact field | Auditors, GRC |
| **OVAL** | Internal validation only | Not referenced (scanner input) | Scanners |
| **SCAP** | Internal validation only | Not referenced (scanner format) | Federal compliance |

---

## Decision Tree: When to Use What

```
START: What do you need?
│
├─ "Detailed package inventory" → CycloneDX SBOM
│   └─ Generate with: syft, trivy, cdxgen
│
├─ "Vulnerability exploitability context" → VEX Document
│   └─ Generate with: grype, trivy, Dependency-Track
│
├─ "Compliance audit trail" → OSCAL Assessment
│   └─ Generate with: oscal-cli, compliance-trestle (outside TechFacts)
│
├─ "Operational security posture" → TechFacts Artifact
│   └─ Generate with: tf-generate (references above)
│
└─ "Procurement decision" → TechFacts HTML Label
    └─ Generate with: tf-generate --export-label
```

---

## Frequently Asked Questions

### Q: If TechFacts references CycloneDX, why not just use CycloneDX?

**A:** CycloneDX answers "What's inside?" (inventory). TechFacts answers "Is it safe?" (decision).

**Example:**
- **CycloneDX says:** "Contains nginx-1.24.0, openssl-3.0.2, 241 other components"
- **TechFacts says:** "Listens on port 443 for HTTPS, requires internet for telemetry, 87.5% compliant with IoT security baseline"

One is for scanners, the other is for people.

### Q: Does TechFacts replace my vulnerability scanner?

**A:** No. TechFacts **complements** scanners by providing vendor context:
- **Scanner:** "Found CVE-2023-1234 in component X"
- **VEX (referenced by TechFacts):** "CVE-2023-1234 is not exploitable because vulnerable function is not called"
- **TechFacts:** "Device has 3 known CVEs with mitigations documented in VEX"

### Q: Can I use TechFacts without CycloneDX/VEX?

**A:** Yes, but you lose supply chain transparency:
- **Minimum viable:** TechFacts artifact alone (network requirements, security profile)
- **Recommended:** TechFacts + SBOM reference (for vulnerability management)
- **Best practice:** TechFacts + SBOM + VEX (full transparency)

### Q: What if my organization already uses OSCAL?

**A:** TechFacts is complementary:
- **OSCAL:** Detailed control implementations for auditors
- **TechFacts:** Executive summary for procurement/buyers

TechFacts has no field that references an OSCAL assessment. Ship the OSCAL files alongside the artifact.

---

## Summary: The TechFacts Value Proposition

| What Existing Standards Provide | What TechFacts Adds |
|--------------------------------|---------------------|
| **CycloneDX:** Detailed inventory | **Operational context:** Firewall rules, network requirements |
| **VEX:** Vulnerability exploitability | **Pointer to VEX:** Lightweight reference, not embedded |
| **OSCAL:** Compliance documentation | **Exception reporting:** "Silence implies compliance" |
| **OVAL:** System state checks | **Human-readable:** HTML "Nutrition Label" |

**TechFacts Philosophy:**
- Use best-in-class tools (syft, grype, OPA) for data generation
- Add operational context and decision-grade summaries
- Point to detailed data, never embed it

Lightweight artifacts that procurement teams can review in minutes, backed by detailed BOM files for security teams.

---

## Next Steps

1. **Read:** [VENDOR_TOOLING_GUIDE.md](./VENDOR_TOOLING_GUIDE.md) - How to generate SBOMs and VEX
2. **Read:** [SBOM_ECOSYSTEM_INTEGRATION.md](./SBOM_ECOSYSTEM_INTEGRATION.md) - SBOM, VEX, and CBOM ecosystem integration
3. **Try:** Generate your first TechFacts artifact referencing existing SBOM
4. **Integrate:** Add TechFacts to your CI/CD pipeline alongside existing scanners
