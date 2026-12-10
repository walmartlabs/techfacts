# TechFacts SBOM Ecosystem Integration Guide

## Table of Contents

1. [Overview](#overview)
2. [Live SBOM Validation Workflow](#live-sbom-validation-workflow)
3. [Ecosystem Tool Integration](#ecosystem-tool-integration)
4. [CycloneDX Attestation Export](#cyclonedx-attestation-export)
5. [Dependency-Track Integration](#dependency-track-integration)
6. [GUAC Integration](#guac-integration)
7. [Trivy Integration](#trivy-integration)
8. [Rekor Transparency Log](#rekor-transparency-log)
9. [Complete Integration Examples](#complete-integration-examples)

---

## Overview

TechFacts adopts a **BOM-first architecture** that works with the SBOM ecosystem. This guide demonstrates how to validate TechFacts artifacts against live SBOMs and export attestations for consumption by industry-standard tools.

### Key Capabilities

- **Multi-BOM Support:** SBOM, CBOM, VEX, HBOM, MBOM, SaaSBOM, OBOM
- **CycloneDX Attestations:** Export validation results as in-toto Statements
- **Ecosystem Interoperability:** Dependency-Track, GUAC, Trivy, Rekor
- **Cryptographic Provenance:** Independent vendor, auditor and buyer signatures
- **Build-Time Validation:** Static analysis without runtime access

---

## Live SBOM Validation Workflow

### Step 1: Generate SBOMs with Vendor Tooling

TechFacts accepts SBOMs from any tool that outputs CycloneDX or SPDX format:

```bash
# Syft (Anchore) - Container images
syft scan docker:myvendor/device:1.0 -o cyclonedx-json > sbom.json

# Trivy - Image and filesystem scanning
trivy image --format cyclonedx myvendor/device:1.0 > sbom.json

# cdxgen - Source code and dependencies
cdxgen -r -o sbom.json

# ORT (OSS Review Toolkit) - Multi-repo projects
ort analyze -i . -o ort-result && ort report -f cyclonedx -o sbom.json
```

### Step 2: Generate CBOM (Cryptographic BOM)

Use cdxgen with crypto plugin:

```bash
# Generate CBOM from source or binary
cdxgen --type python --evidence -o cbom.json
```

### Step 3: Generate VEX Document

Create Vulnerability Exploitability Exchange document:

```bash
# Trivy vulnerability report in CycloneDX format
trivy image --format cyclonedx --scanners vuln \
  --output vex.json myvendor/device:1.0
```

### Step 4: Validate with TechFacts

```bash
# Multi-BOM validation with all baselines
tf-generate \
  --bom-file sbom.json \
  --bom-file cbom.json \
  --bom-file vex.json \
  --baseline TF_CORE_V1 \
  --baseline TF_CRYPTO_ASSURANCE_V1 \
  --baseline TF_VEX_VALIDATION_V1 \
  --no-interactive \
  --output techfacts-artifact.json \
  --export-cyclonedx attestation.json
```

---

## Ecosystem Tool Integration

### Architecture Overview

```
┌─────────────────────┐
│  Vendor Build       │
│  Pipeline (CI/CD)   │
└──────┬──────────────┘
       │
       ├─► syft/trivy/cdxgen → SBOM/CBOM/VEX
       │
       v
┌─────────────────────┐
│  TechFacts CLI      │
│  (tf-generate)      │
└──────┬──────────────┘
       │
       ├─► TechFacts Artifact (JSON)
       ├─► CycloneDX Attestation (in-toto)
       │
       v
┌─────────────────────────────────────────┐
│  Ecosystem Tools                        │
├─────────────────────────────────────────┤
│  • Dependency-Track (SBOM analysis)     │
│  • GUAC (supply chain graph)            │
│  • Trivy (vulnerability scanning)       │
│  • Rekor (transparency log)             │
│  • Sigstore (signature verification)    │
└─────────────────────────────────────────┘
```

---

## CycloneDX Attestation Export

### What is a CycloneDX Attestation?

TechFacts exports validation results as **in-toto Statements** with a CycloneDX attestation predicate type. The sections below show how to hand the file to these tools. TechFacts does not test ingestion with any of them, so check each tool's documentation for the predicate types it accepts:

- Dependency-Track (SBOM platform)
- GUAC (Graph for Understanding Artifact Composition)
- Sigstore/Rekor (transparency log)

### Attestation Structure

This output is cut from a real run on `examples/templates/gold-standard-full-coverage.json`. See [features/cyclonedx-attestation-export.md](features/cyclonedx-attestation-export.md) for the full example and field sources.

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "Acme Industrial Systems/EdgeGuard X9 Industrial Edge Controller:5.4.2 (Ubuntu 22.04 LTS)",
      "digest": {
        "sha256": "6505295943c2f5475b61086cd3a9a194229552173ddf0e12238639186e985fa1"
      }
    }
  ],
  "predicateType": "https://cyclonedx.org/attestation/v1",
  "predicate": {
    "attestationType": "techfacts-baseline-validation",
    "timestamp": "2026-12-03T03:53:56.978804+00:00",
    "techfacts_version": "1.0",
    "product": {
      "name": "EdgeGuard X9 Industrial Edge Controller",
      "version": "5.4.2 (Ubuntu 22.04 LTS)",
      "vendor": "Acme Industrial Systems"
    },
    "baselines": [
      {
        "id": "TF_CORE_V1",
        "version": "3.0.0",
        "compliance_status": "COMPLIANT",
        "passed_controls": 5,
        "failed_controls": 0,
        "manual_controls": 0,
        "info_controls": 0,
        "disclosed_controls": 0,
        "total_controls": 5
      }
    ],
    "bom_metadata": {
      "total_boms": 7,
      "bom_types": [
        {"type": "SBOM", "count": 1}
      ],
      "sbom_components": 11,
      "total_vulnerabilities": 6,
      "critical_vulnerabilities": 1,
      "high_vulnerabilities": 2,
      "medium_vulnerabilities": 3,
      "low_vulnerabilities": 0
    },
    "cryptographic_assets": {
      "total_certificates": 5,
      "expired_certificates": 0
    },
    "signatures": [
      {
        "role": "vendor",
        "signer": "Acme Industrial Systems",
        "algorithm": "Ed25519",
        "timestamp": "2026-12-03T03:53:56+00:00",
        "keyid": "c665130ea15c5c0393dd040ec22d0f25ac9438dd64d19b07e2afb2c564182d4f",
        "sig_preview": "1rtvnip/Fzj5+MMw..."
      }
    ]
  }
}
```

The subject digest is the SHA-256 of the artifact without `meta.signatures`, not the digest of a BOM file. The `bom_types` and `baselines` lists are cut to one entry here.

### Generating Attestations

```bash
# Export attestation alongside artifact
tf-generate \
  --bom-file sbom.json \
  --baseline TF_CORE_V1 \
  --no-interactive \
  --output artifact.json \
  --export-cyclonedx attestation.json

# Verify attestation structure
jq '.predicateType' attestation.json
# Output: "https://cyclonedx.org/attestation/v1"
```

---

## Dependency-Track Integration

### What is Dependency-Track?

[Dependency-Track](https://dependencytrack.org/) is an open-source SBOM analysis platform that provides:

- Vulnerability intelligence (NVD, OSV, VulnDB)
- License compliance analysis
- Policy violations and risk scoring
- API-driven SBOM ingestion

### Integration Workflow

```bash
# 1. Generate TechFacts artifact with SBOM
tf-generate \
  --bom-file sbom.json \
  --baseline TF_CORE_V1 \
  --no-interactive \
  --output artifact.json \
  --export-cyclonedx attestation.json

# 2. Upload SBOM to Dependency-Track
curl -X PUT "https://dtrack.example.com/api/v1/bom" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" \
  -H "Content-Type: application/json" \
  -d @sbom.json

# 3. Upload TechFacts attestation as metadata
PROJECT_UUID=$(curl -s "https://dtrack.example.com/api/v1/project/lookup?name=MyDevice" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" | jq -r '.uuid')

curl -X POST "https://dtrack.example.com/api/v1/project/${PROJECT_UUID}/property" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" \
  -H "Content-Type: application/json" \
  -d '{
    "groupName": "TechFacts",
    "propertyName": "baseline_compliance",
    "propertyValue": "TF_CORE_V1: COMPLIANT (5/5 passed)"
  }'

# 4. Query Dependency-Track for findings
curl -s "https://dtrack.example.com/api/v1/project/${PROJECT_UUID}/findings" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" | jq '.findings[] | select(.severity == "CRITICAL")'
```

### Policy Enforcement Example

Create Dependency-Track policy that requires TechFacts attestation:

```json
{
  "name": "TechFacts Baseline Required",
  "operator": "ALL",
  "violationState": "FAIL",
  "conditions": [
    {
      "subject": "PROJECT_PROPERTY",
      "operator": "MATCHES",
      "value": "TechFacts.baseline_compliance=.*COMPLIANT.*"
    }
  ]
}
```

---

## GUAC Integration

### What is GUAC?

[GUAC](https://guac.sh/) (Graph for Understanding Artifact Composition) is a security metadata aggregation system that:

- Builds supply chain knowledge graphs
- Links SBOMs, VEX, SLSA attestations, and vulnerability data
- Enables graph queries across the software supply chain

### Integration Workflow

```bash
# 1. Start GUAC collector
guacone collect files --service-poll \
  --path /path/to/artifacts

# 2. Generate TechFacts artifact and attestation
tf-generate \
  --bom-file sbom.json \
  --baseline TF_CORE_V1 \
  --no-interactive \
  --output artifact.json \
  --export-cyclonedx attestation.json

# 3. Move artifacts to GUAC collection path
cp sbom.json attestation.json /path/to/artifacts/

# 4. Query GUAC for supply chain graph
guacone query path \
  --search-depth 10 \
  --start-purl "pkg:oci/myvendor/device@1.0"

# 5. Check vulnerability status
guacone query vuln \
  --purl "pkg:oci/myvendor/device@1.0" \
  --output json
```

---

## Trivy Integration

### What is Trivy?

[Trivy](https://trivy.dev/) is a security scanner that supports:

- Container image scanning
- Filesystem scanning
- SBOM generation (CycloneDX/SPDX)
- VEX document creation

### Integration Workflow

```bash
# 1. Scan image and generate SBOM
trivy image --format cyclonedx \
  --output sbom.json \
  myvendor/device:1.0

# 2. Generate VEX for known vulnerabilities
trivy image --format cyclonedx \
  --scanners vuln \
  --output vex.json \
  myvendor/device:1.0

# 3. Validate with TechFacts
tf-generate \
  --bom-file sbom.json \
  --bom-file vex.json \
  --baseline TF_CORE_V1 \
  --baseline TF_VEX_VALIDATION_V1 \
  --no-interactive \
  --output artifact.json \
  --export-cyclonedx attestation.json
```

---

## Rekor Transparency Log

### What is Rekor?

[Rekor](https://github.com/sigstore/rekor) is a tamper-proof transparency log for software supply chain metadata. It's part of the Sigstore project and provides:

- Immutable audit log for attestations
- Public verifiability without centralized trust
- Integration with cosign for signature verification

### Integration Workflow

```bash
# 1. Generate a signed TechFacts artifact (the signature goes in meta.signatures)
tf-generate \
  --bom-file sbom.json \
  --baseline TF_CORE_V1 \
  --no-interactive \
  --key-file private-key.pem \
  --output artifact.json \
  --export-cyclonedx attestation.json

# 2. Sign the attestation file with cosign (the attestation has no detached signature)
cosign sign-blob attestation.json \
  --key cosign.key \
  --output-signature attestation.json.sig

# 3. Upload attestation to Rekor
rekor-cli upload \
  --artifact attestation.json \
  --signature attestation.json.sig \
  --public-key cosign.pub \
  --rekor_server https://rekor.sigstore.dev

# 4. Verify attestation in transparency log
UUID=$(rekor-cli search --artifact attestation.json | head -1)
rekor-cli verify --uuid ${UUID} --rekor_server https://rekor.sigstore.dev

```

### Cosign Integration

Use cosign to sign and verify attestations:

```bash
# Sign attestation with cosign
cosign sign-blob attestation.json \
  --key cosign.key \
  --output-signature attestation.json.sig

# Upload to Rekor
rekor-cli upload \
  --artifact attestation.json \
  --signature attestation.json.sig \
  --public-key cosign.pub

# Verify with cosign
cosign verify-blob attestation.json \
  --signature attestation.json.sig \
  --key cosign.pub \
  --insecure-ignore-tlog=false
```

---

## Complete Integration Examples

### Example 1: Full CI/CD Pipeline with Ecosystem Tools

```yaml
# .github/workflows/techfacts-sbom-pipeline.yml
name: TechFacts SBOM Validation Pipeline

on:
  push:
    branches: [main]
  release:
    types: [created]

jobs:
  sbom-validation:
    runs-on: ubuntu-latest
    steps:
      # Step 1: Generate SBOMs with multiple tools
      - name: Generate SBOM with Syft
        run: |
          syft scan docker:${{ env.IMAGE_NAME }}:${{ env.VERSION }} \
            -o cyclonedx-json > sbom-syft.json

      - name: Generate CBOM with cdxgen
        run: |
          cdxgen -r --evidence -o cbom.json

      - name: Generate VEX with Trivy
        run: |
          trivy image --format cyclonedx --scanners vuln \
            --output vex.json ${{ env.IMAGE_NAME }}:${{ env.VERSION }}

      # Step 2: Validate with TechFacts
      - name: Run TechFacts Validation
        run: |
          tf-generate \
            --bom-file sbom-syft.json \
            --bom-file cbom.json \
            --bom-file vex.json \
            --baseline TF_CORE_V1 \
            --baseline TF_CRYPTO_ASSURANCE_V1 \
            --baseline TF_VEX_VALIDATION_V1 \
            --no-interactive \
            --output techfacts-artifact.json \
            --export-cyclonedx attestation.json \
            --key-file ${{ secrets.SIGNING_KEY }}

      # Step 3: Upload to Dependency-Track
      - name: Upload SBOM to Dependency-Track
        run: |
          curl -X PUT "${{ secrets.DTRACK_URL }}/api/v1/bom" \
            -H "X-Api-Key: ${{ secrets.DTRACK_API_KEY }}" \
            -H "Content-Type: application/json" \
            -d @sbom-syft.json

      # Step 4: Ingest to GUAC
      - name: Upload to GUAC
        run: |
          cp sbom-syft.json attestation.json ${{ env.GUAC_INGEST_PATH }}/

      # Step 5: Sign the attestation and log it to Rekor
      - name: Upload attestation to Rekor
        run: |
          cosign sign-blob attestation.json \
            --key cosign.key \
            --output-signature attestation.json.sig
          rekor-cli upload \
            --artifact attestation.json \
            --signature attestation.json.sig \
            --public-key cosign.pub \
            --rekor_server https://rekor.sigstore.dev
```

### Example 2: Vendor Release Process

```bash
#!/bin/bash
# vendor-release.sh - Complete TechFacts + SBOM ecosystem workflow

set -e

PRODUCT="industrial-gateway"
VERSION="1.0.0"
IMAGE="vendor/${PRODUCT}:${VERSION}"

echo "=== TechFacts Release Pipeline ==="

# 1. Build and scan image
echo "1. Building container image..."
docker build -t ${IMAGE} .

# 2. Generate SBOMs
echo "2. Generating SBOMs..."
syft scan docker:${IMAGE} -o cyclonedx-json > sbom.json
cdxgen --type docker --evidence -o cbom.json
trivy image --format cyclonedx --scanners vuln --output vex.json ${IMAGE}

# 3. Validate with TechFacts
echo "3. Running TechFacts validation..."
tf-generate \
  --bom-file sbom.json \
  --bom-file cbom.json \
  --bom-file vex.json \
  --baseline TF_CORE_V1 \
  --baseline TF_CRYPTO_ASSURANCE_V1 \
  --baseline TF_VEX_VALIDATION_V1 \
  --baseline TF_NETWORK_INTENT_V1 \
  --no-interactive \
  --output techfacts-artifact.json \
  --export-cyclonedx attestation.json \
  --export-label techfacts-label.html \
  --key-file signing-key.pem

# 4. Check compliance status
COMPLIANCE=$(jq -r '.meta.baseline_standards | join(", ")' techfacts-artifact.json)
echo "✓ Compliance: ${COMPLIANCE}"

# 5. Upload to Dependency-Track
echo "4. Uploading to Dependency-Track..."
PROJECT_UUID=$(curl -s "${DTRACK_URL}/api/v1/project/lookup?name=${PRODUCT}" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" | jq -r '.uuid')

curl -X PUT "${DTRACK_URL}/api/v1/bom" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" \
  -H "Content-Type: application/json" \
  -d @sbom.json

# 6. Publish to GUAC
echo "5. Publishing to GUAC..."
cp sbom.json cbom.json vex.json attestation.json /guac/ingest/

# 7. Sign the attestation with cosign and log it to Rekor
echo "6. Logging to Rekor transparency log..."
cosign sign-blob attestation.json \
  --key cosign.key \
  --output-signature attestation.json.sig
rekor-cli upload \
  --artifact attestation.json \
  --signature attestation.json.sig \
  --public-key cosign.pub \
  --rekor_server https://rekor.sigstore.dev

# 8. Publish artifacts to CDN
echo "7. Publishing release artifacts..."
aws s3 cp techfacts-artifact.json \
  s3://vendor-artifacts/${PRODUCT}/${VERSION}/techfacts-artifact.json
aws s3 cp attestation.json \
  s3://vendor-artifacts/${PRODUCT}/${VERSION}/attestation.json
aws s3 cp techfacts-label.html \
  s3://vendor-artifacts/${PRODUCT}/${VERSION}/index.html

echo "=== Release Complete ==="
echo "Artifacts:"
echo "  - TechFacts Artifact: https://vendor-artifacts.example.com/${PRODUCT}/${VERSION}/techfacts-artifact.json"
echo "  - CycloneDX Attestation: https://vendor-artifacts.example.com/${PRODUCT}/${VERSION}/attestation.json"
echo "  - TechFacts Label: https://vendor-artifacts.example.com/${PRODUCT}/${VERSION}/index.html"
```

### Example 3: Buyer Validation Workflow

```bash
#!/bin/bash
# buyer-validate.sh - Validate vendor TechFacts artifacts

VENDOR_URL="https://vendor-artifacts.example.com/industrial-gateway/1.0.0"

echo "=== TechFacts Buyer Validation ==="

# 1. Download vendor artifacts
echo "1. Downloading vendor artifacts..."
wget ${VENDOR_URL}/techfacts-artifact.json
wget ${VENDOR_URL}/attestation.json

# 2. Verify the signatures in meta.signatures
echo "2. Verifying signature..."
tf-verify techfacts-artifact.json --public-key vendor-public-key.pem

# 3. Check the attestation in Rekor (if the vendor logged it)
echo "3. Checking transparency log..."
UUID=$(rekor-cli search --artifact attestation.json | head -1)
rekor-cli verify --uuid ${UUID}

# 4. Check compliance status
echo "4. Checking baseline compliance..."
BASELINES=$(jq -r '.meta.baseline_standards | join(", ")' techfacts-artifact.json)
ASSURANCE=$(jq -r '.meta.assurance_level' techfacts-artifact.json)

echo "  Baselines: ${BASELINES}"
echo "  Assurance Level: ${ASSURANCE}"

# 5. Extract key security attributes
echo "5. Security posture summary:"
jq '.components[0].security_profiles | {
  network_required: .connectivity.network_required,
  tls_enforced: .security.tls_enforced,
  remote_logging: .observability.supports_remote_logging
}' techfacts-artifact.json

# 6. Query GUAC for supply chain context
echo "6. Querying supply chain graph..."
guacone query path \
  --start-purl "pkg:oci/vendor/industrial-gateway@1.0.0" \
  --search-depth 5

# 7. Check Dependency-Track findings
echo "7. Checking vulnerability findings..."
curl -s "${DTRACK_URL}/api/v1/project/lookup?name=industrial-gateway" \
  -H "X-Api-Key: ${DTRACK_API_KEY}" | \
  jq '.metrics | {
    critical: .critical,
    high: .high,
    riskScore: .inheritedRiskScore
  }'

echo "=== Validation Complete ==="
```

---

## Best Practices

### 1. Multi-Tool SBOM Generation

Don't rely on a single tool - use multiple SBOM generators:

- **Syft:** Best for container images
- **Trivy:** Vulnerability data
- **cdxgen:** Source code and dependency analysis
- **ORT:** License compliance and multi-repo projects

`tf-generate` reads one SBOM for each artifact and stops when it gets two. Combine the tools' results for one build into one SBOM before you pass it to `tf-generate`. For parts of a product that you build and ship separately, generate a separate artifact for each part.

### 2. Continuous Validation

Run TechFacts validation on every build:

```yaml
# Pre-commit hook
tf-generate \
  --bom-file sbom.json \
  --baseline TF_CORE_V1 \
  --no-interactive \
  --no-sign \
  --output /tmp/techfacts-check.json
```

### 3. Policy Enforcement

Use Dependency-Track and GUAC policies to enforce TechFacts compliance:

- Require TF_CORE_V1 baseline for all production deployments
- Block deployments with failed VEX validation
- Flag attestations where `cryptographic_assets.expired_certificates` is above 0

### 4. Transparency Logging

Log signed attestations to Rekor for public verifiability. See [Rekor Transparency Log](#rekor-transparency-log).

### 5. Artifact Publication

Publish TechFacts artifacts to well-known URLs:

```
https://example.com/.well-known/techfacts/{product}/{version}/
├── techfacts-artifact.json
├── attestation.json
└── techfacts-label.html
```

Vendor, auditor, and buyer signatures live in the artifact's `meta.signatures` list. There are no separate signature files.

---

## Troubleshooting

### Issue: SBOM format not recognized

```bash
# Check SBOM format
jq '.bomFormat' sbom.json
# Expected: "CycloneDX" or check for SPDX

# Convert SPDX to CycloneDX if needed
cyclonedx-cli convert --input-file sbom.spdx.json \
  --output-file sbom.cdx.json --input-format spdx-json
```

### Issue: Artifact signature verification fails

```bash
# Check signature algorithm
jq '.meta.signatures[0].algorithm' techfacts-artifact.json

# Verify every signature against the signer's public key
tf-verify techfacts-artifact.json --public-key public-key.pem
```

### Issue: Dependency-Track rejects SBOM

```bash
# Validate SBOM against CycloneDX schema
cyclonedx-cli validate --input-file sbom.json

# Check BOM serial number is unique
jq '.serialNumber' sbom.json
```

### Issue: GUAC not ingesting attestations

```bash
# Check GUAC collector status
guacone query status

# Manually trigger ingestion
guacone collect files --path /path/to/artifacts --once
```

---

## Next Steps

1. **Read:** [TechFacts Schema Documentation](SCHEMA.md)
2. **Try:** [CLI Guide](CLI_GUIDE.md)
3. **Deploy:** [Vendor Tooling Guide](VENDOR_TOOLING_GUIDE.md)
4. **Contribute:** [Development Guide](DEVELOPMENT.md)

---

**Questions?** Open an issue at https://github.com/walmartlabs/techfacts/issues
