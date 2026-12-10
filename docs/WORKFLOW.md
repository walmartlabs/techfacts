# TechFacts Vendor Workflow Guide

## Overview
This guide covers the end-to-end workflow for generating TechFacts artifacts. TechFacts reads pre-generated BOM files (SBOM, HBOM, CBOM, VEX) and vendor-supplied templates to produce validated security artifacts.

## Workflow Phases

### Phase 1: Vendor Creates Base Template
The vendor creates a Markdown template with product identity and design-time security attributes. (JSON templates are still supported for backward compatibility via `tf-convert`.)

**File: `product-template.md`**
```markdown
## Product Identity

- **Vendor:** Acme Robotics
- **Product Name:** Warehouse Bot X1
- **Version:** 2.1.0
- **CPE:** cpe:2.3:h:acme:warehouse_bot:2.1.0:*:*:*:*:*:*:*

## Governance

- **Certifications:** ISO-27001, IEC-62443-4-1
- **Privacy Policy:** https://example.com/privacy
- **SDLC Attestation:** Yes
- **Background Checks:** Yes

## Vulnerability Disclosure

- **Security Contact:** security@example.com
- **Vulnerability Disclosure Policy URL:** https://example.com/.well-known/security.txt
- **PGP Key ID:** 0x1234567890ABCDEF
- **ISO 29147 Compliant:** Yes

## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Type | Auth | Encryption |
|---|---|---|---|---|---|---|---|
| inbound | 443 | TCP | 10.20.0.0/24 | Management API (HTTPS) | WEB_SERVICE | certificate | TLS 1.3 |
| inbound | 8883 | TCP | 10.30.0.0/16 | MQTT/TLS (Telemetry) | TELEMETRY | certificate | TLS 1.3 |
| outbound | 443 | TCP | updates.example.com | Firmware Updates | SOFTWARE_UPDATE | certificate | TLS 1.3 |
| outbound | 123 | UDP | ntp.pool.org | Time Sync (NTP) | TIME_SYNC | none | none |

## Security

- **Authentication Required:** Yes
- **Default Credentials:** No
- **MFA Supported:** Yes
- **MFA Enforced by Default:** Yes
- **SSO Supported:** Yes
- **TLS Enforced:** Yes
- **TLS Versions:** TLSv1.2, TLSv1.3
- **Session Timeout (min):** 15

### Encryption Capabilities

| Encryption Type | Enabled by Default | Algorithm | Key Storage | Key Rotation | FIPS 140 |
|---|---|---|---|---|---|
| at_rest | Yes | AES-256-GCM | tpm | Yes | No |
| in_transit | Yes | TLS 1.3 | tpm | Yes | No |

## Lifecycle

- **EOL Date:** 2031-12-31
- **SBOM:** ./bom/warehouse-bot-sbom.json
- **VEX:** ./bom/warehouse-bot-vex.json

## Compliance

- **Incident Notification Hours:** 72
```

### Phase 2: Generate BOMs and Run TechFacts
The vendor generates BOM files using external tools (syft, grype, etc.), then feeds them to TechFacts alongside the template.

#### Scenario A: Container-Based Products
```bash
# Build container image and generate SBOM
docker build -t acme/warehouse-bot:2.1.0 .
syft scan docker:acme/warehouse-bot:2.1.0 -o cyclonedx-json > sbom.json

# Generate vulnerability data (CycloneDX JSON with a vulnerabilities list)
grype sbom:sbom.json -o cyclonedx-json > vuln.json

# Run TechFacts generation
tf-generate \
  --all-baselines \
  --input product-template.md \
  --sbom sbom.json \
  --vex vuln.json \
  --output techfacts-warehouse-bot-v2.1.0.json \
  --export-label techfacts-warehouse-bot-v2.1.0.html \
  --no-interactive
```

#### Scenario B: Bare Metal / Embedded Systems
```bash
# Generate SBOM from filesystem
syft scan dir:/ -o cyclonedx-json > sbom.json

# Run TechFacts generation with SBOM and hardware BOM
tf-generate \
  --all-baselines \
  --input product-template.md \
  --sbom sbom.json \
  --bom-file hardware-bom.json \
  --output techfacts-warehouse-bot-v2.1.0.json \
  --export-label techfacts-warehouse-bot-v2.1.0.html \
  --no-interactive
```

`--sbom`, `--vex` and `--bom-file` replace the paths in the template's `bom_references`. To use the template paths instead, leave those options out.

### Phase 3: BOM Aggregation
TechFacts parses the supplied BOM files and merges them with the vendor template:
- Extracts package names, versions, and suppliers from SBOM (CycloneDX/SPDX)
- Extracts hardware components from HBOM when provided
- Reads vulnerability data from VEX files (CycloneDX, CSAF or OpenVEX)
- Merges BOM-derived data with vendor-declared attributes from the template

### Phase 4: Validation and Deviation Analysis
TechFacts validates aggregated data against specified baselines (8 baselines, 50 controls with `--all-baselines`):
- Checks each control in the selected baselines against available data
- Reports failed controls (FAIL) with specific reasons
- Flags controls that lack sufficient data for automated checking (MANUAL) and checks that raised an error (ERROR)
- Records each FAIL, MANUAL and ERROR result, and each failed control the vendor disclosed in the template, as a deviation. Passed controls are implied by the baseline ID in `meta.baseline_standards`.
- Calculates per-baseline compliance percentages

### Phase 5: Output Generation
Two artifacts are produced:

1. **Machine-Readable JSON** (`techfacts-warehouse-bot-v2.1.0.json`)
   - Full technical specification with all BOM-derived and vendor-declared data
   - Signed with Ed25519 or RSA-4096 unless you pass `--no-sign`; each signature goes in `meta.signatures`
   - Publishable to `.well-known/techfacts/`
   - Parseable by network policy tools and procurement systems

2. **Human-Readable HTML Label** (`techfacts-warehouse-bot-v2.1.0.html`)
   - Nutrition-label format showing compliance per baseline
   - Lists all components from SBOM/HBOM with versions
   - Shows per-control pass/fail/manual-review status
   - Suitable for RFP attachments

### Phase 6: Publishing & Distribution
```bash
# Vendor publishes to their domain
curl -X PUT https://example.com/.well-known/techfacts/warehouse-bot-v2.1.0.json \
  --data @techfacts-warehouse-bot-v2.1.0.json

# Customers download the vendor's public key and verify the signature
curl -o pubkey.pem https://example.com/.well-known/techfacts/pubkey.pem
tf-verify techfacts-warehouse-bot-v2.1.0.json --public-key pubkey.pem
tf-validate techfacts-warehouse-bot-v2.1.0.json --public-key pubkey.pem
```

## Benefits

Vendors create the template once and re-run TechFacts on each release with updated BOMs. This replaces manual security questionnaires with a repeatable, auditable process.

Customers receive a structured artifact listing every software and hardware component, its version, and its validation status against published baselines. The JSON output can feed directly into network policy tooling or procurement review systems. Multi-baseline results let customers compare products against the same set of controls.

## What TechFacts Provides

- BOM ingestion for 7 types: SBOM (CycloneDX and SPDX), CBOM, VEX (CycloneDX, CSAF, OpenVEX), HBOM, MBOM, SaaSBOM and OBOM
- Multi-baseline validation: 8 active baselines with 50 controls, selected with `-b` or all at once with `--all-baselines`
- IEC 62443-4-2 security level capability scoring from `TF_IEC62443_SL_V1`
- Vendor signatures (Ed25519 or RSA-4096) in `meta.signatures`, plus auditor and buyer signatures with `tf-sign`
- HTML label and executive dashboard (`--export-label`, `--executive-view`)
- CycloneDX attestation, network rules and decision gate exports (`--export-cyclonedx`, `--export-network-rules`, `--export-decision-gate`)
- Template checks with `tf-validate-template` and Markdown/JSON conversion with `tf-convert`

See [CLI_GUIDE.md](CLI_GUIDE.md) for every option and [DECISION_GATE.md](DECISION_GATE.md) for the decision gate export.
