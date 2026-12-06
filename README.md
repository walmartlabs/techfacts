# TechFacts: Device Security Attestation Standard

![Status](https://img.shields.io/badge/Status-1.0.0--rc1-blue)
![Schema](https://img.shields.io/badge/Schema-v1.0-green)
![Baselines](https://img.shields.io/badge/Baselines-8_Active-orange)
![License](https://img.shields.io/badge/License-Apache_2.0-lightgrey)
[![CI](https://github.com/walmartlabs/techfacts/actions/workflows/ci.yml/badge.svg)](https://github.com/walmartlabs/techfacts/actions/workflows/ci.yml)

TechFacts replaces manual security questionnaires with a cryptographically signed, machine-readable attestation file for IT, OT, and IoT devices. Vendors run one command against their existing BOM files and produce a signed JSON artifact that procurement teams, network engineers, and security analysts can each consume at their required level of detail.

---

## The Problem

Procurement teams buy complex devices based on marketing materials and vendor-completed spreadsheets. Security questionnaires are subjective, manually entered, and stale the moment they're sent. Network engineers get vague answers to basic questions like "what ports does this device need?" and end up opening broad firewall rules as a workaround. There is no standard format, no verification mechanism, and no way to detect when a vendor silently changes their network requirements between firmware releases.

---

## Core Concepts

### Silence is Compliance

TechFacts reports deviations, not confirmations. A vendor validates against a baseline and documents only the controls where their product falls short, with justifications and mitigations for each. Security teams see what matters immediately: the gaps, their risk level, and the vendor's response. Passing controls are implied by the baseline ID in the artifact.

### BOM-First Validation

TechFacts does not scan running systems. Vendors generate BOM files with their existing tools (syft, trivy, cdxgen) and pass those files to `tf-generate`. The tool loads them, validates them against the selected baselines, and produces a signed artifact. Seven BOM types are supported: SBOM (CycloneDX/SPDX), CBOM, VEX (CycloneDX/CSAF/OpenVEX), HBOM, MBOM, SaaSBOM, and OBOM.

### Fractal Resolution

The same artifact serves different audiences at different levels of detail:

| Stakeholder | Focus | Example |
| :--- | :--- | :--- |
| Executive | Pass/fail summary | Compliance score, deviation count |
| NetOps | Port and protocol table | Ingress/egress rules for firewall automation |
| Security | Cryptographic posture, kernel flags | Cipher inventory, secure boot status |
| Procurement | HTML label | One-page vendor security facts sheet |

---

## Quick Start

### Installation

TechFacts needs Python 3.11.4 or later (3.11, 3.12 and 3.13 are tested).

```bash
pip install techfacts
```

To work from a clone of the repository instead:

```bash
git clone https://github.com/walmartlabs/techfacts.git
cd techfacts

python3 -m venv venv-techfacts
source venv-techfacts/bin/activate

pip install -e .

# Confirm the tools installed
tf-generate --version
tf-baselines list
```

### Option A: Browser Wizard (recommended for first-time setup)

`tf-wizard` serves the wizard page that ships in the package, so either install above works from any directory.

The wizard walks through all template fields in a guided browser interface and exports a completed Markdown template you can run directly with `tf-generate`.

```bash
tf-wizard              # Serves on http://127.0.0.1:8321 and opens your browser
tf-wizard --port 9000  # Custom port
tf-wizard --no-browser # Start the server and print its address, with its token
```

Alternatively, open `docs/wizard/index.html` from a clone in a browser. The form and the template export work without the server. Generate Label runs Pyodide from `docs/wizard/pyodide/`, which browsers that block `file://` fetches refuse to load; serve `docs/wizard` over HTTP or use `tf-wizard` for labels.

### Option B: Generate from template directly

```bash
# Initialize a workspace with keys and a starter template
tf-init

# Edit the generated template to fill in your product details
# (or use tf-wizard to create the template interactively)

# Generate the artifact against all baselines
tf-generate --input techfacts-template.md --all-baselines --no-interactive --no-sign

# Generate with BOM files for deeper validation
tf-generate \
  --input techfacts-template.md \
  --all-baselines \
  --no-interactive \
  --no-sign \
  -B sbom.json \
  -B vex.json

# Export the HTML label alongside the artifact
tf-generate \
  --input techfacts-template.md \
  --all-baselines \
  --no-interactive \
  --export-label artifact.html \
  --output artifact.json
```

### CI/CD Pipeline

```bash
# Generate SBOM with syft
syft scan docker:myapp:${VERSION} -o cyclonedx-json > sbom.json

# Generate VEX with grype (optional)
grype sbom:sbom.json -o cyclonedx-vex > vex.json

# Generate and sign the TechFacts artifact (private key from your CI secrets)
tf-generate \
  --input vendor-template.md \
  --all-baselines \
  --no-interactive \
  -B sbom.json \
  -B vex.json \
  --key-file "${SIGNING_KEY_PATH}" \
  --export-label artifact.html \
  --output techfacts-artifact.json

# Validate, and check the signature against the public key you publish
tf-validate techfacts-artifact.json --public-key techfacts-public.pem
```

---

## CLI Tools

| Command | Purpose |
| :--- | :--- |
| `tf-init` | Initialize a workspace with keys, directory structure, and a starter template |
| `tf-generate` | Aggregate BOM files and vendor template into a signed artifact |
| `tf-validate` | Check an artifact against the schema and verify its signatures against trusted public keys (`--public-key`) |
| `tf-sign` | Add a vendor, auditor, buyer or other party signature to an artifact |
| `tf-verify` | Check every signature against trusted public keys, with role and age policies |
| `tf-validate-template` | Validate a vendor template before running `tf-generate` |
| `tf-wizard` | Start the browser-based template wizard |
| `tf-export` | Export compliance badges and summary cards from an artifact |
| `tf-baselines` | Explore baselines: list, show details, compare, and get recommendations |
| `tf-convert` | Convert a vendor template between Markdown and JSON |
| `tf-demo` | Generate a sample artifact and HTML label with no input files |

### tf-generate flags

```bash
# Template input (Markdown recommended, JSON supported)
tf-generate --input template.md

# Bundle input: .zip created by tf-wizard (template + BOMs pre-packaged)
tf-generate --input bundle.zip --all-baselines --no-interactive --no-sign

# Baseline selection
tf-generate --all-baselines                          # Load all from registry
tf-generate --baseline TF_CORE_V1                   # Single baseline
tf-generate -b TF_CORE_V1 -b TF_CRYPTO_ASSURANCE_V1 # Multiple

# BOM files (type auto-detected)
tf-generate -B sbom.json -B cbom.json -B vex.json
tf-generate --auto-discover                          # Scan current directory for *.sbom.json, *.vex.json, etc.

# Output
tf-generate --output artifact.json
tf-generate --export-label artifact.html

# Non-interactive (CI/CD)
tf-generate --no-interactive --no-sign
```

---

## Baselines

Baselines define the controls that `tf-generate` validates against. They live in `src/techfacts/registry/core/` as JSON files and load at runtime. The eight baselines hold 50 controls in total. The `--all-baselines` flag loads every non-deprecated baseline from the registry.

| Baseline ID | Version | Controls | Focus |
| :--- | :--- | :--- | :--- |
| `TF_CORE_V1` | 3.0.0 | 5 | Software updates, vulnerability disclosure, SBOM, VEX and CBOM publication |
| `TF_CRYPTO_ASSURANCE_V1` | 1.0.0 | 5 | Cryptographic inventory validation (cipher strength, key storage, algorithm hygiene) |
| `TF_VEX_VALIDATION_V1` | 1.0.0 | 4 | Vulnerability exploitability verification (VEX freshness, KEV status, patch SLA) |
| `TF_NETWORK_INTENT_V1` | 1.0.0 | 9 | Network transparency (port documentation, egress control, data classification alignment) |
| `TF_NETWORK_INFRASTRUCTURE_V1` | 1.0.0 | 5 | Layer 3/4 requirements (IP assignment, DHCP, MTU, QoS, multicast, DNS) |
| `TF_IEC62443_SL_V1` | 1.0.0 | 10 | IEC 62443-4-2 Security Level Capability scoring across 7 Foundational Requirements |
| `TF_IDENTITY_ACCESS_V1` | 1.0.0 | 6 | Identity and access management controls |
| `TF_LIFECYCLE_V1` | 1.0.0 | 6 | Operational security and update lifecycle controls |

### IEC 62443 Security Level Scoring

`TF_IEC62443_SL_V1` maps TechFacts security profile data to IEC 62443-4-2 Component Requirements across FR1 through FR7. It computes an attestation-based SL-C (Security Level Capability) score from SL 0 to SL 4 per Foundational Requirement. The overall SL-C is the minimum across all seven FRs, and the artifact identifies the limiting FR.

```bash
tf-generate --input template.md --baseline TF_IEC62443_SL_V1 --no-sign
```

This produces an SL-C breakdown per FR in the artifact and HTML label. The score is attestation-based, not lab-certified.

---

## Output Artifacts

### JSON artifact

The primary output. Contains the product identity, the baseline IDs in `meta.baseline_standards`, documented deviations under each component (with justification and mitigation for each), BOM references, and the signatures in `meta.signatures`. Use `tf-validate --public-key` or `tf-verify` to check the signatures.

A deviation entry looks like this:

```json
{
  "id": "TF_CORE_V1-TF-CORE-007",
  "requirement": "The device must support a secure (signed) mechanism for Over-the-Air (OTA) updates.",
  "status": "NON_COMPLIANT",
  "justification": "Air-gapped deployment prohibits internet access",
  "mitigation": "Monthly USB update with dual-signature verification",
  "risk_level": "ACCEPTED_MEDIUM"
}
```

### HTML label

A procurement-friendly "Nutrition Facts" page generated with `--export-label`. Renders the same artifact data as an executive summary, security critical items table, vulnerability list, and network exposure table. All eight security profiles are included when populated.

---

## Security Profiles

TechFacts captures eight profiles per component:

| Profile | Contents |
| :--- | :--- |
| `ConnectivityProfile` | Ingress/egress rules with port, protocol, purpose, auth method, data classification |
| `SecurityProfile` | Default password status, root login, storage encryption, secure boot, authentication, TLS, firewall |
| `PhysicalProfile` | Tamper evidence, console access, physical port exposure |
| `ObservabilityProfile` | Log formats, syslog destinations, SNMP configuration |
| `LifecycleProfile` | BOM references, update mechanism, EOL date, rollback support, suppliers |
| `CloudProfile` | SaaS dependencies, data residency, third-party service inventory |
| `AITransparencyProfile` | Model provenance, training data lineage, inference endpoint inventory |
| `ComplianceProfile` | Certifications, regulatory alignment, security contact, vulnerability disclosure policy |

---

## Vendor Workflow

1. Install TechFacts and run `tf-init` to create a workspace with keys and a starter template.
2. Use `tf-wizard` or fill in `techfacts-template.md` with your product details, network requirements, and BOM file paths.
3. Generate BOM files with your tooling of choice (syft, trivy, cdxgen) and place them alongside your template.
4. Run `tf-generate --input template.md --all-baselines --no-interactive`.
5. Review the deviations in the console output and artifact. Document justifications for any FAIL results.
6. Sign the artifact with your private key (`tf-generate --key-file`, or `tf-sign --key` afterward) and publish it with your product release, or host it at `example.com/.well-known/techfacts/product-vX.Y.json`.

See [SKILL.md](./SKILL.md) for the AI-assisted vendor interview workflow. Any major AI assistant (Claude, ChatGPT, Copilot, Cursor) can guide a vendor through template completion using that skill.

---

## Enterprise Workflow

1. Add a procurement clause requiring a TechFacts artifact with the product delivery.
2. Run `tf-verify artifact.json --public-key vendor=vendor-public.pem` to check the vendor signature. To require an audit signature, add the auditor's key as `--public-key auditor=auditor-public.pem`.
3. Review the HTML label for deviations and risk levels.
4. Extract `security_profiles.connectivity.network_requirements` from each component to generate draft firewall change requests.
5. Import the referenced SBOM into Dependency-Track or a similar tool for ongoing vulnerability tracking.

---

## Regulatory Alignment

| Standard | Coverage |
| :--- | :--- |
| NIS2 Article 21 | Supply chain security measures (MBOM support) |
| Cyber Resilience Act | Security by design, SBOM disclosure, vulnerability handling |
| EO 14028 | SBOM for software bill of materials |
| IEC 62443-4-2 | Attestation-based SL-C scoring via `TF_IEC62443_SL_V1` |
| NIST 800-53 | `TF-IAM-004` cites NIST 800-53 AC-12 in its `refs` |
| EU AI Act | `AITransparencyProfile` for AI-enabled devices |
| GDPR | `CloudProfile` for data residency and third-party processor inventory |

---

## Documentation

### Guides

- [QUICKSTART.md](./docs/QUICKSTART.md) — First artifact in under 15 minutes
- [CLI_GUIDE.md](./docs/CLI_GUIDE.md) — Complete command reference
- [WORKFLOW.md](./docs/WORKFLOW.md) — Vendor and enterprise integration workflow
- [VENDOR_TOOLING_GUIDE.md](./docs/VENDOR_TOOLING_GUIDE.md) — BOM generation tool selection and configuration
- [INTERACTIVE_MODE.md](./docs/INTERACTIVE_MODE.md) — Using tf-generate interactively

### Reference

- [SCHEMA_GUIDE.md](./docs/SCHEMA_GUIDE.md) — Schema contributor guide (adding profiles, fields, checkers)
- [SCHEMA.md](./docs/SCHEMA.md) — Full schema reference with all field definitions
- [CUSTOM_BASELINES.md](./docs/CUSTOM_BASELINES.md) — Authoring and registering custom baselines

### Ecosystem

- [SBOM_ECOSYSTEM_INTEGRATION.md](./docs/SBOM_ECOSYSTEM_INTEGRATION.md) — Integration with Dependency-Track, GUAC, and SBOM tooling
- [BOM_QUICKSTART.md](./docs/BOM_QUICKSTART.md) — Generating each BOM type with common tooling
- [SBOM Diff Validation](./docs/guides/sbom-diff-validation.md) — Comparing artifacts across firmware versions
- [Multi-Signature Workflow](./docs/guides/multi-signature-workflow.md) — Vendor, auditor, and buyer co-attestation
- [CycloneDX Attestation Export](./docs/features/cyclonedx-attestation-export.md) — Exporting TechFacts results as in-toto attestations
- [DEVELOPMENT.md](./docs/DEVELOPMENT.md) — Contributor setup, testing, and architecture overview

### Vendor Resources

- [SKILL.md](./SKILL.md) — AI agent interview skill for template creation
- [techfacts-template.md](./techfacts-template.md) — Default vendor template (Markdown)
- [techfacts-template.json](./techfacts-template.json) — Default vendor template (JSON, backward compatible)

---

## Project Structure

```
src/techfacts/
├── cli/                # CLI entry points and workflows
│   └── commands/       # tf-generate, tf-wizard
├── models/             # Pydantic v2 models (artifact.py is the schema source of truth)
├── validation/         # Validation engine and per-baseline checker classes
│   └── checkers/       # One checker class per control
├── scoring/            # IEC 62443 SL-C scoring algorithm
├── reporting/          # HTML label renderer (label_generator.py)
├── bom/                # BOM file loaders (SBOM, CBOM, VEX, HBOM, etc.)
├── crypto/             # Ed25519 and RSA-4096 signing over RFC 8785 canonical JSON
└── registry/           # Baseline registry loader
    └── core/           # Baseline definitions (JSON, loaded at runtime)

docs/wizard/            # Standalone browser wizard (index.html)
wizard/                 # Build scripts for the wizard
examples/
├── templates/          # Vendor templates (gold standard, minimal, Moxa, Rockwell, Siemens)
├── bom/                # BOM files for four example products (7 BOM types each)
├── artifacts/          # Generated example artifacts
├── labels/             # HTML labels rendered from the example artifacts
└── ci/                 # GitHub Actions and GitLab pipeline examples
```

---

## License

Code: Apache 2.0. See [LICENSE.txt](./LICENSE.txt) and [NOTICE](./NOTICE).

Documentation: Creative Commons Attribution 4.0 International (CC BY 4.0). See [LICENSE-DOCS](./LICENSE-DOCS).

Contributions, schema updates, and baseline definitions are welcome via pull request.
