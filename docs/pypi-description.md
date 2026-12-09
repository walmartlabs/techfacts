<!-- python -m techfacts.tools.pypi_readme writes this file from README.md for pypi.org. Edit README.md instead. -->

<h1 align="center">
  <picture>
    <img src="https://github.com/walmartlabs/techfacts/raw/main/docs/assets/banner-light.png" alt="TechFacts: Security nutrition labels for connected devices">
  </picture>
</h1>

<p align="center">
  <a href="https://github.com/walmartlabs/techfacts/actions/workflows/ci.yml"><img src="https://github.com/walmartlabs/techfacts/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/release-1.0.0--rc1-0071dc" alt="Release 1.0.0-rc1">
  <img src="https://img.shields.io/badge/python-3.11_%7C_3.12_%7C_3.13-0071dc" alt="Python 3.11, 3.12 and 3.13">
  <img src="https://img.shields.io/badge/artifact_format-1.0-0071dc" alt="Artifact format 1.0">
  <img src="https://img.shields.io/badge/baselines-8_(50_controls)-0071dc" alt="8 baselines with 50 controls">
  <a href="https://github.com/walmartlabs/techfacts/blob/main/LICENSE.txt"><img src="https://img.shields.io/badge/license-Apache_2.0-0071dc" alt="License: Apache 2.0"></a>
</p>

<p align="center">
  <a href="https://github.com/walmartlabs/techfacts#quick-start">Quick start</a> ·
  <a href="https://github.com/walmartlabs/techfacts#what-a-buyer-gets">Example label</a> ·
  <a href="https://github.com/walmartlabs/techfacts#how-it-works">How it works</a> ·
  <a href="https://github.com/walmartlabs/techfacts#documentation">Documentation</a> ·
  <a href="https://github.com/walmartlabs/techfacts/blob/main/.github/CONTRIBUTING.md">Contributing</a>
</p>

Security questionnaires ask a vendor to describe a device in a spreadsheet, and the answers go stale with the next firmware release. With TechFacts, the vendor fills in a short template that lists the BOM files their build already produces. `tf-generate` checks the template and those files against 50 controls and writes a signed JSON artifact that lists only the controls the device fails. The buyer checks the signature with `tf-verify`, reads a one-page label, and hands the port table to the firewall team.

TechFacts does not connect to the device, and it certifies nothing. The artifact records what the vendor declares and what the BOM files show, under the vendor's signature. `tf-generate` marks every artifact `SELF_ATTESTED` unless the vendor passes `--assurance-level`, so ask for an auditor's co-signature when the vendor's word is not enough.

---

## What a buyer gets

<p align="center">
  <img src="https://github.com/walmartlabs/techfacts/raw/main/docs/assets/label-preview.png" width="720" alt="Top of the HTML label for the Acme EdgeGuard X9 example. It shows the Self-Attested assurance level, 44 of 47 controls passed, 9 inbound ports and 6 outbound endpoints, no default credentials, one critical unpatched CVE and IEC 62443 SL-C level 2.">
</p>
<p align="center"><sub>The top of <a href="https://github.com/walmartlabs/techfacts/blob/main/examples/labels/gold-standard-label.html"><code>examples/labels/gold-standard-label.html</code></a>, built from the Acme EdgeGuard X9 example template and its seven BOM files. Run <code>tf-demo</code> to build a label on your own machine.</sub></p>

Each reader takes a different slice of the same signed file:

| Reader | Uses | To answer |
| :--- | :--- | :--- |
| Procurement | The HTML label | Does this device meet our baselines, and which gaps did the vendor explain? |
| Network team | `security_profiles.connectivity.network_requirements` | Which ports, protocols and endpoints does the device need? |
| Security team | Deviations, VEX status, crypto inventory, IEC 62443 SL-C | What fails, how serious is it, and what did the vendor do about it? |
| Executive | The label summary or a `tf-export` badge | What share of controls pass, and how many deviations stay open? |

---

## How it works

<p align="center">
  <picture>
    <img src="https://github.com/walmartlabs/techfacts/raw/main/docs/assets/flow.png" width="1040" alt="Diagram: a vendor template and BOM files (SBOM, CBOM, VEX, HBOM, MBOM, OBOM, SaaSBOM) feed tf-generate, which checks them against 8 baselines with 50 controls and writes a signed JSON artifact that lists deviations only. Procurement reads the HTML label made from the artifact, firewall teams use its network rules JSON, and security teams check it with tf-verify.">
  </picture>
</p>

1. **Declare.** The vendor fills in the template: product identity, network rules, security answers and the paths to their BOM files. `tf-generate` loads every BOM file the template lists, so you pass no BOM flags.
2. **Check.** `tf-generate` checks the template and the BOM files against the baselines you pick.
3. **Sign.** `tf-generate` signs the RFC 8785 canonical JSON of the artifact with Ed25519 or RSA-4096, then writes the label and any exports you ask for.

### Core concepts

- **Silence is compliance.** The artifact lists deviations, not passes. A control that passes leaves no entry, because the baseline ID in `meta.baseline_standards` implies it.
- **BOM-first.** TechFacts reads the BOM files that tools such as syft, trivy, grype and cdxgen already write. It does not scan or log in to a running system.
- **Fractal resolution.** One file serves each reader at their own level of detail, as the table above shows.

A control that fails, needs a manual check or raises an error becomes a deviation. In interactive mode, `tf-generate` asks the vendor for a risk level and a justification, plus a mitigation for `ACCEPTED_MEDIUM` and `CRITICAL` risks:

```json
{
  "id": "TF_CORE_V1-TF-CORE-007",
  "requirement": "The device must support a secure (signed) mechanism for Over-the-Air (OTA) updates. Validated from SBOM metadata (update_mechanism field) and CBOM (signature verification capabilities).",
  "status": "NON_COMPLIANT",
  "justification": "Air-gapped deployment prohibits internet access",
  "mitigation": "Monthly USB update with dual-signature verification",
  "risk_level": "ACCEPTED_MEDIUM"
}
```

With `--no-interactive`, each deviation gets the justification `Auto-generated: Review required` and the risk level `UNASSESSED`. A gap the vendor lists under `## Disclosures` in the template becomes a deviation that carries the vendor's reason and mitigation, also with risk level `UNASSESSED`.

---

## Quick start

TechFacts needs Python 3.11.4 or later; CI tests 3.11, 3.12 and 3.13. This release, 1.0.0rc1, is a release candidate; pip installs it without `--pre` while no final release exists:

```bash
pip install techfacts
tf-demo    # writes a sample artifact and label to ./techfacts-demo
```

Open `techfacts-demo/demo-label.html` in a browser. `tf-demo` signs the sample with `~/.techfacts/keys/ed25519-private.pem` and creates that key on first use.

### Your first artifact

```bash
tf-init --minimal    # signing keys, a bom/ folder and a starter template
```

`tf-init` asks whether to add an RSA-4096 key pair; press Enter to skip it. Replace the `TODO` values in `techfacts-template.md`, then put an SBOM at the path the template's Lifecycle section names:

```bash
syft scan dir:/path/to/your/product -o cyclonedx-json > bom/product-sbom.json
tf-validate-template techfacts-template.md
tf-generate --input techfacts-template.md --all-baselines --no-interactive --no-sign \
  --export-label artifact.html --output artifact.json
```

`--no-sign` skips the signature while you iterate. `tf-generate` warns about each BOM file it cannot find, and stops when it finds none.

### Sign a release

```bash
tf-generate --input techfacts-template.md --all-baselines --no-interactive \
  --key-file .techfacts/keys/ed25519-private.pem \
  --export-label artifact.html --output artifact.json

tf-verify artifact.json --public-key vendor=.techfacts/keys/ed25519-public.pem
```

Publish `artifact.json`, the label and `ed25519-public.pem` with the release, for example under `/.well-known/techfacts/` on your website. Buyers run the same `tf-verify` command with your public key. If you pass neither `--key-file` nor `--no-sign`, `tf-generate` signs with the default key in `~/.techfacts/keys/`.

### Other ways to start

- **Browser wizard.** `tf-wizard` serves the wizard page that ships in the package on `http://127.0.0.1:8321` and opens it in your browser with a token for this run (`--port` picks another port, `--no-browser` prints the address instead). The wizard walks through every template section and exports a Markdown template, or a `.zip` bundle of the template and BOM files that `tf-generate --input` reads. In a clone you can also open `docs/wizard/index.html` straight from disk: the form and the template export work, but Generate Label loads the Pyodide runtime from `docs/wizard/pyodide/`, which browsers that block `file://` fetches refuse to load. Use `tf-wizard` for labels.
- **AI-assisted interview.** [SKILL.md](https://github.com/walmartlabs/techfacts/blob/main/SKILL.md) is an interview script that an AI assistant can follow to fill in the template with you.
- **From a clone.**

  ```bash
  git clone https://github.com/walmartlabs/techfacts.git
  cd techfacts
  python3 -m venv venv-techfacts
  source venv-techfacts/bin/activate
  pip install -e .
  tf-generate --version
  ```

---

## CI/CD

```bash
syft scan docker:myapp:${VERSION} -o cyclonedx-json > sbom.json
grype sbom:sbom.json -o cyclonedx-json > vex.json    # CycloneDX with a vulnerabilities list

tf-generate \
  --input vendor-template.md \
  --all-baselines \
  --no-interactive \
  -B sbom.json \
  -B vex.json \
  --key-file "${SIGNING_KEY_PATH}" \
  --export-label techfacts-label.html \
  --output techfacts-artifact.json

tf-verify techfacts-artifact.json --public-key "vendor=${PUBLIC_KEY_PATH}"
```

[examples/ci](https://github.com/walmartlabs/techfacts/blob/main/examples/ci/README.md) has GitHub Actions and GitLab templates that build, sign, check and publish an artifact for every version tag.

---

## CLI tools

| Command | What it does |
| :--- | :--- |
| `tf-init` | Create signing keys, a `bom/` folder and example artifacts; `--minimal` writes a starter template in place of the examples, and `--type` writes only a template |
| `tf-generate` | Check a template and its BOM files against baselines, then write the signed artifact, the label and any exports |
| `tf-validate` | Check an artifact against the schema and the baseline registry, and its signatures with `--public-key` |
| `tf-sign` | Add a vendor, auditor, buyer, integrator or third-party signature to an artifact |
| `tf-verify` | Check every signature against public keys you trust, with role and age rules |
| `tf-validate-template` | Check a vendor template before you run `tf-generate` |
| `tf-wizard` | Fill in a template in your browser |
| `tf-export` | Make a compliance badge (SVG or PNG) or a summary card (HTML or PNG) from an artifact |
| `tf-baselines` | List, show, compare and recommend baselines |
| `tf-convert` | Convert a template between Markdown and JSON |
| `tf-demo` | Build a sample artifact and label with no input files |

To compare two artifacts, run `python -m techfacts.cli.diff artifacts OLD.json NEW.json`. The [Artifact Diff Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/guides/sbom-diff-validation.md) covers its options.

### tf-generate options

```bash
# Input: a Markdown template (recommended), a JSON template, or a .zip or .tar.gz bundle from tf-wizard
tf-generate --input template.md

# Baselines
tf-generate --all-baselines                           # every non-deprecated baseline in the registry
tf-generate --baseline TF_CORE_V1                     # one baseline
tf-generate -b TF_CORE_V1 -b TF_CRYPTO_ASSURANCE_V1   # several

# BOM files: the template's bom_references, or these options (tf-generate detects each file's type)
tf-generate -B sbom.json -B cbom.json -B vex.json
tf-generate --auto-discover                           # *.sbom.json, *.vex.json and similar in the current directory

# Outputs
tf-generate --output artifact.json --export-label artifact.html

# CI: no prompts, no signature
tf-generate --no-interactive --no-sign
```

---

## Outputs

| Output | Command | What it holds |
| :--- | :--- | :--- |
| Artifact (JSON) | `tf-generate --output FILE` | Product identity, security profiles, deviations, BOM references and signatures, in the format [`docs/schemas/v1.0/artifact.json`](https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json) defines |
| HTML label | `tf-generate --export-label FILE` | The one-page label shown above. Add `--executive-view` to write a one-page executive dashboard instead. |
| Network rules (JSON) | `tf-generate --export-network-rules FILE` | Ingress and egress rules for firewall tools |
| Decision gate (JSON) | `tf-generate --export-decision-gate FILE` | Answers to 15 security review questions, taken from the artifact |
| CycloneDX attestation | `tf-generate --export-cyclonedx FILE` | An in-toto summary: control counts, BOM types, vulnerability and certificate counts, signature metadata. It leaves out the deviations. |
| Badge | `tf-export badge ARTIFACT` | A compliance, vulnerability or certificate badge |
| Summary card | `tf-export summary-card ARTIFACT` | A short card built from the artifact alone |

The signatures cover the JSON artifact. The label, badge and card are views of it, so check the JSON with `tf-verify` before you rely on any of them.

---

## Baselines

Baselines define the controls that `tf-generate` validates against. They live in `src/techfacts/registry/core/` as JSON files and load at runtime. The eight baselines hold 50 controls in total, and `tf-baselines show TF_CORE_V1` lists one baseline's controls. The `--all-baselines` flag loads every non-deprecated baseline from the registry.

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

### IEC 62443 Security Level scoring

`TF_IEC62443_SL_V1` maps TechFacts security profile data to IEC 62443-4-2 Component Requirements across FR1 through FR7. It computes an attestation-based SL-C (Security Level Capability) score from SL 0 to SL 4 per Foundational Requirement. The overall SL-C is the minimum across all seven FRs, and the artifact identifies the limiting FR.

```bash
tf-generate --input template.md --baseline TF_IEC62443_SL_V1 --no-sign
```

This produces an SL-C breakdown per FR in the artifact and HTML label. The score rests on the vendor's attestation, not on lab certification.

---

## Security profiles

Each component in an artifact carries security profiles. The label renders these eight:

| Profile | Contents |
| :--- | :--- |
| `ConnectivityProfile` | Ingress and egress rules (port, protocol, purpose, authentication, data classification), wireless, industrial protocols, remote access |
| `SecurityProfile` | Authentication and MFA, default credentials, TLS, secure and verified boot, kernel hardening, firewall |
| `PhysicalProfile` | Tamper detection, hardware root of trust, TPM and HSM, power and environmental specifications, hazardous-location ratings |
| `ObservabilityProfile` | Log destinations and retention, management interfaces, time sync, health checks, vulnerability summary |
| `LifecycleProfile` | BOM references, update mechanism and frequency, rollback, EOL date, suppliers |
| `CloudProfile` | Cloud providers and endpoints, data sent to the cloud, data residency, offline behavior, backup and recovery |
| `AITransparencyProfile` | Model purpose and model card, training data source, bias and adversarial testing, model updates |
| `ComplianceProfile` | Certifications and standards, security contact, disclosure policy, incident notification and patch SLAs |

Four more profiles hold detail for specific reviews: `DataClassificationProfile` (data categories, retention, disposal, cross-border transfer), `VulnerabilityAssessment` (scanning, SAST, DAST, SCA, penetration tests, remediation SLA), `ClientServices` (supported client devices, installation, minimum OS) and `NetworkInfrastructure` (IP assignment, DHCP, MTU, multicast, DNS, QoS, VLANs).

---

## Vendor workflow

1. Run `tf-init --minimal` to create signing keys, a `bom/` folder and a starter template.
2. Fill in the template in `tf-wizard`, in an editor, or in an interview with an AI assistant that follows [SKILL.md](https://github.com/walmartlabs/techfacts/blob/main/SKILL.md).
3. Generate BOM files with your own tools (syft, trivy, cdxgen) and list their paths in the template's Lifecycle section.
4. Run `tf-generate --input techfacts-template.md --all-baselines --no-interactive --no-sign` and read the deviations. Fix the product or the template, or record each remaining gap under `## Disclosures` with a reason and a mitigation.
5. Sign once: run `tf-generate` with `--key-file`, or run `tf-sign --key` on an artifact built with `--no-sign`. Doing both leaves two vendor signatures.
6. Publish the artifact, the label and your public key with the release, for example under `/.well-known/techfacts/` on your website.

---

## Enterprise workflow

1. Require a TechFacts artifact for each device in your purchase contract.
2. Run `tf-verify artifact.json --public-key vendor=vendor-public.pem` to check the vendor signature. To require an auditor's signature as well, add `--public-key auditor=auditor-public.pem`.
3. Read the vendor's HTML label, or run `tf-export summary-card artifact.json` for a card built from the artifact you verified. Treat each `UNASSESSED` risk level as an open question for the vendor.
4. Take `security_profiles.connectivity.network_requirements` from each component to draft firewall change requests.
5. Import the referenced SBOM into Dependency-Track or a similar tool to track new vulnerabilities after purchase.

---

## Regulatory alignment

Each row shows where TechFacts records evidence that a regulation or standard asks for. TechFacts does not certify compliance with any of them.

| Standard | What TechFacts records |
| :--- | :--- |
| NIS2 Article 21 | Supply chain security measures, with MBOM support |
| Cyber Resilience Act | SBOM, vulnerability handling and support period (`TF_CORE_V1` and `LifecycleProfile`) |
| EO 14028 | SBOM publication (`TF-CORE-013`) |
| IEC 62443-4-2 | Attestation-based SL-C scoring (`TF_IEC62443_SL_V1`) |
| NIST 800-53 | `TF-IAM-004` cites AC-12 (session termination) in its `refs` |
| EU AI Act | `AITransparencyProfile` for AI-enabled devices |
| GDPR | `CloudProfile` data residency and third-party service inventory |

---

## Documentation

### Start here

- [Quick Start](https://github.com/walmartlabs/techfacts/blob/main/docs/QUICKSTART.md): a signed artifact and HTML label in under 15 minutes
- [Examples](https://github.com/walmartlabs/techfacts/blob/main/examples/README.md): four example products, each with a template, seven BOM files, an artifact and a label
- [CLI Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/CLI_GUIDE.md): every command and option
- [Interactive Mode](https://github.com/walmartlabs/techfacts/blob/main/docs/INTERACTIVE_MODE.md): the prompts `tf-generate` shows without `--no-interactive`

### For vendors

- [Vendor Workflow](https://github.com/walmartlabs/techfacts/blob/main/docs/WORKFLOW.md): from template to published artifact
- [Template Philosophy](https://github.com/walmartlabs/techfacts/blob/main/docs/TEMPLATE_PHILOSOPHY.md): what you declare in the template and what the BOM files prove
- [BOM Quick Start](https://github.com/walmartlabs/techfacts/blob/main/docs/BOM_QUICKSTART.md): generate each BOM type with common tools
- [Vendor Tooling Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/VENDOR_TOOLING_GUIDE.md): choose and configure BOM tools
- [Certification Mapping](https://github.com/walmartlabs/techfacts/blob/main/docs/reference/certification-mapping.md): template sections your existing certifications can pre-fill
- [SKILL.md](https://github.com/walmartlabs/techfacts/blob/main/SKILL.md): the interview script for AI-assisted template completion
- [techfacts-template.md](https://github.com/walmartlabs/techfacts/blob/main/techfacts-template.md) and [techfacts-template.json](https://github.com/walmartlabs/techfacts/blob/main/techfacts-template.json): the default vendor template

### For buyers and security teams

- [Multi-Signature Workflow](https://github.com/walmartlabs/techfacts/blob/main/docs/guides/multi-signature-workflow.md): vendor, auditor and buyer signatures on one artifact
- [Decision Gate](https://github.com/walmartlabs/techfacts/blob/main/docs/DECISION_GATE.md): 15 review questions answered from an artifact
- [Artifact Diff Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/guides/sbom-diff-validation.md): compare artifacts across firmware releases
- [Visual Artifacts Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/VISUAL_ARTIFACTS_GUIDE.md): compliance badges and summary cards
- [Integration Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/INTEGRATION.md): how TechFacts relates to SBOM, VEX and other standards
- [SBOM Ecosystem Integration](https://github.com/walmartlabs/techfacts/blob/main/docs/SBOM_ECOSYSTEM_INTEGRATION.md): Dependency-Track, GUAC and other SBOM tools
- [CycloneDX Attestation Export](https://github.com/walmartlabs/techfacts/blob/main/docs/features/cyclonedx-attestation-export.md): export TechFacts results as an in-toto attestation

### Reference

- [Schema Reference](https://github.com/walmartlabs/techfacts/blob/main/docs/SCHEMA.md): every artifact field, generated from the Pydantic models
- [JSON Schema](https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json): artifact format 1.0
- [Control Audit](https://github.com/walmartlabs/techfacts/blob/main/docs/CONTROL_AUDIT.md): the 50 controls mapped to security review questions, and the gaps they leave
- [Custom Baselines](https://github.com/walmartlabs/techfacts/blob/main/docs/CUSTOM_BASELINES.md): write and register your own baselines
- [Remote Registry Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/guides/remote-registry-guide.md): fetch artifacts from a URL for the diff command
- [Versioning](https://github.com/walmartlabs/techfacts/blob/main/docs/VERSIONING.md): the package version, the artifact format version and baseline versions
- [CHANGELOG](https://github.com/walmartlabs/techfacts/blob/main/CHANGELOG.md)

### For contributors

- [Contributing](https://github.com/walmartlabs/techfacts/blob/main/.github/CONTRIBUTING.md), [Code of Conduct](https://github.com/walmartlabs/techfacts/blob/main/.github/CODE_OF_CONDUCT.md) and [Security Policy](https://github.com/walmartlabs/techfacts/blob/main/.github/SECURITY.md)
- [Development Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/DEVELOPMENT.md): setup, tests and architecture
- [Schema Contributor Guide](https://github.com/walmartlabs/techfacts/blob/main/docs/SCHEMA_GUIDE.md): add profiles, fields and checkers
- [Factory Pattern](https://github.com/walmartlabs/techfacts/blob/main/docs/FACTORY.md): how the profile factory maps template and BOM data to model fields
- [Releasing](https://github.com/walmartlabs/techfacts/blob/main/RELEASING.md): how a pushed tag becomes a release

---

## Project structure

```
src/techfacts/
├── cli/                # tf-* entry points, template parsing, profile factory
│   ├── commands/       # tf-generate and tf-wizard (with the wizard page)
│   └── workflows/      # The generate pipeline and artifact assembly
├── models/             # Pydantic v2 models (artifact.py is the schema source of truth)
├── validation/         # Validation engine, BOM file loaders, interactive prompts
│   └── checkers/       # Checker classes, one per control
├── baselines/          # Baseline registry and plugin loader
├── registry/           # Remote artifact client for the diff command
│   └── core/           # The 8 baseline definitions (JSON, loaded at runtime)
├── bom/                # BOM type detection and aggregation
├── parsers/            # Parsers for each BOM type
├── analysis/           # Artifact diff engine
├── scoring/            # IEC 62443 SL-C scoring
├── reporting/          # HTML label, decision gate and network rules export
├── exporters/          # Badge, summary card and CycloneDX attestation export
├── crypto/             # Ed25519 and RSA-4096 signing over RFC 8785 canonical JSON
├── schema/             # JSON Schema generation and validation
├── platform/           # Platform detection and OS-specific checks
└── tools/              # Generators for docs/SCHEMA.md and the PyPI description

docs/                   # Guides, the JSON Schema (schemas/v1.0) and README images (assets)
docs/wizard/            # Browser wizard (index.html) and its Pyodide runtime
wizard/                 # Build scripts for the browser wizard
examples/
├── templates/          # Vendor templates (gold standard, minimal, Moxa, Rockwell, Siemens)
├── bom/                # Seven BOM files for each of the four example products
├── artifacts/          # Signed example artifacts
├── labels/             # HTML labels rendered from the example artifacts
├── keys/               # Public key that verifies the example artifacts
└── ci/                 # GitHub Actions and GitLab pipeline templates
tests/                  # pytest suite: unit and integration tests, fixtures
```

---

## License

Code: Apache 2.0. See [LICENSE.txt](https://github.com/walmartlabs/techfacts/blob/main/LICENSE.txt) and [NOTICE](https://github.com/walmartlabs/techfacts/blob/main/NOTICE). The browser wizard bundles the Pyodide runtime under its own licenses; see [its third-party notices](https://github.com/walmartlabs/techfacts/blob/main/docs/wizard/pyodide/THIRD_PARTY_NOTICES.md).

Documentation: Creative Commons Attribution 4.0 International (CC BY 4.0). See [LICENSE-DOCS](https://github.com/walmartlabs/techfacts/blob/main/LICENSE-DOCS).

Contributions, schema updates and baseline definitions are welcome as pull requests; read [Contributing](https://github.com/walmartlabs/techfacts/blob/main/.github/CONTRIBUTING.md) first. Report security problems through GitHub private vulnerability reporting, as the [Security Policy](https://github.com/walmartlabs/techfacts/blob/main/.github/SECURITY.md) describes, not in public issues.
