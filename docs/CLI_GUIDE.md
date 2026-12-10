# TechFacts CLI Tools Guide

CLI reference for TechFacts artifact generation and validation.

## Overview

TechFacts installs 11 CLI commands:

- **`tf-init`**: Create signing keys, a `bom/` folder and example artifacts; `--minimal` writes a starter template in place of the examples, and `--type` writes only a template
- **`tf-generate`**: Aggregate pre-generated BOM files into a signed TechFacts artifact
- **`tf-validate`**: Check schema conformance, baselines and signatures
- **`tf-sign`**: Add a signature (vendor, auditor, buyer, integrator or third party) to an artifact
- **`tf-verify`**: Verify the signatures on an artifact against public keys you trust
- **`tf-validate-template`**: Check a vendor template (Markdown or JSON) before running `tf-generate`
- **`tf-convert`**: Convert a vendor template between Markdown and JSON
- **`tf-export`**: Export an artifact as a compliance badge (`badge`) or a visual summary card (`summary-card`)
- **`tf-demo`**: Generate a sample artifact with zero configuration
- **`tf-baselines`**: Explore baselines (`list`, `show`, `recommend`, `diff`)
- **`tf-wizard`**: Start the browser-based template wizard

See [Other commands](#other-commands) for `tf-validate-template`, `tf-convert`, `tf-export`, `tf-demo`, `tf-baselines` and `tf-wizard`.

TechFacts does not scan running systems. Vendors generate BOM files with their existing tools (syft, trivy, cdxgen) and pass them to `tf-generate`.

### BOM input methods

```bash
# Recommended: vendor template with bom_references (auto-loads BOM files)
tf-generate --input vendor-template.md --all-baselines

# BOM files via CLI
tf-generate --sbom sbom.json --baseline TF_CORE_V1
tf-generate -B sbom.json -B cbom.json -B hbom.json --all-baselines

# Auto-discover BOM files in current directory (*.sbom.json, *.vex.json, etc.)
tf-generate --auto-discover --all-baselines
```

When a vendor template contains `bom_references`, `tf-generate` resolves and loads those files. Passing `--sbom` or `-B` on the command line replaces the template references. See [BOM Auto-Scan](#bom-auto-scan-from-vendor-template) for details.

## Philosophy: Baseline + Deviations

TechFacts uses exception-based reporting. You validate against a baseline (e.g., TF_CORE_V1, TF_CRYPTO_ASSURANCE_V1, or --all-baselines), then document only the deviations with justifications and mitigations. The vendor signs the artifact, and auditors or buyers can add their own signatures.

- Silence implies compliance: passing checks are not listed
- Only exceptions are documented: the specific deviations that matter
- Signatures make changes detectable: `tf-verify` fails if anyone edits a signed artifact
- Output is actionable: focused on what needs attention

## Installation

```bash
# Install from PyPI (Python 3.11.4 or later)
python -m venv venv-techfacts
source venv-techfacts/bin/activate
pip install techfacts

# Or install from source
git clone https://github.com/walmartlabs/techfacts.git
cd techfacts
pip install -e .

# Verify installation
tf-generate --version
tf-baselines list
```

Only `tf-generate` has a `--version` option.

## Command 1: tf-init

Initialize a TechFacts workspace: signing keys, a `bom/` folder and the example artifacts in `.techfacts/templates/`. With `--minimal`, `tf-init` writes a starter vendor template in place of the example artifacts. With `--type`, it writes a template and sets up nothing else.

### Basic Usage

```bash
# Initialize in current directory
tf-init

# Initialize in specific path
tf-init --path ./my-project

# Skip key generation (use existing keys)
tf-init --no-generate-keys

# Skip the example artifacts in .techfacts/templates/
tf-init --no-create-template

# Keys and bom/ as above, with a starter vendor template (techfacts-template.md)
# in place of the example artifacts
tf-init --minimal

# Pre-fill the starter template from a product archetype
tf-init --minimal --archetype iot_gateway

# Write only a template, with the sections that apply to a product type
tf-init --type iot
```

`--archetype` takes `iot_gateway`, `plc`, `hmi`, `medical_device` or `cloud_service`. `--type` takes `saas`, `iot`, `software`, `appliance` or `full`. `--format json` writes JSON instead of Markdown. The template goes in the `--path` folder, and `-o` sets another output path.

### What It Creates

```
.techfacts/
├── keys/
│   ├── ed25519-private.pem      # Primary signing key (KEEP SECURE!)
│   ├── ed25519-public.pem       # Public verification key
│   ├── rsa4096-private.pem      # RSA key, only if you answer y at the prompt
│   └── rsa4096-public.pem
├── artifacts/                   # Generated artifacts go here
├── templates/
│   ├── minimal-artifact.json    # Minimal example artifact
│   └── full-example-artifact.json  # Complete example artifact
├── config.json                  # Configuration settings
└── .gitignore                   # Protects private keys
bom/
└── README.md                    # Where to put SBOM, VEX and CBOM files
```

With `--minimal`, `tf-init` makes no `templates/` folder and writes `techfacts-template.md` next to `bom/`. When that file exists, `--minimal` and `--type` keep it and say so: name another file with `-o` to write a new template.

`tf-init` creates `.techfacts/keys` with mode 700 and warns when other users can write to an existing one. Run again, it reuses the keys it finds and prints each key's SHA-256 fingerprint: sign with a reused key only if you created it. It refuses a private key that is a symbolic link or that another user owns.

### Example Session

```bash
$ tf-init
╭─────────────────────────────────────────╮
│ TechFacts Workspace Initialization      │
│ Setting up directory structure and keys │
╰─────────────────────────────────────────╯

Workspace: /Users/you/project

Step 1: Creating Directory Structure
  ✓ Created: .techfacts
  ✓ Created: .techfacts/keys
  ...

Step 2: Generating Cryptographic Keys
  Generate RSA-4096 keypair (slower, larger)? [y/n] (n): n
  ✓ Generated Ed25519 keypair
    Private: ed25519-private.pem (mode 600)
    Public:  ed25519-public.pem

  Sign with: tf-generate ... --key-file /Users/you/project/.techfacts/keys/ed25519-private.pem  (or tf-sign --key)

  ⚠ Security Notice:
    - Keep private keys secure and never commit to version control
    - Publish public keys to: https://example.com/.well-known/techfacts/
```

## Command 2: tf-generate

Generate a signed TechFacts artifact from a vendor template and pre-generated BOM files. `tf-generate` reads the files. It does not scan running systems or containers.

### Workflow

```
1. Collect Product Info      → vendor, product name, version (from the template, or prompted)
2. Collect Governance        → certifications, SDLC, policies (from the template, or prompted)
3. Run Validation            → check the BOM files and template against each baseline
4. Collect Deviations        → record FAIL, MANUAL and ERROR controls (prompted, or defaults)
5. Collect Vendor Context    → description, use case, deployment context
6. Build Component Profile   → security profiles, BOM data, baseline results
7. Create Artifact           → assemble the TechFacts JSON
8. Sign Artifact             → vendor signature (Ed25519 or RSA-4096)
9. Export                    → write the artifact file
10-13. Optional exports      → HTML label, CycloneDX attestation, network rules, decision gate
```

Security contact and disclosure policy come from the template's compliance profile. `tf-generate` has no prompt for them.

### Basic Examples

#### Baseline Selection

Baselines load from `src/techfacts/registry/core/` at runtime. Use `--all-baselines` to load every active baseline, or select specific ones with `-b`. Without `-b` or `--all-baselines`, `tf-generate` also loads every active baseline. List them with `tf-baselines list`.

Active baselines (8 baselines, 50 controls):

| Baseline | Version | Controls | Covers |
|----------|---------|----------|--------|
| `TF_CORE_V1` | 3.0.0 | 5 | Foundational identity, governance, and lifecycle controls |
| `TF_CRYPTO_ASSURANCE_V1` | 1.0.0 | 5 | Cryptographic posture controls (CBOM-based) |
| `TF_VEX_VALIDATION_V1` | 1.0.0 | 4 | Vulnerability management controls (VEX-based) |
| `TF_NETWORK_INTENT_V1` | 1.0.0 | 9 | Network transparency and port documentation controls |
| `TF_NETWORK_INFRASTRUCTURE_V1` | 1.0.0 | 5 | Layer 3/4 network infrastructure controls |
| `TF_IEC62443_SL_V1` | 1.0.0 | 10 | IEC 62443-4-2 Security Level Capability scoring |
| `TF_IDENTITY_ACCESS_V1` | 1.0.0 | 6 | Identity and access management controls |
| `TF_LIFECYCLE_V1` | 1.0.0 | 6 | Operational security and update lifecycle controls |

> `AITransparencyProfile` captures vendor-supplied AI transparency data but has no automated checkers, and no baseline covers it.

```bash
# All baselines (recommended)
tf-generate --all-baselines --sbom sbom.json

# Specific baselines
tf-generate -b TF_CORE_V1 -b TF_CRYPTO_ASSURANCE_V1 -b TF_VEX_VALIDATION_V1 --sbom sbom.json

# IEC 62443 scoring only
tf-generate -b TF_IEC62443_SL_V1 --input template.md --no-sign
```

#### Example 1: BOM-Based Generation with All Baselines

```bash
# Step 1: Generate BOMs using external tools (syft, grype, trivy)
syft scan docker:myapp:latest -o cyclonedx-json > sbom.json
grype sbom:sbom.json -o cyclonedx-json > vex.json

# Step 2: Aggregate BOMs with TechFacts validation
tf-generate \
  --all-baselines \
  --sbom sbom.json \
  --vex vex.json \
  --no-interactive \
  --assurance-level LAB_VERIFIED \
  -o artifact.json
```

Without `--input`, `--no-interactive` fills product identity with `Unknown Vendor` and `Unknown Product`. Pass `--input template.md` to set them.

#### Example 2: Generate from a Template with Several BOM Types

```bash
# The template's bom_references name the SBOM, VEX, CBOM, HBOM, MBOM, OBOM and SaaSBOM files
tf-generate \
  --all-baselines \
  --input vendor-template.md \
  --no-interactive \
  --export-label artifact.html \
  --export-decision-gate decision-gate.json \
  -o artifact.json

# Or pass the BOM files on the command line
tf-generate -b TF_CORE_V1 -B sbom.json -B cbom.json -B hbom.json --no-interactive -o artifact.json
```

`--tier-level 1|2|3` selects how many field tiers `tf-generate` fills: 1 is Core, 2 is Core plus Extended, 3 is all fields.

### Signing

`tf-generate` adds a vendor signature to `meta.signatures` unless you pass `--no-sign`.

- `--key-file PATH` signs with that PEM private key. The key type sets the algorithm: Ed25519 or RSA-4096.
- Without `--key-file`, `tf-generate` signs with `~/.techfacts/keys/ed25519-private.pem`. On first use it creates the key with mode 600 and writes `ed25519-public.pem` next to it. It never overwrites an existing private key, and it refuses one that is a symbolic link or that another user owns.
- The signer identity is `product_identity.vendor` from the template.

```bash
tf-generate --input vendor-template.md --all-baselines --no-interactive \
  --key-file ~/.techfacts/keys/ed25519-private.pem -o artifact.json
```

Auditors and buyers add their own signatures afterward with [`tf-sign`](#command-4-tf-sign).

### Interactive Mode

`tf-generate` is interactive by default. With `--input`, it prompts only for deviations and vendor context. Without `--input`, it also prompts for the product and governance values:

```
Vendor name:
Product name:
Version:
CPE identifier (optional):
Security certifications (comma-separated, e.g., 'ISO 27001, SOC 2'):
Privacy policy URL (GDPR/CCPA):
Do you use secure development lifecycle (SAST/DAST)? [y/n] (y):
Do you perform background checks on personnel? [y/n] (n):
```

`tf-generate` has no prompt for baselines or BOM paths. Pass them as options. It also has no prompt for vulnerability disclosure: it reads `security_contact`, `vulnerability_disclosure_policy_url`, `pgp_key_id` and `iso_29147_compliant` from the compliance profile in your template (the `## Vulnerability Disclosure` or `## Compliance` section of a Markdown template).

Add `--no-interactive` for CI. See [INTERACTIVE_MODE.md](INTERACTIVE_MODE.md) for the full prompt sequence.

### Deviation Justification

For each FAIL, MANUAL or ERROR control, interactive mode asks whether to document the deviation, then asks for a risk level (`1` INFO, `2` ACCEPTED_LOW, `3` ACCEPTED_MEDIUM, `4` CRITICAL), a justification of at least 10 characters, a mitigation (ACCEPTED_MEDIUM and CRITICAL only) and optional notes. The risk prompt has no default. Answer `n` to the first question and `tf-generate` records a default deviation with risk level UNASSESSED. Controls the vendor disclosed in the template get a deviation from the disclosure, with no prompt and risk level UNASSESSED.

With `--no-interactive`, every such control becomes a deviation with risk level UNASSESSED and the justification `Auto-generated: Review required`. A FAIL control gets status NON_COMPLIANT; a MANUAL or ERROR control gets UNVERIFIED. Review these before you publish.

## Command 3: tf-validate

Check an artifact file against the schema, the baseline registry and, with `--public-key`, its signatures.

### Basic Usage

```bash
# Schema, format version and baseline checks
tf-validate artifact.json

# Also verify signatures (repeat --public-key for each signer you trust)
tf-validate artifact.json --public-key vendor-public.pem --public-key auditor-public.pem

# JSON output (for automation)
tf-validate artifact.json --json

# Report warnings but exit 0 unless a check fails
tf-validate artifact.json --no-strict
```

### Validation Checks

Each check reports PASS, FAIL, WARN or INFO.

| Check | What it checks | Result on a problem |
|---|---|---|
| JSON Parsing | The file parses as JSON. Duplicate member names, `NaN` and `Infinity` fail. | FAIL |
| Schema Validation | The artifact matches the TechFacts model | FAIL |
| Format Version | `$schema` is `https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json` | WARN |
| Signatures | Without `--public-key`: WARN on an unsigned artifact, and WARN with the count on a signed one. Anyone can add a signature entry, so an entry proves nothing until a key you trust verifies it. | WARN |
| Signature N (role) | With `--public-key`: PASS when a supplied key verifies entry N. FAIL when the entry names a supplied key and does not verify. INFO when no supplied key belongs to that signer. | FAIL |
| Public Key: NAME | FAIL when the key does not load or verified no signature | FAIL |
| Baseline Declaration | Every baseline in `components[].inheritance` appears in `meta.baseline_standards` | WARN |
| Baseline: ID | The baseline exists in the bundled registry | FAIL |
| Deviation Tracking | Counts baseline results below 100% compliance | INFO |
| Vendor Governance | Reports whether the vendor attests to a secure SDLC | INFO |
| Vulnerability Disclosure | A component's compliance profile names a `vulnerability_disclosure_policy_url` | WARN |

Exit codes: 1 when any check fails. Strict mode (the default) also exits 1 on a warning, such as an unsigned artifact or signatures checked without `--public-key`. `--no-strict` exits 0 unless a check fails. `tf-validate` checks signatures only; use [`tf-verify`](#command-5-tf-verify) to bind keys to roles or to set a maximum signature age.

When validation fails, the result panel lists the checks behind the exit code. A strict run can fail with `Failed: 0`; the panel then lists the warnings and names `--no-strict`. A `--no-strict` run that passes with warnings notes that strict mode would fail on them.

`--json` prints `{"valid": ..., "strict": ..., "checks": [{"name", "status", "passed", "message"}]}`. `passed` is `true` for PASS, `false` for FAIL and `null` for WARN and INFO.

### Example Output

```text
$ tf-validate artifact.json --public-key vendor-public.pem --public-key auditor-public.pem
╭─────────────────────────────────────────────╮
│ TechFacts Validator                         │
│ Verifying artifact integrity and compliance │
╰─────────────────────────────────────────────╯

Validating: artifact.json

                                              Validation Results
┏━━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ Check                    ┃ Status ┃ Details                                                                ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ JSON Parsing             │ ✓ PASS │ Valid JSON structure                                                   │
│ Schema Validation        │ ✓ PASS │ All required fields present                                            │
│ Format Version           │ ✓ PASS │ $schema is                                                             │
│                          │        │ https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/a │
│                          │        │ rtifact.json                                                           │
│ Signature 1 (vendor)     │ ✓ PASS │ Valid Ed25519 signature from Siemens AG                                │
│ Signature 2 (auditor)    │ ✓ PASS │ Valid RSA-4096 signature from audit@example.com                        │
│ Baseline: TF_CORE_V1     │ ✓ PASS │ Found (v3.0.0)                                                         │
│ Deviation Tracking       │ ℹ INFO │ 100% compliance or no compliance scores                                │
│ Vendor Governance        │ ℹ INFO │ SDLC attestation present                                               │
│ Vulnerability Disclosure │ ✓ PASS │ Policy URL: https://www.siemens.com/cert/advisories                    │
└──────────────────────────┴────────┴────────────────────────────────────────────────────────────────────────┘
╭───────────────────────────────────────────────╮
│ ✓ Validation Passed                           │
│                                               │
│ Passed: 7 | Failed: 0 | Warnings: 0 | Info: 2 │
╰───────────────────────────────────────────────╯

Artifact Summary:
  Product: Siemens AG SIMATIC S7-1500 Programmable Logic Controller
  Version: V2.9.4 (Firmware)
  Baselines: TF_CORE_V1
  Assurance: SELF_ATTESTED
  Components: 1
```

An unsigned artifact in strict mode, with the table left out:

```text
$ tf-validate artifact.json
...
╭───────────────────────────────────────────────────────╮
│ ✗ Validation Failed                                   │
│                                                       │
│ No check failed. Strict mode fails on these warnings: │
│   ⚠ WARN Signatures: Unsigned artifact                │
│                                                       │
│ Passed: 12 | Failed: 0 | Warnings: 1 | Info: 2        │
│ Use --no-strict to report warnings and exit 0.        │
╰───────────────────────────────────────────────────────╯
```

## Command 4: tf-sign

Add a signature to an artifact. Each party signs on its own: the vendor when it publishes, an auditor after an assessment, a buyer after approval. `tf-sign` appends the new entry to `meta.signatures` and leaves existing entries in place.

```bash
# Vendor signature (identity defaults to product_identity.vendor)
tf-sign artifact.json --key vendor-private.pem

# Auditor signature
tf-sign artifact.json --key auditor-private.pem --role auditor --identity audit@example.com

# Write to a new file instead of overwriting the input
tf-sign artifact.json --key buyer-private.pem --role buyer --identity procurement@example.com \
  -o artifact-approved.json
```

| Option | Meaning |
|---|---|
| `--key`, `-k` (required) | PEM private key, Ed25519 or RSA-4096. The key type sets the algorithm. Encrypted keys are not supported. |
| `--role`, `-r` | `vendor` (default), `auditor`, `buyer`, `integrator` or `third_party` |
| `--identity`, `-i` | Signer email, DID or organization. Required for every role except `vendor`. |
| `--public-key-ref`, `-p` | Where verifiers get your public key, such as a `.well-known` URL. Default: `sha256:<fingerprint>`. |
| `--replace` | Remove existing signatures before signing |
| `--output`, `-o` | Write the signed artifact here. Default: overwrite the input file. |

`tf-sign` checks the input against the TechFacts model before signing, warns when other users can read the private key, and writes the output atomically. Exit codes: 0 on success. 1 when the artifact fails the model check, the key does not load or the output cannot be written. 2 on a usage error, such as a missing file or a missing `--identity`.

```text
$ tf-sign artifact.json --key auditor-private.pem --role auditor --identity audit@example.com
✓ Signed as auditor (audit@example.com) with RSA-4096
  Key: sha256:936dd3ad6af68527f845d08a99fe37263a18b82ed52e2282cf49642a3779ef8f
  Signatures: 2
  Output: artifact.json
```

## Command 5: tf-verify

Verify the signatures on an artifact against public keys you trust. Pass one `--public-key` (`-k`) per signer. Put a role in front of the path to bind the key to that role: `-k auditor=auditor-public.pem` requires a valid signature with the `auditor` role from that key.

```bash
# Vendor signature only
tf-verify artifact.json --public-key vendor-public.pem

# A vendor signature from the vendor key and an auditor signature from the auditor key
tf-verify artifact.json -k vendor=vendor-public.pem -k auditor=auditor-public.pem

# Reject signatures older than 365 days
tf-verify artifact.json -k vendor-public.pem --max-age 365

# Machine-readable result
tf-verify artifact.json -k vendor-public.pem --json
```

`tf-verify` exits 0 when all of these hold, and 1 otherwise:

- The artifact has at least one signature.
- No signature fails verification. A failure means someone changed the artifact or the signature entry after signing.
- Every `--public-key` verified at least one signature.
- Every `ROLE=PATH` key verified a signature with that role.
- With `--max-age DAYS`, no verified signature is older than the limit or dated more than 5 minutes in the future.

A key file that does not exist is a usage error (exit 2). The roles are `vendor`, `auditor`, `buyer`, `integrator` and `third_party`; any other prefix counts as part of the path.

A signature from a key you did not supply shows as unverified. It does not fail the check, so a buyer can verify the vendor signature without holding the auditor key.

```text
$ tf-verify artifact.json -k vendor=vendor-public.pem -k auditor=auditor-public.pem
                                        Signatures in artifact.json
┏━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ # ┃ Role    ┃ Signer            ┃ Algorithm ┃ Signed               ┃ Status  ┃ Details                  ┃
┡━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 1 │ vendor  │ Siemens AG        │ Ed25519   │ 2026-11-25T14:51:47Z │ ✓ valid │ Valid Ed25519 signature  │
│ 2 │ auditor │ audit@example.com │ RSA-4096  │ 2026-11-25T14:51:51Z │ ✓ valid │ Valid RSA-4096 signature │
└───┴─────────┴───────────────────┴───────────┴──────────────────────┴─────────┴──────────────────────────┘

✓ Verified 2 of 2 signature(s)
```

The role in an entry is the signer's own claim, and any key holder can sign with `--role auditor`. The binding decides whose auditor signature counts. In this artifact the vendor key made both entries, the second with `--role auditor`. Both entries verify, but the auditor key signed nothing:

```text
$ tf-verify artifact.json -k vendor=vendor-public.pem -k auditor=auditor-public.pem
...
✗ Verification failed
  - No valid signature from auditor-public.pem
```

After someone edits `product_identity.version`, both signatures fail:

```text
$ tf-verify tampered.json -k vendor-public.pem -k auditor-public.pem
...
✗ Verification failed
  - Signature 1 (vendor): Signature does not match the artifact or its signature fields
  - Signature 2 (auditor): Signature does not match the artifact or its signature fields
  - No valid signature from vendor-public.pem
  - No valid signature from auditor-public.pem
```

`--json` prints `{"valid": ..., "signatures": [...], "problems": [...]}`. Each signature lists `index`, `role`, `signer_identity`, `algorithm`, `timestamp`, `status` (`valid`, `invalid` or `unverified`), `detail` and `key_fingerprint`. See the [multi-signature guide](guides/multi-signature-workflow.md) for the signature format.

## Other commands

### tf-validate-template

Check a vendor template (`.md` or `.json`) before you run `tf-generate`. Errors are problems that stop `tf-generate` or leave a whole profile out of the artifact. Warnings are values `tf-generate` drops or cannot read.

```bash
tf-validate-template techfacts-template.md
tf-validate-template template.json --json
tf-validate-template techfacts-template.md --no-strict   # always exit 0
```

By default it exits 1 when the template has errors. On a clean template it prints one line, for example `gold-standard-full-coverage.md: no errors, 0 warning(s)`. `--json` prints the results as JSON.

### tf-convert

Convert a vendor template between Markdown and JSON. The command reads the input format from the file extension and writes the other format.

```bash
tf-convert template.md                # writes template.json
tf-convert template.json              # writes template.md
tf-convert template.md -o out.json    # explicit output path
```

### tf-export

Export an artifact as a compliance badge or a summary card.

```bash
# Overall compliance badge (SVG to stdout, or to a file with -o)
tf-export badge artifact.json -o compliance.svg

# Badge for one baseline, PNG
tf-export badge artifact.json -b TF_CORE_V1 -f png -o core.png

# Badge types: compliance (default), vulnerability, certificate
tf-export badge artifact.json -t vulnerability -f svg -o vulns.svg

# Summary card (300x600px)
tf-export summary-card artifact.json -f html -o summary.html
```

`badge` takes `-f svg|png` and, for PNG, `-s small|medium|large`. `summary-card` takes `-f html|png` and requires `-o`. PNG summary cards need selenium.

### tf-demo

Generate a sample artifact with no input files. `tf-demo` writes a sample SBOM, a vendor template, a signed artifact and an HTML label.

```bash
tf-demo                                   # writes ./techfacts-demo
tf-demo --output ./demo --clean           # replace an existing demo directory
tf-demo --baseline TF_CRYPTO_ASSURANCE_V1
```

The signature uses the default key, `~/.techfacts/keys/ed25519-private.pem`, which `tf-demo` creates when it is missing.

### tf-baselines

Explore the baselines.

```bash
tf-baselines list                    # 8 baselines with control counts
tf-baselines list --verbose
tf-baselines show TF_CORE_V1         # controls in one baseline
tf-baselines diff TF_CORE_V1 TF_LIFECYCLE_V1
tf-baselines recommend --type iot --crypto --network
```

`recommend --type` takes `iot`, `ot`, `firmware`, `software`, `saas` or `ai`.

### tf-wizard

Start a local web server with a form that builds a vendor template. It listens on 127.0.0.1, port 8321 by default, prints its address and opens your browser there.

```bash
tf-wizard
tf-wizard --port 9000 --no-browser
```

`tf-wizard` serves the wizard page that ships in the techfacts package, a copy of `docs/wizard/index.html`, and never a page from the current directory. If an installation lacks the page, tf-wizard exits with status 1. It answers only requests whose Host is `localhost` or `127.0.0.1` on its port.

Each start creates a new token and puts it in the address tf-wizard prints and opens, for example `http://127.0.0.1:8321/#token=...`. The browser never sends the part after `#` to the server: the page reads the token, keeps it for that browser tab and sends it with each request to the wizard's API. tf-wizard answers a request without the token with status 401, so other programs and other users on the machine cannot use the API. With `--no-browser`, open the printed address. A bookmark of `http://127.0.0.1:8321/` loads the form, but Generate Label and MUD import need the printed address.

The wizard also runs without a server: open `docs/wizard/index.html` from a clone in a browser. Generate Label then runs tf-generate in Pyodide, loaded from `docs/wizard/pyodide/` and never from a CDN. Browsers that block fetches from `file://` URLs need the directory served over HTTP, for example `python -m http.server --bind 127.0.0.1 --directory docs/wizard`.

## BOM Auto-Scan from Vendor Template

Declare BOM file paths in your vendor template's `bom_references` field, and `tf-generate` resolves and loads them automatically. This removes the need to pass `--sbom`, `--vex`, and `-B` on every command.

### Template Format

Markdown templates (`.md`) are the default format. JSON templates (`.json`) are supported for backward compatibility. Use `tf-convert` to migrate existing JSON templates to Markdown.

Add `bom_references` to your vendor template (either at top level or under `lifecycle`):

```json
{
  "product_identity": {
    "vendor": "Acme Corp",
    "product_name": "SmartGateway",
    "version": "3.2.1"
  },
  "vendor_governance": {
    "certifications": ["ISO 27001", "SOC 2 Type II"],
    "sdlc_attestation": true
  },
  "lifecycle": {
    "bom_references": {
      "sbom": "boms/smartgateway-sbom.cdx.json",
      "cbom": "boms/smartgateway-cbom.cdx.json",
      "hbom": "boms/smartgateway-hbom.cdx.json",
      "vex":  {"path": "boms/smartgateway-vex.cdx.json", "format": "cyclonedx"}
    }
  }
}
```

### Path Resolution

- **Relative paths** are resolved relative to the vendor template file location
- **Absolute paths** are accepted
- Every resolved path must sit under the template's directory or the current directory. A path outside both, such as `../bom/sbom.json` run from an unrelated directory, stops `tf-generate` with `BOM reference path escapes allowed directories`.
- Missing files are skipped with a warning. When none of the referenced files exist, `tf-generate` stops with an error.

### Usage

```bash
# Just point to the template - BOM files are auto-discovered from bom_references
tf-generate --input vendor-template.md --all-baselines --no-interactive

# --sbom or -B on the command line replaces the template's bom_references
# (--vex replaces only the template's VEX file)
tf-generate --input vendor-template.md --sbom override-sbom.json --all-baselines

# JSON templates still work for backward compatibility
tf-generate --input vendor-template.json --all-baselines --no-interactive
```

### Supported BOM Reference Keys

| Key | BOM Type | Description |
|-----|----------|-------------|
| `sbom` | Software BOM | CycloneDX or SPDX component inventory |
| `cbom` | Crypto BOM | Cryptographic asset inventory |
| `hbom` | Hardware BOM | Hardware component inventory |
| `mbom` | Manufacturing BOM | Supply chain/supplier metadata |
| `obom` | Operations BOM | Operational configuration data |
| `saasbom` | SaaS BOM | Cloud service dependencies |
| `vex` | VEX Document | Vulnerability exploitability context |

> Use the consolidated `lifecycle.bom_references` dict. The flat fields (`sbom_ref`, `cbom_ref`, `hbom_ref` and the `*_format` fields) no longer exist.

---

## Example Workflows

### Workflow 1: Quick Start (5 minutes)

```bash
# Step 1: Initialize the workspace with a starter template
mkdir my-product && cd my-product
tf-init --minimal

# Step 2: Edit techfacts-template.md: replace the TODO values and point
# bom_references at your BOM files (for example ./bom/product-sbom.json)
tf-validate-template techfacts-template.md

# Step 3: Generate the artifact, signed with the workspace key
tf-generate --input techfacts-template.md --all-baselines \
  --key-file .techfacts/keys/ed25519-private.pem

# Step 4: Validate the result and check the signature
tf-validate techfacts-artifact.json \
  --public-key .techfacts/keys/ed25519-public.pem
tf-verify techfacts-artifact.json --public-key .techfacts/keys/ed25519-public.pem

# Step 5: Publish
cp techfacts-artifact.json /var/www/.well-known/techfacts/
cp .techfacts/keys/ed25519-public.pem /var/www/.well-known/techfacts/pubkey.pem
```

### Workflow 2: CI/CD Integration (Multi-Baseline)

```bash
#!/bin/bash
# .github/workflows/generate-techfacts.sh

set -e

# Setup
tf-init --path . --no-generate-keys  # Use existing keys from secrets

# Generate BOMs using external tools
syft scan docker:mycompany/prod-image:${VERSION} -o cyclonedx-json > boms/sbom.json
grype sbom:boms/sbom.json -o cyclonedx-json > boms/vex.json

# RECOMMENDED: Use vendor template with bom_references (no --sbom/--vex args needed)
# product-template.md contains bom_references pointing to boms/sbom.json and boms/vex.json
tf-generate \
  --all-baselines \
  --input product-template.md \
  --export-label artifacts/techfacts-v${VERSION}.html \
  --no-interactive \
  --assurance-level LAB_VERIFIED \
  --key-file ${SIGNING_KEY_PATH} \
  --output artifacts/techfacts-v${VERSION}.json

# Validate
tf-validate artifacts/techfacts-v${VERSION}.json \
  --public-key ${PUBLIC_KEY_PATH} \
  --json > validation-results.json

# Upload to artifact server
aws s3 cp artifacts/techfacts-v${VERSION}.json \
  s3://mycompany-techfacts/releases/v${VERSION}/
aws s3 cp artifacts/techfacts-v${VERSION}.html \
  s3://mycompany-techfacts/releases/v${VERSION}/label.html
```

### Workflow 3: Multiple Products

```bash
# Generate for multiple product variants
for variant in edge cloud embedded; do
  # Generate BOM for each variant
  syft scan docker:myproduct:${variant} -o cyclonedx-json > sbom-${variant}.json

  # Generate TechFacts artifact
  tf-generate \
    -b TF_CORE_V1 \
    --sbom sbom-${variant}.json \
    -o artifacts/techfacts-${variant}.json \
    --no-interactive
done

# Validate all
for artifact in artifacts/*.json; do
  echo "Validating $artifact..."
  tf-validate "$artifact" --public-key ~/.techfacts/keys/ed25519-public.pem
done
```

## Key Management

TechFacts signs with Ed25519 (default) or RSA-4096. RSA signatures use RSASSA-PSS with SHA-256. Other key types and RSA sizes fail with an error.

### Generating Keys

```bash
# Workspace keys: .techfacts/keys/ed25519-private.pem (mode 600) and ed25519-public.pem.
# tf-init also offers an RSA-4096 pair (rsa4096-*.pem).
tf-init --generate-keys

# Default key for tf-generate without --key-file: created on first use
~/.techfacts/keys/ed25519-private.pem
~/.techfacts/keys/ed25519-public.pem

# OpenSSL (Ed25519)
(umask 077; openssl genpkey -algorithm ed25519 -out vendor-private.pem)
openssl pkey -in vendor-private.pem -pubout -out vendor-public.pem

# OpenSSL (RSA-4096)
(umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out auditor-private.pem)
openssl pkey -in auditor-private.pem -pubout -out auditor-public.pem
```

`tf-init`, and `tf-generate` when it creates its default key, never overwrite an existing private key. Both stop with an error when the public key next to it does not match. Keep private keys out of version control: `tf-init` writes `.techfacts/.gitignore`, which ignores `*.pem` files. Encrypted (passphrase) PEM keys are not supported.

### Publishing Public Keys

```bash
# Publish to .well-known endpoint
cp .techfacts/keys/ed25519-public.pem \
   /var/www/.well-known/techfacts/pubkey.pem

# URL: https://example.com/.well-known/techfacts/pubkey.pem
```

### Key Rotation

```bash
# Move the old pair aside (keep the old public key published until old artifacts expire)
mv .techfacts/keys/ed25519-private.pem .techfacts/keys/ed25519-private.pem.old
mv .techfacts/keys/ed25519-public.pem .techfacts/keys/ed25519-public.pem.old

# Generate a fresh pair
tf-init --generate-keys --no-create-template

# Re-sign an existing artifact with the new key, replacing the old vendor signature
tf-sign artifact.json --key .techfacts/keys/ed25519-private.pem --replace
```

`--replace` removes every existing signature, including auditor and buyer signatures. Ask those parties to sign again, or re-run `tf-sign` without `--replace` to keep both vendor signatures during the transition.

## Troubleshooting

### "Cannot import name 'X' from 'techfacts.Y'"

```bash
# Reinstall in development mode
pip install -e .
```

### "Verification failed"

`tf-verify` lists each reason. The common ones:

- `Signature does not match the artifact or its signature fields`: someone changed the artifact, or a field of the signature entry, after signing. Get a fresh copy from the publisher. Reformatting the JSON (indentation, key order) does not break a signature; changing a value does.
- `No valid signature from KEY`: that key signed nothing in this artifact. Check that you have the signer's current public key:

  ```bash
  # Fingerprint of a public key (compare with public_key_fingerprint in meta.signatures)
  openssl pkey -pubin -in vendor-public.pem -outform DER | openssl dgst -sha256
  ```

- `No supplied public key matches this signature` (status unverified): the entry came from a key you did not pass. Add that signer's key with another `--public-key`.
- `RSA keys must be 4096 bits` or `Unsupported key type`: TechFacts accepts Ed25519 and RSA-4096 keys only.

### "Baseline not found"

```bash
# List the baseline IDs
tf-baselines list

# Use the ID exactly as listed
tf-generate -b TF_CORE_V1 ...      # Correct
tf-generate -b tf-core-v1 ...      # Wrong: that is a file name, not an ID
```

## Best Practices

### 1. Use Version Control for Artifacts

```bash
# Track artifacts (signed, so tf-verify detects later edits)
git add artifacts/*.json
git commit -m "Generated TechFacts v1.2.0"
```

### 2. Separate Keys by Environment

```bash
.techfacts/keys/
├── prod-ed25519-private.pem      # Production signing
├── prod-ed25519-public.pem
├── staging-ed25519-private.pem   # Staging/testing
└── staging-ed25519-public.pem
```

### 3. Automate in CI/CD

```yaml
# .github/workflows/techfacts.yml
name: Generate TechFacts
on:
  release:
    types: [published]
jobs:
  generate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - name: Generate artifact
        env:
          SIGNING_KEY: ${{ secrets.TECHFACTS_SIGNING_KEY }}
        run: |
          pip install techfacts

          # Generate BOM
          syft scan docker:${{ github.repository }}:${{ github.ref_name }} -o cyclonedx-json > sbom.json

          # Generate TechFacts artifact (write the key with mode 600, delete it afterward)
          (umask 077; printf '%s\n' "$SIGNING_KEY" > signing-key.pem)
          tf-generate -b TF_CORE_V1 \
            --input vendor-template.md \
            --sbom sbom.json \
            --no-interactive \
            --key-file signing-key.pem
          rm -f signing-key.pem
```

### 4. Document Deviations Thoroughly

```
❌ Bad: "Legacy requirement"
✅ Good: "HTTP port 80 required for backward compatibility with v1.x clients. Mitigated with automatic HTTPS redirect (301) and HSTS headers."
```

### 5. Publish Artifacts

```bash
# At .well-known endpoint
https://example.com/.well-known/techfacts/
├── pubkey.pem              # Public verification key
├── latest.json             # Latest artifact
└── v1.2.0/
    └── techfacts.json      # Versioned artifacts
```

## Next Steps

1. Generate an artifact: run `tf-init --minimal`, replace the TODO values in `techfacts-template.md`, then run `tf-generate --input techfacts-template.md --all-baselines --no-sign`. `tf-generate` exits 1 without `--input`, and it rejects the template while required fields still hold TODO values.
2. Review the JSON output and understand the structure
3. Add sections as you collect the answers: `tf-init --type full` writes a template with every section
4. Automate artifact generation in CI/CD on release
5. Publish artifacts at `.well-known/techfacts/`

## See Also

- [SCHEMA.md](SCHEMA.md) - Artifact field reference (format 1.0)
- [INTERACTIVE_MODE.md](INTERACTIVE_MODE.md) - Prompts in interactive mode
- [tests/README.md](../tests/README.md) - Integration testing guide
