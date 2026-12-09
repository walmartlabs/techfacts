# TechFacts Quick Start

Get a signed artifact and HTML label in under 15 minutes.

---

## Installation

```bash
python3 -m venv venv-techfacts
source venv-techfacts/bin/activate

pip install techfacts

# Confirm installation
tf-generate --version
tf-baselines list
```

TechFacts needs Python 3.11.4 or later. To work from source instead, clone `https://github.com/walmartlabs/techfacts.git` and run `pip install -e .` in the clone.

---

## Step 1: Create a vendor template

The vendor template is the primary input to `tf-generate`. It describes your product, security posture, network requirements, and references to your BOM files.

**Option A: Use the browser wizard**

```bash
tf-wizard
```

This starts a local server at `http://127.0.0.1:8321` and opens your browser at the address it prints, which carries a token for this run. The wizard walks through all sections and exports a completed Markdown template. In a clone you can also open `docs/wizard/index.html` directly in a browser; see [tf-wizard](CLI_GUIDE.md#tf-wizard) for what Generate Label needs then.

**Option B: Start from a minimal template**

```bash
tf-init --minimal
```

This creates signing keys in `.techfacts/keys/`, a `bom/` folder for your BOM files and a starter template in `techfacts-template.md`. Replace the `TODO` values with your product details, then check it:

```bash
tf-validate-template techfacts-template.md
```

`tf-init --type iot` writes only a template, with the sections that apply to a product type (`saas`, `iot`, `software`, `appliance` or `full`).

---

## Step 2: Generate BOM files (optional but recommended)

TechFacts reads pre-generated BOM files. You choose the tooling.

```bash
# Software BOM with syft
syft scan docker:myapp:latest -o cyclonedx-json > sbom.json

# Vulnerability data with grype (CycloneDX output with a vulnerabilities list)
grype sbom:sbom.json -o cyclonedx-json > vex.json

# Cryptographic assets with cdxgen
cdxgen --include-crypto -o cbom.json /path/to/app
```

Add these paths to your template's Lifecycle section (`- **SBOM:** ./sbom.json`) or its `bom_references`, and `tf-generate` loads them. Each path must sit under the template's directory or the current directory.

---

## Step 3: Generate the artifact

```bash
tf-generate \
  --input techfacts-template.md \
  --all-baselines \
  --no-interactive \
  --no-sign \
  --export-label artifact.html \
  --output artifact.json
```

The `--no-sign` flag skips cryptographic signing during development. Remove it for production builds and provide a key file with `--key-file`.

---

## Step 4: Review the output

Open `artifact.html` in a browser to see the HTML label. Open `artifact.json` to inspect the raw attestation.

Deviations (controls that failed) appear in both files with their justifications and risk levels. If the template has controls that need justification and you are not running with `--no-interactive`, the tool will prompt you to document each one.

---

## Step 5: Sign and publish (production)

```bash
# Generate signing keys (one-time setup; tf-init --minimal already did).
# tf-init asks whether to add an RSA-4096 pair.
tf-init --no-create-template

# Generate the signed artifact
tf-generate \
  --input techfacts-template.md \
  --all-baselines \
  --no-interactive \
  --key-file .techfacts/keys/ed25519-private.pem \
  --export-label artifact.html \
  --output artifact.json

# Validate the signature
tf-validate artifact.json --public-key .techfacts/keys/ed25519-public.pem
```

Publish the artifact and public key at:

```
https://example.com/.well-known/techfacts/product-v1.0.json
https://example.com/.well-known/techfacts/pubkey.pem
```

---

## CI/CD example

```bash
#!/bin/bash
set -e

VERSION=${1:-latest}

# Generate BOMs
syft scan docker:myapp:${VERSION} -o cyclonedx-json > sbom.json
grype sbom:sbom.json -o cyclonedx-json > vex.json

# Generate artifact (keys injected from CI secrets)
tf-generate \
  --input vendor-template.md \
  --all-baselines \
  --no-interactive \
  --sbom sbom.json \
  --vex vex.json \
  --key-file "${SIGNING_KEY_PATH}" \
  --export-label "artifacts/label-${VERSION}.html" \
  --output "artifacts/artifact-${VERSION}.json"

# Validate
tf-validate "artifacts/artifact-${VERSION}.json" \
  --public-key "${PUBLIC_KEY_PATH}"
```

---

## Next steps

- [CLI_GUIDE.md](./CLI_GUIDE.md): all 11 commands and their options
- [VENDOR_TOOLING_GUIDE.md](./VENDOR_TOOLING_GUIDE.md): BOM generation tool selection
- [CUSTOM_BASELINES.md](./CUSTOM_BASELINES.md): authoring your own baseline controls
- [SKILL.md](../SKILL.md): AI-assisted template completion workflow
