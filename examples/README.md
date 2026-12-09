# TechFacts Examples

This directory holds four example products. Each one has a vendor template, seven BOM files, a generated artifact, and an HTML label. Use them to see what `tf-generate` reads and what it writes.

## Contents

```
examples/
├── README.md
├── OT-SHOWCASE.md                 # Walkthrough of the three OT products
├── regenerate_templates.sh        # Rebuilds the JSON templates, artifacts and labels
├── templates/                     # Vendor templates (Markdown, with JSON copies)
├── bom/                           # BOM files for each product (see bom/README.md)
├── artifacts/                     # Generated artifacts
├── labels/                        # HTML labels rendered from the artifacts
└── ci/                            # GitHub Actions and GitLab publish pipelines
```

### Products

| Product | Vendor | Template | Artifact | Label |
| :--- | :--- | :--- | :--- | :--- |
| EdgeGuard X9 Industrial Edge Controller | Acme Industrial Systems | [`templates/gold-standard-full-coverage.md`](templates/gold-standard-full-coverage.md) | [`artifacts/gold-standard-techfacts.json`](artifacts/gold-standard-techfacts.json) | [`labels/gold-standard-label.html`](labels/gold-standard-label.html) |
| ThingsPro Gateway UC-8112A | Moxa Inc. | [`templates/ot-moxa-iot-gateway-intent-only.md`](templates/ot-moxa-iot-gateway-intent-only.md) | [`artifacts/moxa-gateway-techfacts.json`](artifacts/moxa-gateway-techfacts.json) | [`labels/moxa-gateway-label.html`](labels/moxa-gateway-label.html) |
| SIMATIC S7-1500 PLC | Siemens AG | [`templates/ot-siemens-s7-1500-plc-intent-only.md`](templates/ot-siemens-s7-1500-plc-intent-only.md) | [`artifacts/siemens-plc-techfacts.json`](artifacts/siemens-plc-techfacts.json) | [`labels/siemens-plc-label.html`](labels/siemens-plc-label.html) |
| FactoryTalk View SE HMI Server | Rockwell Automation | [`templates/ot-rockwell-factorytalk-hmi-intent-only.md`](templates/ot-rockwell-factorytalk-hmi-intent-only.md) | [`artifacts/rockwell-hmi-techfacts.json`](artifacts/rockwell-hmi-techfacts.json) | [`labels/rockwell-hmi-label.html`](labels/rockwell-hmi-label.html) |

Each template has a `.json` copy beside it. The Acme template fills in every profile. The Moxa, Siemens and Rockwell templates focus on network intent. [`templates/minimal-template.md`](templates/minimal-template.md) is a blank starter with TODO placeholders and no BOM paths.

The BOM directory holds a CBOM, HBOM, MBOM, OBOM, SaaSBOM, SBOM and VEX file for each product, named `<product>-<type>.json`.

The example products and their data are illustrative. They are not security statements by the named vendors.

## Run an example

Run these commands from the repository root. `tf-generate` reads BOM paths from the template and accepts them only under the current directory or the template's directory.

```bash
# Generate an artifact and an HTML label from the Moxa template
tf-generate \
  --input examples/templates/ot-moxa-iot-gateway-intent-only.md \
  --all-baselines \
  --no-interactive \
  --no-sign \
  --output /tmp/moxa-artifact.json \
  --export-label /tmp/moxa-label.html

# Check the artifact (an unsigned artifact produces a warning)
tf-validate /tmp/moxa-artifact.json --no-strict
```

To sign the artifact, create a key with `tf-init`, then pass the private key to `tf-generate --key-file` or run `tf-sign` afterward. Check the signature with `tf-verify` or `tf-validate --public-key`.

```bash
tf-sign /tmp/moxa-artifact.json --key .techfacts/keys/ed25519-private.pem
tf-verify /tmp/moxa-artifact.json --public-key .techfacts/keys/ed25519-public.pem
```

### Signed example artifacts

A throwaway Ed25519 key signed the four artifacts in `artifacts/`. Its private half was deleted after signing, so nobody can sign with it again. Its public half is `keys/demo-vendor-public.pem`:

```bash
tf-verify examples/artifacts/moxa-gateway-techfacts.json \
  --public-key vendor=examples/keys/demo-vendor-public.pem
```

The signatures show how signing works. They are not statements by the named vendors. Never commit a private key.

## Regenerate the examples

```bash
./examples/regenerate_templates.sh
SIGNING_KEY=/path/to/private.pem ./examples/regenerate_templates.sh
```

Run it from the repository root. It converts each Markdown template to JSON, runs `tf-generate --all-baselines` for the four products, and writes the artifacts and labels listed above. With `SIGNING_KEY` set it signs each artifact with that key; without it the artifacts are unsigned.

## Why the examples show deviations

Some controls compare BOM dates with the date the artifact was generated. The example BOMs keep their original dates, so the artifacts list these deviations:

- TF-VEX-004: each VEX document is more than 180 days old.
- TF-VEX-003: the Acme, Siemens and Rockwell VEX files each list a vulnerability `under_investigation` since 2024.
- TF-CRYPTO-003: a Moxa and a Rockwell certificate have expired, and an Acme and a Rockwell certificate expire within 90 days.

Regenerating on a later date can add deviations of the same kind.

## What an artifact contains

The field reference is [docs/SCHEMA.md](../docs/SCHEMA.md). The format version is 1.0, and the schema is published at `https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json`. At the top level:

- `meta`: report ID, timestamp, assurance level, `baseline_standards` (the baselines the artifact was validated against) and `signatures` (one entry per signer).
- `product_identity`: vendor, product name, version, CPE and SWID.
- `vendor_governance`: certifications, privacy policy, SDLC attestation, background checks.
- `components`: each component carries its `security_profiles` and its `deviations`.
- `iec62443_sl_capability`: the SL-C score, present when `TF_IEC62443_SL_V1` ran.

The eight security profiles under each component are `connectivity`, `security`, `physical`, `observability`, `lifecycle`, `cloud`, `ai_transparency` and `compliance`. Vulnerability disclosure answers live in `compliance`. BOM file references live in `lifecycle.bom_references`.

An artifact lists a deviation for each control that FAILs, needs MANUAL review, raised an ERROR, or the vendor DISCLOSED. Controls that pass appear only through the baseline IDs in `meta.baseline_standards`.

## Baselines

`--all-baselines` loads the eight baselines in `src/techfacts/registry/core/`. Run `tf-baselines list` for the current list, and `tf-baselines show <ID>` for the controls in one baseline.

| Baseline | Version | Controls |
| :--- | :--- | :--- |
| `TF_CORE_V1` | 3.0.0 | 5 |
| `TF_CRYPTO_ASSURANCE_V1` | 1.0.0 | 5 |
| `TF_VEX_VALIDATION_V1` | 1.0.0 | 4 |
| `TF_NETWORK_INTENT_V1` | 1.0.0 | 9 |
| `TF_NETWORK_INFRASTRUCTURE_V1` | 1.0.0 | 5 |
| `TF_IEC62443_SL_V1` | 1.0.0 | 10 |
| `TF_IDENTITY_ACCESS_V1` | 1.0.0 | 6 |
| `TF_LIFECYCLE_V1` | 1.0.0 | 6 |

## Build your own

1. Copy [`templates/minimal-template.md`](templates/minimal-template.md), or run `tf-init --minimal`.
2. Fill in the fields. The wizard (`tf-wizard`) and [SKILL.md](../SKILL.md) can walk you through them.
3. Run `tf-validate-template your-template.md`.
4. Generate BOM files with syft, trivy or cdxgen and list their paths in the Lifecycle section of the template.
5. Run `tf-generate --input your-template.md --all-baselines --no-interactive`.

## More

- [docs/SCHEMA.md](../docs/SCHEMA.md): field reference
- [docs/QUICKSTART.md](../docs/QUICKSTART.md): first artifact walkthrough
- [ci/README.md](ci/README.md): CI/CD publish templates
- Issues: https://github.com/walmartlabs/techfacts/issues
