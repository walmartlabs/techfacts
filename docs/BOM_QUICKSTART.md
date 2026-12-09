# BOM Quick-Start Guide

> Generate an SBOM and VEX for your product in under 5 minutes.

---

## What Are These Files?

Buyers use Bill of Materials (BOM) files to verify what software ships
inside your product and whether any known vulnerabilities affect it.

| File | What It Contains | Why Buyers Want It |
|---|---|---|
| **SBOM** | Every library, framework, and OS package in your product | Check for known vulnerabilities and license compliance |
| **VEX** | Your assessment of which vulnerabilities actually affect your product | Distinguish real risk from false positives |
| **CBOM** | Cryptographic algorithms and key sizes your product uses | Verify encryption strength and quantum readiness |

HBOM, MBOM, OBOM, and SaaSBOM cover hardware, manufacturing,
operations, and SaaS dependencies respectively.
See [docs/SBOM_ECOSYSTEM_INTEGRATION.md](SBOM_ECOSYSTEM_INTEGRATION.md) for full details on all 7 types.

---

## Generate Yours in 5 Minutes

### Step 1: Install Tools

```bash
# Syft generates SBOMs from images, binaries, or directories
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin

# Grype matches an SBOM against vulnerability databases
curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /usr/local/bin
```

### Step 2: Generate Your SBOM

Pick the command that matches your product:

| Your product is... | SBOM command |
|---|---|
| **Container image** | `syft <image>:<tag> -o cyclonedx-json > bom/product-sbom.json` |
| **Source repository** | `trivy fs . --format cyclonedx --output bom/product-sbom.json` |
| **Compiled binary** | `syft file:<path> -o cyclonedx-json > bom/product-sbom.json` |
| **Node.js project** | `cdxgen -o bom/product-sbom.json .` |
| **Python project** | `cdxgen -t python -o bom/product-sbom.json .` |

### Step 3: Generate Your VEX

```bash
grype sbom:bom/product-sbom.json -o cyclonedx-json > bom/product-vex.json
```

`tf-generate` reads this file as a VEX document because it is CycloneDX JSON with a `vulnerabilities` list. Grype lists the vulnerabilities it finds. It does not record your assessment. Review the output and, for each vulnerability, decide:
- **not_affected**: your product does not use the vulnerable code path
- **fixed**: you have already patched it
- **under_investigation**: you are still evaluating

### Step 4: Place Files and Update Your Template

Put all BOM files in a `bom/` directory next to your template:

```
your-project/
├── techfacts-template.md
└── bom/
    ├── product-sbom.json
    └── product-vex.json
```

Update the Lifecycle section in your template:

```markdown
## Lifecycle

- **SBOM:** ./bom/product-sbom.json
- **VEX:** ./bom/product-vex.json
```

Run `tf-generate --input techfacts-template.md --all-baselines` and the
tool auto-discovers BOM files from `bom_references`.

---

## Optional: CBOM for Cryptographic Transparency

If your product uses encryption and you want to declare your
cryptographic posture:

```bash
# Generate a CBOM with cdxgen
cdxgen --include-crypto -o bom/product-cbom.json .
```

Update your template:
```markdown
- **CBOM:** ./bom/product-cbom.json
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `syft` not found | Install via the curl command above or `brew install syft` |
| Empty SBOM (0 components) | For binaries, try `syft file:<path>` instead of `syft <path>` |
| SBOM has wrong format | Ensure you use `-o cyclonedx-json` (not SPDX or table) |
| VEX shows hundreds of CVEs | Expected for products with many dependencies. Review and triage each one. |
| `tf-generate` ignores BOM files | Check that `bom_references` paths in the Lifecycle section are correct relative to the template |

---

## Next Steps

- Run `tf-generate --input techfacts-template.md --all-baselines --no-sign` to validate
- Review the HTML label for your compliance score
- See [docs/SBOM_ECOSYSTEM_INTEGRATION.md](SBOM_ECOSYSTEM_INTEGRATION.md) for CI/CD pipeline integration
