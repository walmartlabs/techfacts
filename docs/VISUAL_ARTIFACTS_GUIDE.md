# TechFacts Visual Artifacts Guide

## Overview

TechFacts provides two types of visual artifacts for marketing and procurement:

1. **Compliance Badges** - Shields.io-style badges for README.md, marketing sites, and documentation
2. **Summary Cards** - Nutrition label-style cards showing at-a-glance security metrics

---

## Compliance Badges

### What They Show
- Overall compliance score: the mean of the per-baseline scores in `components[].baseline_compliance`
- Baseline-specific compliance (TF_CORE_V1, TF_CRYPTO_ASSURANCE_V1, etc.), labeled for example `Tf Core v1` with `100.0%`
- Vulnerabilities: the highest severity present, for example `1 Critical`, `2 High` or `None Critical`
- Certificate status, for example `1 Expiring`

A badge for an artifact with no `baseline_compliance` data reads `0.0%`, not 100%.

### Usage

```bash
# Overall compliance badge (SVG for web, printed to stdout)
tf-export badge artifact.json > compliance.svg

# Baseline-specific badge
tf-export badge artifact.json --baseline TF_CORE_V1 --output iot-core.svg

# Vulnerability badge
tf-export badge artifact.json --type vulnerability --output vulns.svg

# Certificate status badge
tf-export badge artifact.json --type certificate --output certs.svg

# PNG format for PDFs/presentations (requires cairosvg)
tf-export badge artifact.json --format png --size large --output badge.png
```

`--type` takes `compliance` (default), `vulnerability` or `certificate`. `--format` takes `svg` (default) or `png`. `--size small|medium|large` applies to PNG only. SVG goes to stdout unless you pass `--output`. PNG goes to `<artifact>-<type>-badge.png` unless you pass `--output`. Without `cairosvg` installed, `tf-export` prints a warning and writes SVG content to the output file, so install it before you request PNG.

### Color Coding

Compliance badges use the score. Vulnerability badges use the highest severity: red for critical, orange for high, yellow for medium, green when none is critical.

| Score | Color | Hex |
|:---|:---|:---|
| 90%+ (Excellent) | Green | `#44cc11` |
| 70-89% (Good) | Yellow-Green | `#97ca00` |
| 50-69% (Fair) | Yellow | `#dfb317` |
| 30-49% (Poor) | Orange | `#fe7d37` |
| <30% (Critical) | Red | `#e05d44` |

### Embedding in README.md

```markdown
# ACME IoT Gateway

![TechFacts Compliance](badge-iot-core.svg)
![Vulnerabilities](badge-vulnerabilities.svg)
![Certificates](badge-certificates.svg)

## Security Posture
This device has been validated against TechFacts baselines...
```

### Embedding in HTML

```html
<img src="compliance.svg" alt="TechFacts Compliance: 95.3%" />
```

---

## Summary Card (Nutrition Label)

### What It Shows
- **Header**: TechFacts branding
- **Product Identity**: Vendor, product name, version and assurance level
- **Security Baseline Adherence**: Number of baselines validated, total vulnerabilities and network port count
- **Component Analysis** and **Bill of Materials**: Components, BOM types present (SBOM, CBOM, HBOM, MBOM, OBOM, SaaSBOM, VEX) and package names
- **Cryptographic Posture**: Algorithms and key sizes from the CBOM
- **Vulnerabilities**: Count by severity
- **Certificates**: Valid, Expiring (within 90 days) and Expired counts
- **Network Ports**: Each port with protocol, direction and purpose
- **Industrial Protocols**: Protocols and their authentication settings, for ICS/OT products
- **Validated Baselines**: Checkmark list of the baselines in `components[].inheritance`
- **Footer**: Generation date, source and format version

The card shows facts from the artifact. It has no compliance percentage or star rating. A missing vulnerability list shows `N/A`, and a missing CBOM shows `No crypto analysis`.

### Design Philosophy
Modeled after FDA nutrition labels:
- **Black border bars** for official appearance
- **Bold section dividers** for easy scanning
- **Hierarchical layout** (most important at top)
- **White background** for professional look

### Usage

```bash
# HTML card (for embedding in web pages)
tf-export summary-card artifact.json -f html -o summary-card.html

# PNG card (requires selenium + chromedriver)
tf-export summary-card artifact.json -f png -o summary-card.png
```

### Embedding in HTML Labels

```python
from techfacts.exporters.summary_card import SummaryCardGenerator

generator = SummaryCardGenerator(artifact_path)
card_html = generator.generate_html_card()

# Insert at top of label
full_label = f"""
<!DOCTYPE html>
<html>
<head><title>TechFacts Label</title></head>
<body>
    <div style="max-width: 1200px; margin: 0 auto; padding: 20px;">
        <!-- Summary Card -->
        {card_html}
        
        <!-- Rest of TechFacts Label -->
        <div style="margin-top: 30px;">
            <!-- Full compliance tables, network rules, etc. -->
        </div>
    </div>
</body>
</html>
"""
```

### Embedding in Email/Slack

Since the card is self-contained HTML with inline styles, it can be:
- Copied directly into rich-text emails
- Exported as PNG for Slack/Jira attachments
- Embedded in Confluence/SharePoint pages

---

## Use Cases

### Vendor Marketing
```markdown
# README.md

## Security Certifications

![TechFacts IoT Core](badge-iot-core.svg)
![TechFacts Crypto](badge-crypto.svg)
![Vulnerabilities](badge-vulns.svg)

Our IoT Gateway has been validated against industry-standard TechFacts baselines.
Download full artifact: [techfacts-artifact.json](techfacts-artifact.json)
```

### Procurement Dashboard
```html
<!-- Product comparison table -->
<table>
  <tr>
    <th>Vendor</th>
    <th>Product</th>
    <th>Security Score</th>
    <th>Details</th>
  </tr>
  <tr>
    <td>ACME Corp</td>
    <td>IoT Gateway v2.1.0</td>
    <td><img src="acme-badge.svg" /></td>
    <td><a href="acme-summary.html">View Label</a></td>
  </tr>
</table>
```

### RFP Response
Embed summary card in vendor questionnaire:

> **Question 15**: Describe your product's security posture.
>
> [TechFacts Summary Card PNG]
>
> Our product has been validated against TechFacts baselines with a 95.3% compliance score. See attached techfacts-artifact.json for full details.

### Jira Security Tickets
```
Title: Evaluate ACME IoT Gateway for Production Deployment

Description:
Vendor provided TechFacts artifact. Key findings:

[Attach: summary-card.png]

- Compliance: 95.3% (Excellent)
- Vulnerabilities: 1 Medium (workaround available)
- Certificates: 1 Valid (expires 2027-01-14)
- Network: 2 ports (443/tcp HTTPS, 8883/tcp MQTT-TLS)

Recommendation: Approve with monitoring for v2.2.0 vulnerability fix.
```

---

## Export Formats

| Format | Use Case | Requirements |
|:---|:---|:---|
| **SVG Badge** | Web, README, CI/CD | None |
| **PNG Badge** | PDFs, presentations | `pip install cairosvg` |
| **HTML Card** | Embedding, email | None |
| **PNG Card** | Slack, Jira, PDFs | `pip install selenium` + chromedriver |

---

## Best Practices

### Badge Usage
1. **Place at top of README**: First thing buyers see
2. **Link to artifact**: `[![TechFacts](badge.svg)](techfacts-artifact.json)`
3. **Update on release**: Re-generate badges for each product version
4. **Use baseline-specific**: Show most relevant standard (IoT Core for IoT, Crypto for VPNs)

### Summary Card Usage
1. **HTML for web**: Faster loading, searchable text
2. **PNG for documents**: Better compatibility in PDFs/Word
3. **Embed in labels**: Place at top as "Executive Summary"
4. **Version control**: Commit HTML cards alongside artifacts

### Maintenance
```bash
# CI/CD pipeline (GitHub Actions)
- name: Generate TechFacts Artifacts
  run: |
    pip install techfacts
    tf-generate --input vendor-template.md --all-baselines --no-interactive \
      --key-file "$SIGNING_KEY_PATH" -o artifact.json
    tf-export badge artifact.json -b TF_CORE_V1 -o badge.svg
    tf-export summary-card artifact.json -f html -o summary.html

- name: Commit Artifacts
  run: |
    git add artifact.json badge.svg summary.html
    git commit -m "Update TechFacts artifacts for v${{ env.VERSION }}"
```

---

## Examples

Generate artifacts first, then export:

```bash
# Generate an artifact from the example templates
# (run from the repository root: BOM paths must sit under the template or current directory)
tf-generate \
  --input examples/templates/ot-moxa-iot-gateway-intent-only.md \
  --all-baselines \
  --no-interactive \
  --no-sign \
  --output moxa-artifact.json

# Export badges
tf-export badge moxa-artifact.json -b TF_CORE_V1 -o badge-core.svg
tf-export badge moxa-artifact.json --type vulnerability -o badge-vulns.svg

# Export summary card
tf-export summary-card moxa-artifact.json -f html -o summary-card.html
```

Open in browser:
```bash
open summary-card.html
```
