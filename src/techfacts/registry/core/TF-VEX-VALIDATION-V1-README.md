# TF_VEX_VALIDATION_V1 Baseline

> **Baseline ID:** `TF_VEX_VALIDATION_V1`  
> **Version:** 1.0.0  
> **Controls:** 4 (TF-VEX-001 through TF-VEX-004)  
> **Validation type:** BOM-based (VEX, the Vulnerability Exploitability eXchange)  
> **Definition:** [`tf-vex-validation-v1.json`](./tf-vex-validation-v1.json)

---

## Purpose

This baseline checks a product's vulnerability management from its VEX document. It flags vulnerabilities marked as exploited, unpatched critical CVEs, investigations that stall, and a VEX document that has gone stale. It reads the VEX file only. It makes no network calls and works offline.

| Control | Title | Severity |
| :--- | :--- | :--- |
| `TF-VEX-001` | No Known Exploited Vulnerabilities (KEV) | CRITICAL |
| `TF-VEX-002` | No Critical Unpatched Vulnerabilities | CRITICAL |
| `TF-VEX-003` | Timely Vulnerability Response | MEDIUM |
| `TF-VEX-004` | VEX Document Freshness | MEDIUM |

Every control returns MANUAL when the template names no VEX file. The artifact records FAIL, MANUAL, ERROR and DISCLOSED results as deviations.

---

## Controls

### TF-VEX-001: No Known Exploited Vulnerabilities (KEV)
**Severity:** CRITICAL  
**References:** CISA Binding Operational Directive 22-01, IEC 62443-4-1 SVV-1

**Requirement:** The product must have no vulnerability listed in CISA's Known Exploited Vulnerabilities (KEV) catalog.

**Check:** `VexParser.get_kev_vulnerabilities(vex_path)` looks for exploit indicators in the VEX file. It does not download the KEV catalog, so the VEX document has to carry the exploit status:
- CycloneDX: `analysis.state` of `exploited`, or an advisory URL under `cisa.gov/known-exploited`.
- CSAF: a threat whose category contains `exploit` or whose details say "known exploit" or "actively exploited", or a reference URL under `cisa.gov/known-exploited`.

Results:
- PASS: no exploit indicator found.
- FAIL: one or more vulnerabilities carry an exploit indicator.

**KEV catalog:** https://www.cisa.gov/known-exploited-vulnerabilities-catalog

**Common legitimate deviation:** a patch exists and deployment is scheduled. State the KEV entry date, the patch version, the deployment date and any compensating control (such as an IDS signature or a network isolation rule).

---

### TF-VEX-002: No Critical Unpatched Vulnerabilities
**Severity:** CRITICAL  
**References:** CVSS v3.1 Specification, NIS2 Article 21, IEC 62443-4-1 SVV-1

**Requirement:** The product must have no unpatched vulnerability with CVSS 9.0 or higher.

**Check:** `VexParser.get_critical_vulnerabilities(vex_path, min_cvss)` applies a status filter to CSAF files only. A CSAF vulnerability is skipped when its `product_status` lists `known_not_affected`, `not_affected`, `fixed` or `first_fixed` and lists neither `known_affected` nor `under_investigation`. CycloneDX files have no status filter, so every CycloneDX vulnerability with a CVSS score at or above the threshold counts.
- PASS: no counted vulnerability at CVSS 7.0 or higher.
- INFO: counted vulnerabilities between CVSS 7.0 and 8.9 only. The result is advisory.
- FAIL: one or more counted vulnerabilities at CVSS 9.0 or higher.

**Deviation example:** a critical CVE in a third-party library with no vendor patch yet. Name the library and version, the expected patch date and the compensating controls.

---

### TF-VEX-003: Timely Vulnerability Response
**Severity:** MEDIUM  
**References:** NIST SP 800-40 Rev. 4, IEC 62443-4-1 SVV-1

**Requirement:** No vulnerability may stay "under investigation" for more than 90 days.

**Check:** `VexParser.get_stale_investigations(vex_path, max_age_days=90)`. A CSAF vulnerability counts when its `product_status` lists `under_investigation`; its age runs from `discovery_date`, or `release_date` when `discovery_date` is absent. A CycloneDX vulnerability counts when its `analysis.state` is `in_triage`; its age runs from the vulnerability's `updated` field, or `created` when `updated` is absent. Entries without a date are skipped. Remediations and concluded states (`not_affected`, `false_positive`, `resolved`, `exploitable`) do not count.
- PASS: no entry older than 90 days.
- FAIL: one or more entries older than 90 days.

**VEX status definitions (CSAF):**
- `affected`: the product is exploitable through this vulnerability.
- `not_affected`: the component is present but the vulnerability is not exploitable (state why).
- `fixed`: a patch or update exists (state the version).
- `under_investigation`: the vendor is still analyzing the vulnerability.

**Deviation example:** an investigation that needs reverse engineering. Publish an interim workaround and a date for the final determination.

---

### TF-VEX-004: VEX Document Freshness
**Severity:** MEDIUM  
**References:** NIST SP 800-40 Rev. 4, NIS2 Article 21

**Requirement:** The VEX document must have been updated within the last 180 days.

**Check:** `VexParser.validate_vex_freshness(vex_path, max_age_days=180)` reads `document.tracking.current_release_date` (CSAF) or `metadata.timestamp` (CycloneDX).
- PASS: the document is 180 days old or newer.
- FAIL: the document is older than 180 days.

Regenerate the VEX document when a new CVE affects your components, when you release a patch, when an investigation changes status, and at least quarterly.

**Deviation example:** a stable product with no component changes. Add a statement that no new CVEs affect the product since the last update, and give the date of the next review.

---

## VEX generation

List the VEX file in the Lifecycle section of the vendor template, or pass it with `--vex` or `-B`:

```markdown
## Lifecycle

- **VEX:** ./bom/product-vex.json
```

Grype writes a CycloneDX document from an SBOM:

```bash
grype sbom:./bom/product-sbom.json -o cyclonedx-vex > bom/product-vex.json
```

See [docs/BOM_QUICKSTART.md](../../../../docs/BOM_QUICKSTART.md) and [docs/VENDOR_TOOLING_GUIDE.md](../../../../docs/VENDOR_TOOLING_GUIDE.md) for other tools. The VEX baseline checks read CycloneDX VEX and CSAF VEX files only. An OpenVEX file yields no findings for TF-VEX-001 through TF-VEX-003, and TF-VEX-004 fails with "Unknown VEX format (not CSAF or CycloneDX)".

### Manual VEX creation (CSAF VEX format)
```json
{
  "$schema": "https://docs.oasis-open.org/csaf/csaf/v2.0/csaf_json_schema.json",
  "document": {
    "category": "csaf_vex",
    "title": "TechFacts VEX for MyProduct v1.2.0",
    "tracking": {
      "id": "mycompany-vex-2025-001",
      "status": "final",
      "version": "1",
      "revision_history": [
        {
          "number": "1",
          "date": "2025-01-13T12:00:00Z",
          "summary": "Initial VEX release for v1.2.0"
        }
      ],
      "current_release_date": "2025-01-13T12:00:00Z"
    }
  },
  "product_tree": {
    "branches": [
      {
        "name": "MyCompany",
        "category": "vendor",
        "branches": [
          {
            "name": "MyProduct",
            "category": "product_name",
            "branches": [
              {
                "name": "1.2.0",
                "category": "product_version"
              }
            ]
          }
        ]
      }
    ]
  },
  "vulnerabilities": [
    {
      "cve": "CVE-2024-12345",
      "product_status": {
        "known_not_affected": [
          "MyCompany:MyProduct:1.2.0"
        ]
      },
      "threats": [
        {
          "category": "impact",
          "details": "This vulnerability affects only the optional telemetry module, which is disabled by default in our product. Customers who have not explicitly enabled telemetry are not affected.",
          "product_ids": ["MyCompany:MyProduct:1.2.0"]
        }
      ]
    },
    {
      "cve": "CVE-2024-54321",
      "product_status": {
        "fixed": [
          "MyCompany:MyProduct:1.2.0"
        ]
      },
      "remediations": [
        {
          "category": "vendor_fix",
          "details": "Update to version 1.2.0 or later",
          "product_ids": ["MyCompany:MyProduct:1.2.0"],
          "url": "https://example.org/security/advisories/2025-001"
        }
      ]
    }
  ]
}
```

---

## Integration with TechFacts artifacts

The artifact references the VEX file under `security_profiles.lifecycle.bom_references` of each component. Each deviation sits in the component's `deviations` list, and its `id` carries the baseline ID.

```json
{
  "meta": {
    "baseline_standards": ["TF_CORE_V1", "TF_VEX_VALIDATION_V1"],
    "assurance_level": "SELF_ATTESTED"
  },
  "components": [
    {
      "name": "Gateway firmware",
      "security_profiles": {
        "lifecycle": {
          "bom_references": {
            "vex": { "path": "./bom/product-vex.json", "format": "cyclonedx" }
          }
        }
      },
      "deviations": [
        {
          "id": "TF_VEX_VALIDATION_V1-TF-VEX-001",
          "requirement": "Device must have ZERO vulnerabilities listed in CISA's Known Exploited Vulnerabilities (KEV) catalog.",
          "status": "NON_COMPLIANT",
          "justification": "CVE-2024-12345 added to KEV catalog 2025-01-10. Vendor patch released 2025-01-12, deployment in progress.",
          "mitigation": {
            "control": "TF-VEX-001",
            "description": "IDS signature deployed to detect exploit attempts. Patch deployment scheduled for the 2025-01-15 maintenance window."
          },
          "risk_level": "ACCEPTED_LOW"
        }
      ]
    }
  ]
}
```

`risk_level` takes one of `INFO`, `ACCEPTED_LOW`, `ACCEPTED_MEDIUM`, `CRITICAL` or `UNASSESSED` (nobody rated the risk). This excerpt omits the other required fields.

---

## Running the baseline

```bash
tf-generate \
  --input techfacts-template.md \
  --baseline TF_VEX_VALIDATION_V1 \
  --no-interactive \
  --no-sign \
  --output techfacts-artifact.json
```

The console ends with a compliance table such as this (from the Moxa example template):

```
┏━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━━┳━━━━━━━━━━━━┓
┃ Baseline             ┃ Compliance ┃ Deviations ┃
┡━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━━╇━━━━━━━━━━━━┩
│ TF_VEX_VALIDATION_V1 │      75.0% │          1 │
└──────────────────────┴────────────┴────────────┘
```

With `--no-interactive`, each deviation gets risk level `UNASSESSED` and the justification "Auto-generated: Review required". Edit the risk level, justification and mitigation before you sign and publish the artifact.

---

## References

- **CISA KEV Catalog:** https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- **CISA BOD 22-01:** https://www.cisa.gov/binding-operational-directive-22-01
- **CycloneDX VEX:** https://cyclonedx.org/capabilities/vex/
- **CSAF 2.0:** https://docs.oasis-open.org/csaf/csaf/v2.0/csaf-v2.0.html
- **OpenVEX:** https://github.com/openvex/spec
- **NIS2 Directive (EU 2022/2555):** https://eur-lex.europa.eu/eli/dir/2022/2555

---

**Feedback & Issues:** https://github.com/walmartlabs/techfacts/issues  
**Baseline JSON:** [tf-vex-validation-v1.json](./tf-vex-validation-v1.json)
