# CycloneDX Attestation Export

---

## Overview

`tf-generate --export-cyclonedx PATH` writes the validation results of a generated artifact as an in-toto Statement with a CycloneDX attestation predicate type (`https://cyclonedx.org/attestation/v1`). Tools that read in-toto statements can ingest the file without parsing the TechFacts artifact.

The export is a summary. It carries baseline control counts, BOM types, vulnerability counts, certificate counts, and signature metadata. It does not carry deviations, BOM paths, or the SBOM itself.

---

## Usage

```bash
tf-generate \
  --input template.json \
  --all-baselines \
  --no-interactive \
  --sign \
  --output artifact.json \
  --export-cyclonedx attestation.json
```

`tf-generate` writes the attestation after it generates and signs the artifact. The standalone `tf-export` command offers only `badge` and `summary-card`; it has no CycloneDX format.

The Python class `techfacts.exporters.cyclonedx_exporter.CycloneDXExporter` also writes YAML (`output_format="yaml"`). The CLI option writes JSON.

---

## Data Flow

```
TechFactsArtifact + baseline validation results
        ↓
CycloneDXExporter.export_attestation()
        ↓
in-toto Statement (JSON)
        ├─ subject: product name and artifact digest
        ├─ predicateType: https://cyclonedx.org/attestation/v1
        └─ predicate:
            ├─ baselines: control counts per baseline
            ├─ bom_metadata: BOM types, SBOM component count, vulnerability counts
            ├─ cryptographic_assets: certificate counts
            └─ signatures: one entry per meta.signatures entry
```

---

## Attestation Structure

This output comes from a run of `tf-generate` on `examples/templates/gold-standard-full-coverage.json` with all baselines and one Ed25519 signature. The baselines list is cut to two entries.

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
      },
      {
        "id": "TF_VEX_VALIDATION_V1",
        "version": "1.0.0",
        "compliance_status": "COMPLIANT_WITH_DEVIATIONS",
        "passed_controls": 3,
        "failed_controls": 1,
        "manual_controls": 0,
        "info_controls": 0,
        "disclosed_controls": 0,
        "total_controls": 4
      }
    ],
    "bom_metadata": {
      "total_boms": 7,
      "bom_types": [
        {"type": "SBOM", "count": 1},
        {"type": "CBOM", "count": 1}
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
    ],
    "source_image": "Acme Industrial Systems/EdgeGuard X9 Industrial Edge Controller:5.4.2 (Ubuntu 22.04 LTS) (SBOM, CBOM, HBOM, MBOM, OBOM, SaaSBOM, VEX)"
  }
}
```

The real output lists all seven BOM types and all eight baselines.

### Field notes

| Field | Source |
|---|---|
| `subject[0].digest.sha256` | SHA-256 of the RFC 8785 canonical JSON of the artifact without `meta.signatures` |
| `predicate.techfacts_version` | Format version named in the artifact's `$schema` URL |
| `baselines[].compliance_status` | `COMPLIANT` when the baseline result is compliant, otherwise `COMPLIANT_WITH_DEVIATIONS` |
| `baselines[].failed_controls` | FAIL results plus ERROR results (a check that raised verified nothing) |
| `bom_metadata.bom_types` | Keys present in the component's `lifecycle.bom_references` |
| `bom_metadata.sbom_components` | `lifecycle.sbom_data.component_count` |
| `bom_metadata.*_vulnerabilities` | `observability.vulnerability_summary` of the component |
| `cryptographic_assets` | `{total_certificates, expired_certificates}` from `security.certificates` of the component |
| `signatures[]` | One entry per `meta.signatures` entry; the value is shortened to a 16-character preview |

`bom_metadata`, `cryptographic_assets`, and the vulnerability counts describe one component. The exporter raises `ComponentCountError` for an artifact with more than one.

---

## Interoperability

The file follows the in-toto Statement v1 layout (`_type`, `subject`, `predicateType`, `predicate`). The predicate content is TechFacts-specific. Check each consuming tool's documentation for the predicate types it accepts.

---

## References

- [CycloneDX Specification v1.6](https://cyclonedx.org/docs/1.6/)
- [in-toto Attestation Framework](https://github.com/in-toto/attestation)
- Exporter source: `src/techfacts/exporters/cyclonedx_exporter.py`
