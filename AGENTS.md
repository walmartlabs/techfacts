# TechFacts: AI Agent Instructions

> **Release:** 1.0.0-rc2 | **Artifact format:** 1.0 | **License:** Apache-2.0

---

## 0. Quick Reference

- **Before writing any prose/docs/commits:** Apply stop-slop rules ([Section 7](#7-writing-standards-stop-slop)).
- **Before helping a vendor build a TechFacts file:** Read [SKILL.md](SKILL.md) (authoritative interview flow + schema reference).
- **Before modifying schema or adding fields:** Read [src/techfacts/models/artifact.py](src/techfacts/models/artifact.py) (Pydantic models are source of truth).

---

## 1. What TechFacts Does

Replaces manual SIG/CAIQ questionnaires with a cryptographically signed, machine-readable "Security Nutrition Label" for IT/OT/IoT devices.

**Core principles:**
- **Silence is Compliance.** Report only deviations, not 200 passed checks.
- **BOM-First.** Vendors supply pre-generated BOMs (syft, trivy, grype). No runtime inspection.
- **Template-Driven.** `bom_references` in the vendor template drives BOM auto-scan. No `--sbom` args needed.
- **Fractal Resolution.** Executive: HTML label badges. NetOps: port/protocol tables. Security: JSON artifact.

**Active baselines (8):**
- `TF_CORE_V1` (5 controls), `TF_CRYPTO_ASSURANCE_V1` (5), `TF_VEX_VALIDATION_V1` (4), `TF_NETWORK_INTENT_V1` (9), `TF_NETWORK_INFRASTRUCTURE_V1` (5), `TF_IEC62443_SL_V1` (10), `TF_IDENTITY_ACCESS_V1` (6), `TF_LIFECYCLE_V1` (6)

**8 security profiles:** `ConnectivityProfile`, `SecurityProfile`, `PhysicalProfile`, `ObservabilityProfile`, `LifecycleProfile`, `CloudProfile`, `AITransparencyProfile`, `ComplianceProfile`

**7 BOM types:** SBOM (CycloneDX/SPDX), CBOM, VEX (CycloneDX/CSAF/OpenVEX), HBOM, MBOM, SaaSBOM, OBOM

---

## 2. Data Flow

```
Vendor Template (.md) + BOMs
        ↓ tf-generate --input template.md --all-baselines
   [BOM Auto-Scan from bom_references]
        ↓
   [File Loaders] → SystemInventory (Pydantic)
        ↓
   [ValidationEngine] → [BaselineRegistry] → [Checker Classes]
        ↓
   [TechFactsArtifact (Pydantic)] → model_dump(by_alias=True)
        ↓                    ↓
   JSON artifact        HTML Label (label_generator.py)
```

**Recommended CLI:**
```bash
tf-generate --input template.md --all-baselines --no-interactive --no-sign
```

---

## 3. Code Principles

1. **Pydantic is source of truth.** `model_dump(by_alias=True, exclude_none=True)` for JSON. Never build dicts manually. Exception: `BaselineControl` (JSON registry, not Pydantic).
2. **Baselines are immutable.** Read-only versioned artifacts in `src/techfacts/registry/core/`. Inject template data via `control.params` at registration time.
3. **BOM loading before validation.** `file_loaders.py` loads, `ValidationEngine` validates. Never mix. `SystemInventory` built once, reused by all checkers.
4. **Deviations only.** Report `FAIL`, `MANUAL`, `ERROR` (a checker that raised) and `DISCLOSED` (vendor-disclosed) results as deviations. Passed controls are implied by the baseline ID.
5. **HTML from models.** Dot notation (`artifact.meta.assurance_level`). f-strings only, no template engine. All 8 profiles rendered.
6. **Sign content, not structure.** Each `meta.signatures` entry signs the RFC 8785 canonical JSON (`techfacts.crypto.canonical`) of `{"artifact": <artifact without meta.signatures>, "context": "techfacts-artifact-signature-v1", "signature": <entry without value>}`. Verify the parsed file, never a re-dumped model. Ed25519 default, RSA-4096 alternative. `tests/unit/crypto/test_signature_vectors.py` pins the bytes; a change there breaks every signed artifact.

---

## 4. Development Constraints

- **License:** Apache 2.0. No proprietary code. No MIT references.
- **Language:** Python 3.11.4+ (3.11, 3.12, 3.13 tested), Pydantic v2, type hints. Use `pathlib` not `os.path`.
- **Venv:** `venv-techfacts/` (not `.venv`). Ruff via `python3 -m ruff`.
- **Testing:** Pytest with fixtures, parametrization, mocking.
- **No `0.0.0.0/0`** for ingress (TF-NET-002 hard constraint).
- **Offline-capable.** No external API calls during validation.
- **Machine-actionable fields.** Connectivity profile must be parsable by firewall orchestrators without regex.
- **Sort at construction**, not presentation. Build Pydantic models from discovery data directly.

**Patterns:**
- Checker: dedicated class per control with `check()` method
- File Loader: `load_sbom_from_file()`, `load_vex_from_file()`
- Registry: baselines from `src/techfacts/registry/core/*.json` at runtime
- Builder: `ArtifactBuilder` + `ProfileFactory`
- CLI: Click + Rich

---

## 5. Licensing Header (REQUIRED on every `.py` file)

```python
# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.
```

Use `#` comment lines only. Header first, module docstring after blank line. Applies to all `.py` under `src/` and `tests/`.

---

## 6. Key Terminology

| Term | Meaning |
|---|---|
| Artifact | Signed JSON output file |
| Baseline | Versioned control set (e.g., `TF_CORE_V1`) |
| Deviation | Documented exception where a control fails |
| Checker | Python class validating one control |
| Inventory | Loaded BOM data (`SystemInventory` Pydantic model) |
| Label | HTML "Nutrition Facts" procurement report |
| Template | Vendor Markdown/JSON with identity, profiles, `bom_references` |

---

## 7. Writing Standards (stop-slop)

Apply to all prose: docs, commits, comments, user-facing text.

**Banned:** "It's important to note", "Remember that", "Essentially", "Notably", "Fundamentally", "Bottom Line:", em dashes for emphasis (`---`, ` -- `), fabricated persona quotes, "powerful/robust/comprehensive/cutting-edge/revolutionary", pull-quote closers, "Short Answer / Long Answer" structure.

**Required:** Active voice. Specific language ("4 hours to 15 minutes", not "dramatically reduces"). No emoji in technical docs (CLI output and HTML labels only).

---

## 8. Key Files

| File | Purpose |
|---|---|
| `SKILL.md` | AI vendor interview workflow (authoritative) |
| `techfacts-template.md` | Default vendor template (all 8 profiles) |
| `src/techfacts/models/artifact.py` | Pydantic schema (~5,700 lines, source of truth) |
| `src/techfacts/cli/commands/generate_cmd.py` | `tf-generate` entry point |
| `src/techfacts/reporting/label_generator.py` | HTML label renderer (~8,000 lines) |
| `src/techfacts/cli/workflows/artifact_builder.py` | Artifact construction |
| `src/techfacts/cli/profile_factory.py` | Profile construction from template + BOMs |
| `src/techfacts/validation/file_loaders.py` | BOM loading (SBOM, CBOM, VEX, HBOM, etc.) |
| `src/techfacts/registry/core/` | Baseline JSON definitions |
| `examples/templates/` | Vendor templates (gold standard, minimal, Moxa, Rockwell, Siemens) |
| `examples/bom/` | BOM files for four example products (7 BOM types each) |
| `examples/artifacts/` | Generated example artifacts |

**Known limitations:** Windows BOM tooling gaps; AI transparency baseline not yet implemented.

**Regulatory alignment:** NIS2 Art.21 (MBOM), CRA (`TF_CORE_V1`+`LifecycleProfile`), EO 14028 (SBOM), NIST 800-53 (cited by TF-IAM-004), EU AI Act (`AITransparencyProfile`), GDPR (`CloudProfile`).
