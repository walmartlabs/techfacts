# TechFacts Schema Contributor Guide

This guide explains how to modify, extend, and maintain the TechFacts Pydantic schema.
It covers the model hierarchy, how to add new profiles and controls, how schema changes
propagate to downstream consumers, and the validation patterns used throughout.

**Audience:** Contributors who need to modify `artifact.py`, add baseline controls,
or update the HTML label generator.

---

## File Map

| File | Lines | Purpose |
|---|---|---|
| [`src/techfacts/models/artifact.py`](../src/techfacts/models/artifact.py) | ~5,700 | Pydantic v2 models (source of truth) |
| [`src/techfacts/reporting/label_generator.py`](../src/techfacts/reporting/label_generator.py) | ~8,100 | HTML label renderer (reads models) |
| [`src/techfacts/registry/core/*.json`](../src/techfacts/registry/core) | 8 files | Baseline control definitions |
| [`src/techfacts/validation/checkers/*.py`](../src/techfacts/validation/checkers) | 9 files | Control checker implementations |
| [`src/techfacts/validation/engine.py`](../src/techfacts/validation/engine.py) | ~350 | Validation engine + CheckResult enum |
| [`src/techfacts/validation/file_loaders.py`](../src/techfacts/validation/file_loaders.py) | ~550 | BOM file parsing into SystemInventory |
| [`src/techfacts/cli/workflows/validation_runner.py`](../src/techfacts/cli/workflows/validation_runner.py) | | Registers checkers by control ID and injects vendor data into `control.params` |
| [`docs/schemas/v1.0/artifact.json`](schemas/v1.0/artifact.json) | ~7,400 | Published JSON Schema, generated from the models (do not edit) |
| [`docs/SCHEMA.md`](SCHEMA.md) | | Field reference, generated from the models (do not edit) |
| [`techfacts-template.md`](../techfacts-template.md) | | Full vendor template (Markdown format); JSON version available via `tf-convert` |

---

## Model Hierarchy

The schema follows a strict top-down composition pattern:

```
TechFactsArtifact (root)
  +-- Meta                          (report UUID, timestamps, assurance level, baseline_standards)
  |     +-- Signature[]             (meta.signatures)
  +-- ProductIdentity               (vendor, product name, version, CPE)
  +-- VendorGovernance              (certifications, SDLC, background checks)
  +-- Component[]                   (at least one required)
  |     +-- Deviation[]             (FAIL, MANUAL, ERROR and DISCLOSED results)
  |     +-- SecurityProfiles        (container for all profiles)
  |           +-- ConnectivityProfile
  |           |     +-- NetworkRequirement[]
  |           |     +-- WirelessCapability[]
  |           |     +-- IndustrialProtocol[]
  |           |     +-- NetworkInfrastructure
  |           +-- SecurityProfile
  |           |     +-- AuthenticationMethod[]
  |           |     +-- EncryptionCapability[]
  |           |     +-- CertificatePolicy[]
  |           |     +-- Certificate[], CryptoAlgorithm[], FIPSModule[]   (from the CBOM)
  |           +-- PhysicalProfile
  |           +-- ObservabilityProfile
  |           +-- LifecycleProfile       (bom_references, sbom_data)
  |           +-- CloudProfile
  |           +-- AITransparencyProfile
  |           +-- ComplianceProfile      (certifications, security contact, disclosure policy)
  |           +-- DataClassificationProfile
  |           +-- VulnerabilityAssessment
  |           +-- ClientServices
  |           +-- NetworkInfrastructure
  +-- IEC62443SLScore               (iec62443_sl_capability, optional)
```

`IngressRule`, `EgressRule`, `NetworkBehavior`, and `FirewallGuidance` are still defined in `artifact.py`, but `ConnectivityProfile` does not reference them. `network_requirements` replaces them. See [SCHEMA.md](SCHEMA.md) for every field.

**Key rule:** `SecurityProfiles` is a flat container. All profiles are optional (`| None`).
`Component` is a flat list (no recursive nesting). Use SBOM references for dependency graphs.

### Artifacts with several components

`components` can hold more than one entry. These rules hold for every artifact in format 1.0:

1. A consumer reads every component. Each component holds its own security profiles and deviations, and a finding in any component is a finding for the product.
2. A component's `security_profiles.lifecycle.bom_references` names that component's BOM files only, one file of each type.
3. `iec62443_sl_capability` rates the whole product. With several components, `overall_sl` and each `per_fr` entry's `sl_achieved` give the lowest level any component reaches.

TechFacts 1.0 builds and renders artifacts with one component:

- `tf-generate` reads one BOM file of each type in a run. It stops with an error when `--sbom`, `--vex`, `--bom-file` or the template name two files of one type. `--auto-discover` loads the first file of each type by name and lists the others.
- The HTML label, the executive dashboard, the CycloneDX attestation and the network rules and decision gate exports read one component. `TechFactsArtifact.single_component()` raises `ComponentCountError` when an artifact has more than one, so these outputs never show the first component as the whole product.

To describe a product built from parts with their own BOMs, generate a separate artifact for each part.

---

## Enum and Model Counts

Counted from `artifact.py`:

| Type | Count |
|---|---|
| Enums (`str, Enum`) | 37 |
| BaseModel classes | 56 |
| Total classes | 93 |

Enums and models are interleaved from line 27 to the end of the file. `TechFactsArtifact` is the last class.

---

## How to Add a New Field to an Existing Profile

**Example:** Add a `max_session_count` field to `SecurityProfile`.

### Step 1: Modify the Pydantic model

Open `src/techfacts/models/artifact.py` and find the `SecurityProfile` class.
Add the field with a type, default, and description:

```python
class SecurityProfile(BaseModel):
    # ... existing fields ...

    max_session_count: int | None = Field(
        None,
        description="Maximum concurrent authenticated sessions. "
                    "Null means no limit documented.",
        ge=1,  # Pydantic validator: must be >= 1 if provided
    )
```

**Rules:**
- Use `| None = None` for optional fields (backward compatible with existing artifacts).
- Use `Field(...)` (no default) only for required fields.
- Add `description` to every field (drives JSON Schema generation and documentation).
- Use Pydantic validators (`ge`, `le`, `pattern`, `min_length`) for constraints.
- Follow the existing naming convention: `snake_case` for field names.

### Step 2: Update the vendor template

Open the vendor template ([techfacts-template.md](../techfacts-template.md)) and add the field to the corresponding section. (For legacy JSON templates, use `tf-convert` to migrate to Markdown.)

```markdown
## Security

- **Max Session Count:**
```

Leave the value empty for optional fields. The parser treats empty values as unset.

### Step 3: Update the HTML label (if the field should be rendered)

Open `src/techfacts/reporting/label_generator.py`. Find the section that renders
the `SecurityProfile` (search for `security` in the rendering functions).

Add the field to the HTML output using `_esc()` for all vendor-supplied values:

```python
if security_obj.max_session_count is not None:
    html_output += f'<tr><td>Max Sessions</td><td>{_esc(security_obj.max_session_count)}</td></tr>'
```

**XSS rule:** Every vendor-supplied value interpolated into HTML must pass through `_esc()`.

### Step 4: Regenerate the published schema and field reference

```bash
python -m techfacts.tools.generate_schema_docs --format all
```

This regenerates `docs/schemas/v1.0/artifact.json` and `docs/SCHEMA.md` from the Pydantic models.
`tests/unit/test_published_schema.py` fails until you do.

### Step 5: Run tests

```bash
python -m pytest tests/ -v
```

Verify no existing tests break. Add a test if the field has complex validation logic.

---

## How to Add a New Security Profile

**Example:** Add a `SupplyChainProfile` to capture MBOM and manufacturing provenance data.

### Step 1: Define the model class

Add the class in `artifact.py` before the `SecurityProfiles` container.
Follow the existing pattern:

```python
class SupplyChainProfile(BaseModel):
    """Manufacturing supply chain transparency (NIS2 Article 21).

    Covers component sourcing, manufacturing locations, and
    chain-of-custody documentation.
    """

    manufacturer_country: str | None = Field(
        None,
        description="ISO 3166-1 alpha-2 country code for primary manufacturing site",
    )
    component_sourcing_policy: str | None = Field(
        None,
        description="URL or description of component sourcing policy",
    )
    manufacturing_sites: list[str] | None = Field(
        None,
        description="Locations of the manufacturing sites",
    )
```

### Step 2: Add the profile to SecurityProfiles

In the `SecurityProfiles` class, add the field:

```python
class SecurityProfiles(BaseModel):
    # ... existing profiles ...

    supply_chain: SupplyChainProfile | None = Field(
        None,
        description="Manufacturing supply chain transparency and provenance.",
    )
```

### Step 3: Add a rendering section to the label generator

Create a rendering function for the new profile:

```python
def _render_supply_chain_section(supply_chain_obj) -> str:
    if supply_chain_obj is None:
        return ""
    html_output = '<div class="section"><h3>Supply Chain Transparency</h3>'
    if supply_chain_obj.manufacturer_country:
        html_output += f'<p>Manufacturing: {_esc(supply_chain_obj.manufacturer_country)}</p>'
    html_output += '</div>'
    return html_output
```

Wire it into the main label generation flow by adding a call in the appropriate
location within `_generate_html_content()`.

### Step 4: Update template, regenerate schema, run tests

Same as steps 2-5 in "How to Add a New Field."

---

## How to Add a New Baseline Control

Baselines are versioned JSON files in `src/techfacts/registry/core/`. Each automated control maps to a checker class by control ID. A control with no checker reports MANUAL.

### Step 1: Define the control in the baseline JSON

Open the relevant baseline file (e.g., `src/techfacts/registry/core/tf-core-v1.json`):

```json
"TF-CORE-NEW": {
  "category": "LIFECYCLE",
  "title": "Descriptive Title for the Control",
  "description": "What this control validates and why.",
  "severity": "HIGH",
  "refs": ["NIST CM-3", "CRA (EU)"],
  "validation_method": "bom_metadata",
  "data_sources": ["SBOM: field.path", "Vendor template: section.field"],
  "expected_values": {},
  "failure_conditions": ["Condition that causes FAIL"]
}
```

**Rules:**
- `severity`: the built-in baselines use CRITICAL, HIGH, MEDIUM, LOW, and INFO.
- `validation_method`: a label for how the control gets its data. The built-in baselines use values such as `vendor_template`, `bom_metadata`, `sbom_presence`, and `security_profile`.
- Bump the baseline `version` when you add or change controls.

### Step 2: Create a checker class

Add a new file or extend an existing one in `src/techfacts/validation/checkers/`.
Follow the `ControlChecker` abstract base class pattern:

```python
from techfacts.validation.engine import CheckResult, ControlChecker, ControlCheckResult

class NewControlChecker(ControlChecker):
    """TF-CORE-NEW: Descriptive Title.

    Validates [what] using [which data sources].
    """

    def check(self, inventory: "SystemInventory") -> ControlCheckResult:
        # Access vendor template data via control.params
        value = self.control.params.get("field_name")

        if not value:
            return self._create_result(
                CheckResult.MANUAL,
                "Field not provided in vendor template",
            )

        if value == "expected":
            return self._create_result(
                CheckResult.PASS,
                "Control requirement satisfied",
                details={"validated_value": value},
            )

        return self._create_result(
            CheckResult.FAIL,
            f"Control requirement not met: found {value}",
            details={"actual_value": value},
        )
```

### Step 3: Register the checker

In `ValidationRunner._register_checkers` (`src/techfacts/cli/workflows/validation_runner.py`),
add the control ID and checker class to the dictionary for its baseline. The runner then
registers the checker with the `ValidationEngine`:

```python
core_checkers: dict[str, type[ControlChecker]] = {
    # ... existing entries ...
    "TF-CORE-NEW": NewControlChecker,
}
```

The loop that follows calls `engine.register_checker(control_id, checker_class(controls[control_id]))`
for each control ID the baseline defines.

### Step 4: Write tests

Add tests to the appropriate file in `tests/unit/checkers/`:

```python
class TestNewControlChecker:
    def test_valid_value_passes(self):
        control = _make_control("TF-CORE-NEW", params={"field_name": "expected"})
        inventory = _make_inventory()
        checker = NewControlChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.PASS

    def test_missing_value_manual(self):
        control = _make_control("TF-CORE-NEW", params={})
        inventory = _make_inventory()
        checker = NewControlChecker(control)
        result = checker.check(inventory)
        assert result.status == CheckResult.MANUAL
```

---

## CheckResult Status Values

The `CheckResult` enum in `src/techfacts/validation/engine.py` has 6 values:

| Status | Meaning | Listed as deviation? | Compliance Impact |
|---|---|---|---|
| `PASS` | Control requirement satisfied | No | Compliant |
| `FAIL` | Control requirement not met | Yes | Non-compliant |
| `MANUAL` | No checker, or cannot be automated; needs human review | Yes | Excluded from percentage |
| `ERROR` | Checker raised an exception | Yes | Not compliant; control counts as unverified |
| `INFO` | Informational finding, no compliance impact | No | Compliant |
| `DISCLOSED` | Non-compliant, and the vendor gave a reason and mitigation | Yes (vendor-disclosed) | Not compliant; stays in the percentage denominator |

`INFO` is used by checkers that report summary data without making a pass/fail determination
(e.g., `ProtocolValidityChecker` reporting "All 5 port assignments appear valid").

Passed controls are not listed. The baseline ID in `meta.baseline_standards` implies them.

---

## Validation Data Flow

```
Vendor Template (.md or .json)
        |
        v
  [validation_runner.py]  -->  control.params (vendor data injected into the checkers that need it)
        |
        v
  [file_loaders.py]  -->  SystemInventory (BOM data: SBOM, CBOM, VEX, HBOM, etc.)
        |
        v
  [ValidationEngine.validate()]
        |
        +-- for each control in baseline:
        |     checker = registered_checkers[control_id]
        |     result = checker.check(inventory)
        |
        v
  [ValidationResult]
        |
        +-- passed, failed, manual, errors, info, disclosed (counts)
        +-- check_results[] (individual ControlCheckResult objects)
        +-- get_deviations() (FAIL, MANUAL and ERROR results)
```

**Vendor template data** (from `.md` or `.json` templates) reaches checkers through `control.params`.
`ValidationRunner` extracts relevant sections from the template (through `profile_factory.py`) and
injects them as parameters when it registers checkers with the engine.

**BOM data** reaches checkers through the `SystemInventory` object passed to `check()`.
File loaders parse SBOM, CBOM, VEX, HBOM, MBOM, SaaSBOM, and OBOM files into
structured fields on the inventory.

---

## Schema Change Checklist

When modifying `artifact.py`, verify these downstream consumers:

- [ ] **Label generator** (`label_generator.py`): Does the new/changed field need
      HTML rendering? Use `_esc()` for all vendor-supplied values.
- [ ] **JSON Schema and field reference** (`docs/schemas/v1.0/artifact.json`, `docs/SCHEMA.md`):
      Regenerate with `python -m techfacts.tools.generate_schema_docs --format all`.
- [ ] **Vendor template** (`techfacts-template.md`): Add the field with an empty value
      or sensible default.
- [ ] **Minimal template** (`init.py`): If the field is Tier 1, add it to the
      minimal template builder.
- [ ] **Example artifacts** (`examples/artifacts/*.json`): Update to include the field.
- [ ] **SKILL.md**: If the field should be covered in the AI-guided interview flow,
      add it to the relevant interview section.
- [ ] **Existing tests**: Run `python -m pytest tests/ -v` and fix any failures.
- [ ] **Type checking**: Run `python3 -m ruff check src/` and
      `python -m mypy src/techfacts --ignore-missing-imports`.

---

## Progressive Disclosure Tiers

Fields are tagged by effort tier in their docstrings and descriptions:

| Tier | Vendor Effort | Fields | Purpose |
|---|---|---|---|
| **Tier 1 (Core)** | 10-15 min | Required fields | Minimum viable attestation |
| **Tier 2 (Standard)** | 25-30 min total | Recommended fields | Full coverage for procurement |
| **Tier 3 (Advanced)** | Expert/tool-generated | Optional fields | IDS signatures, SIEM rules, K8s policies |
| **Tier 4 (Consumer)** | Buyer-provided | Site-specific | Network segmentation, SOC runbooks |

When adding fields, assign a tier and document it in the field description:

```python
max_connections: int | None = Field(
    None,
    description="Maximum concurrent connections (Tier 2). "
                "Null means vendor has not documented this limit.",
)
```

---

## Naming Conventions

| Category | Convention | Example |
|---|---|---|
| Pydantic models | PascalCase | `ConnectivityProfile`, `IngressRule` |
| Enum classes | PascalCase | `AssuranceLevel`, `BehaviorType` |
| Enum values | UPPER_SNAKE | `SELF_ATTESTED`, `TIME_SYNC` |
| Model fields | snake_case | `port_range`, `remote_endpoint` |
| JSON aliases | camelCase (only if needed) | Use `Field(alias="$schema")` |
| Checker classes | PascalCase + "Checker" | `NoAnySourceManagementChecker` |
| Control IDs | UPPER with hyphens | `TF-CORE-007`, `TF-NET-001` |
| Baseline IDs | UPPER with underscores | `TF_CORE_V1`, `TF_NETWORK_INTENT_V1` |

---

## Common Patterns

### Pydantic field with validator

```python
class IngressRule(BaseModel):
    port_range: str = Field(
        ...,
        description="Port or range (e.g., '443', '1024-2048')",
        pattern=r"^\d+(-\d+)?$",
    )

    @field_validator("port_range")
    @classmethod
    def validate_port_range(cls, v: str) -> str:
        parts = v.split("-")
        for p in parts:
            port = int(p)
            if port < 0 or port > 65535:
                raise ValueError(f"Port {port} out of range (0-65535)")
        return v
```

### Checker with multi-source data

```python
def check(self, inventory: "SystemInventory") -> ControlCheckResult:
    # 1. Try vendor template params first
    declared = self.control.params.get("declared_ingress_rules", [])

    # 2. Supplement with BOM-derived data
    listening = getattr(inventory, "listening_ports", [])

    # 3. Cross-reference
    if declared and listening:
        # Runtime + template comparison
        ...
    elif declared:
        # Intent-only (template declarations without BOM verification)
        ...
    else:
        # No data available
        return self._create_result(CheckResult.MANUAL, "No port data available")
```

### HTML label rendering with XSS protection

```python
def _render_section(profile_obj) -> str:
    if profile_obj is None:
        return ""
    html_output = '<div class="section">'
    # Always use _esc() for vendor-supplied values
    html_output += f'<h3>{_esc(profile_obj.title)}</h3>'
    for item in profile_obj.items:
        html_output += f'<li>{_esc(item.name)}: {_esc(item.value)}</li>'
    html_output += '</div>'
    return html_output
```

---

## Running the Development Workflow

```bash
# Activate the virtual environment
source venv-techfacts/bin/activate

# Run tests
python -m pytest tests/ -v

# Type checking
python -m mypy src/techfacts --ignore-missing-imports

# Linting
python3 -m ruff check src/

# Regenerate the JSON Schema and docs/SCHEMA.md from Pydantic models
python -m techfacts.tools.generate_schema_docs --format all

# Generate a test artifact from an example template (.md recommended, .json supported)
tf-generate --input examples/templates/gold-standard-full-coverage.md --all-baselines --no-sign --no-interactive

# Generate a minimal starter template
tf-init --minimal
tf-init --minimal --archetype plc
```
