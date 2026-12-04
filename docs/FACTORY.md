# TechFacts Factory Pattern - Developer Guide

> **Schema-driven profile building for the TechFacts CLI**

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture Principles](#architecture-principles)
3. [Quick Start](#quick-start)
4. [Core Components](#core-components)
5. [Usage Patterns](#usage-patterns)
6. [Vendor Template Validation](#vendor-template-validation)
7. [Tier-Aware Building](#tier-aware-building)
8. [Testing Strategy](#testing-strategy)
9. [Troubleshooting](#troubleshooting)
10. [Migration Guide](#migration-guide)

---

## Overview

The profile factory (`src/techfacts/cli/profile_factory.py`) builds the `SecurityProfiles` container of an artifact. It introspects the Pydantic models in `src/techfacts/models/artifact.py` and maps vendor template data and BOM data to the right fields. The CLI does not list field names by hand.

### The Problem

Building each profile by hand means the CLI repeats every field name:

```python
# Procedural, hardcoded, brittle to schema changes
connectivity_profile = ConnectivityProfile(
    network_required=network_required,
    network_requirements=network_requirements,
    wireless_capabilities=wireless_capabilities,
    # ... one line per field
)

security_profile = SecurityProfile(
    security_modules=inventory.security_modules,
    # ... one line per field
)
# ... repeat for each profile
```

**Issues:**
- A field rename breaks the CLI
- Tier boundaries need scattered conditionals
- Nothing checks that template fields match the schema

### The Solution

```python
factory = SecurityProfilesFactory()
security_profiles = factory.build_from_inventory(
    inventory=inventory,
    vendor_template=vendor_template,
    tier_level=2,  # Tier 1 + 2 (core + extended)
    validate_template=True,
)
```

**Benefits:**
- A schema change needs an edit to `artifact.py` only
- The factory reads field names and tiers from the models
- Template validation reports unknown fields and type errors before the build

---

## Architecture Principles

### 1. Schema is the Source of Truth

The Pydantic models in `src/techfacts/models/artifact.py` define the structure. The factory reads this structure at runtime using:
- `model_fields`: dictionary of field names to `FieldInfo`
- `json_schema_extra`: metadata including the `tier` level
- `field_info.annotation`: type information

### 2. Priority Merging

The factory merges data sources in this order:
1. **Vendor template** (highest). The vendor knows the product intent best.
2. **BOM data**. Artifact composition and dependencies.
3. **Safe defaults** (last resort). Required fields get a default.

### 3. Tier-Aware Field Filtering

Profile fields carry a tier in `json_schema_extra`:
- **Tier 1 (core):** minimal fields
- **Tier 2 (extended):** recommended fields
- **Tier 3 (advanced):** complete fields, including tool-generated data

The `tier_level` argument controls which fields the factory keeps when you give it **no** vendor template:

```python
tier_level=1  # Only Tier 1 fields (plus required fields)
tier_level=2  # Tier 1 + Tier 2 (default of build_from_inventory)
tier_level=3  # All fields
```

When a vendor template is present, the factory keeps every field the vendor filled in, whatever the tier.

### 4. BOM-Based Architecture

The factory works on static Bill of Materials (BOM) files, not runtime systems. All system data comes from pre-generated BOM files:

```python
from techfacts.validation.file_loaders import build_inventory_from_files

inventory = build_inventory_from_files(sbom_path="sbom.json", vex_path="vex.json")

profiles = factory.build_from_inventory(inventory, ...)
```

---

## Quick Start

### Basic Usage

```python
from techfacts.cli.profile_factory import SecurityProfilesFactory
from techfacts.validation.file_loaders import build_inventory_from_files

# 1. Load BOM data from files
inventory = build_inventory_from_files(
    sbom_path="sbom.json",
    vex_path="vex.json",
)

# 2. Build profiles from the BOM inventory
factory = SecurityProfilesFactory()
profiles = factory.build_from_inventory(
    inventory=inventory,
    tier_level=2,  # Core + Extended
)

# 3. Access built profiles (None when no data was available)
print(profiles.connectivity)
print(profiles.security)
print(profiles.lifecycle)
```

### With Vendor Template

```python
from techfacts.cli.md_parser import parse_markdown_template
from techfacts.validation.file_loaders import template_profiles

# Parse the Markdown template, then take the part that lists the profiles
template = parse_markdown_template("vendor-template.md")
profile_sections = template_profiles(template)

# Build profiles with vendor data prioritized
profiles = factory.build_from_inventory(
    inventory=inventory,
    vendor_template=profile_sections,
    tier_level=2,
    validate_template=True,  # Raise ValueError on template errors
)
```

`parse_markdown_template` returns the profiles under `security_profiles`. `build_from_inventory` expects the profile sections at the top level of `vendor_template`, so pass the result of `template_profiles(template)`, not the whole parsed template.

---

## Core Components

### ProfileBuilder

**Purpose:** Generic builder for any Pydantic profile model  
**Location:** `src/techfacts/cli/profile_factory.py`

```python
from techfacts.cli.profile_factory import ProfileBuilder
from techfacts.models.artifact import ConnectivityProfile

# Initialize with a Pydantic model class (the constructor analyzes the schema)
builder = ProfileBuilder(ConnectivityProfile)

print(builder.tier_1_fields)
print(builder.tier_2_fields)
print(builder.tier_3_fields)
print(builder.required_fields)

# Build a profile instance (None when there is no data)
profile = builder.build(
    discovered_data=inventory,
    vendor_template=template_data,
    field_mappings={"<schema_field>": "<inventory_attribute>"},
    tier_level=2,
)
```

`field_mappings` maps a schema field name to an attribute name on the inventory object.

`ProfileBuilder(profile_class, claims_only=True)` is for a profile in which every value is a claim the vendor makes (`ComplianceProfile`). The builder then drops each value the schema rejects, with a warning, instead of dropping the whole profile.

**Key Methods:**
- `_analyze_schema()`: finds tiers, types, and required fields
- `build()`: merges data sources and constructs the profile instance
- `_transform_value()`: converts types (list, dict, str, bool)
- `_get_safe_default()`: provides fallback values for required fields

### SecurityProfilesFactory

**Purpose:** High-level orchestrator that builds the profiles of an artifact  
**Location:** `src/techfacts/cli/profile_factory.py`

```python
from techfacts.cli.profile_factory import SecurityProfilesFactory

factory = SecurityProfilesFactory()

profiles = factory.build_from_inventory(
    inventory=system_inventory,
    vendor_template=template,
    tier_level=2,
    validate_template=True,
)

# Returns a SecurityProfiles container. The factory has builders for 8 profiles:
# - connectivity, security, physical, observability
# - lifecycle, cloud, ai_transparency, compliance
# Plus: network_infrastructure (built from the template section)
```

`validate_template` defaults to `False`. `tier_level` defaults to `2`.

**Dedicated Builder Methods:**
- `_build_connectivity()`: merges BOM data, then the template; adds `wireless_capabilities[].version = "N/A"` when missing; records `discovered_ports` from inventory listening ports
- `_build_security()`: merges BOM data (CBOM), then the template; adds `security_modules` and `kernel_hardening_flags` from the inventory when the template leaves them out
- `_build_observability()`: merges BOM data (OBOM), the VEX-based `vulnerability_summary`, and the template
- `_build_lifecycle()`: merges BOM data (SBOM, MBOM), then the template; records `bom_references.sbom` from the inventory when the template names none; copies the SBOM summary to `sbom_data`

Physical, cloud, and compliance profiles come from BOM `profile_data` merged with the template (template wins). `ai_transparency` builds only when the template has that section and the section does not say the product has no AI/ML.

### Validation Functions

**Purpose:** Validate vendor templates against the schema before building  
**Location:** `src/techfacts/cli/profile_factory.py`

```python
from techfacts.cli.profile_factory import (
    validate_vendor_template,
    validate_full_template,
)
from techfacts.models.artifact import ConnectivityProfile

# Validate a single profile
is_valid, errors = validate_vendor_template(
    template_data,
    ConnectivityProfile,
    "connectivity",
)

if not is_valid:
    print(f"Errors: {errors}")

# Validate a complete template (all profile sections)
is_valid, errors_by_profile = validate_full_template(vendor_template)

for profile_name, errs in errors_by_profile.items():
    print(f"{profile_name}: {errs}")
```

`validate_full_template` checks these sections: `connectivity`, `security`, `physical`, `observability`, `lifecycle`, `cloud`, `ai_transparency`, `compliance`, `network_infrastructure`. It skips other keys such as `product_identity` and `vendor_governance`.

---

## Usage Patterns

### Pattern 1: BOM-Only (No Template)

Use when the vendor has not provided a template. The factory builds from BOM data only:

```python
from techfacts.validation.file_loaders import build_inventory_from_files

factory = SecurityProfilesFactory()

inventory = build_inventory_from_files(sbom_path="sbom.json", vex_path="vex.json")

profiles = factory.build_from_inventory(
    inventory=inventory,
    vendor_template=None,
    tier_level=2,
)
```

An SBOM alone fills `lifecycle` (`bom_references.sbom`, `sbom_data`). In a test run with the Acme example SBOM, `lifecycle` was the only profile built. The other profiles need a template or the matching BOM types (CBOM, HBOM, OBOM, SaaSBOM).

### Pattern 2: Template-Only (No BOM)

Use when the vendor provides complete data and BOM files are not available:

```python
from techfacts.cli.md_parser import parse_markdown_template
from techfacts.validation.file_loaders import SystemInventory, template_profiles

template = parse_markdown_template("vendor-complete.md")

# Empty inventory
empty_inventory = SystemInventory()

profiles = factory.build_from_inventory(
    inventory=empty_inventory,
    vendor_template=template_profiles(template),
    tier_level=2,
    validate_template=True,
)
```

### Pattern 3: Hybrid (Template + BOM)

**Recommended.** The vendor provides intent. The BOM adds artifact details:

```python
# Vendor template defines INTENDED behavior
template = {
    "connectivity": {
        "network_required": True,
        "network_requirements": [
            {
                "direction": "inbound",
                "port_range": "443",
                "protocol": "TCP",
                "purpose": "HTTPS management UI",
            }
        ],
    },
    "security": {
        "tls_enforced": True,
        "mfa_supported": True,
    },
}

from techfacts.validation.file_loaders import build_inventory_from_files
inventory = build_inventory_from_files(sbom_path="sbom.json")

profiles = factory.build_from_inventory(
    inventory=inventory,
    vendor_template=template,
    tier_level=2,
    validate_template=True,
)

# Result (from a test run with the Acme example SBOM):
# - connectivity and security from the template
# - lifecycle from the SBOM (bom_references.sbom, sbom_data)
```

### Pattern 4: Tier-Specific Building

Without a vendor template, `tier_level` limits the fields:

```python
profiles_minimal = factory.build_from_inventory(inventory=inventory, tier_level=1)
profiles_standard = factory.build_from_inventory(inventory=inventory, tier_level=2)
profiles_complete = factory.build_from_inventory(inventory=inventory, tier_level=3)
```

---

## Vendor Template Validation

### Why Validate?

Template validation catches errors **before** the build:
- Unknown fields (typos, renamed fields)
- Type mismatches (a string where the schema wants a list)
- Missing required fields
- Invalid enum values

### Validation Levels

#### Level 1: Single Profile Validation

```python
from techfacts.cli.profile_factory import validate_vendor_template
from techfacts.models.artifact import SecurityProfile

template_data = {
    "unknown_field": "test",  # Typo!
}

is_valid, errors = validate_vendor_template(
    template_data,
    SecurityProfile,
    "security",
)

# Output from a test run:
# is_valid = False
# errors = ["security template contains unknown fields: unknown_field"]
```

#### Level 2: Full Template Validation

```python
from techfacts.cli.profile_factory import validate_full_template

template = {
    "connectivity": {...},
    "security": {...},
    "observability": {...},
}

is_valid, errors_by_profile = validate_full_template(template)

if not is_valid:
    for profile, errs in errors_by_profile.items():
        print(f"\n{profile} errors:")
        for err in errs:
            print(f"  - {err}")
```

#### Level 3: Factory Validation

```python
# The factory validates when you ask
try:
    profiles = factory.build_from_inventory(
        inventory=inventory,
        vendor_template=bad_template,
        tier_level=2,
        validate_template=True,  # Raises ValueError on error
    )
except ValueError as e:
    print(f"Template validation failed:\n{e}")
```

Example message from a test run:

```
Vendor template validation failed:
  security:
    - security template contains unknown fields: unknown_field
```

### Validation Best Practices

1. **Validate early:** check templates in the CI/CD pipeline with `tf-validate-template`
2. **Read the field path in each error:** it names the profile and field
3. **Check field names against the schema:** [SCHEMA.md](SCHEMA.md) lists every field, and `docs/schemas/v1.0/artifact.json` holds the JSON Schema

---

## Tier-Aware Building

### Tier Metadata Structure

Fields are tagged with tier levels in `json_schema_extra`:

```python
from pydantic import BaseModel, Field

class ExampleProfile(BaseModel):
    # Tier 1: Core
    network_required: bool = Field(
        default=True,
        json_schema_extra={"tier": "core"},  # or "tier1", "tier_1"
    )

    # Tier 2: Extended
    notes: str | None = Field(
        None,
        json_schema_extra={"tier": "extended"},  # or "tier2", "tier_2"
    )

    # Tier 3: Advanced
    extra_detail: str | None = Field(
        None,
        json_schema_extra={"tier": "advanced"},  # or "tier3", "tier_3"
    )
```

A field with no `tier` counts as Tier 1.

### How Tier Filtering Works

`ProfileBuilder._analyze_schema()` reads the tier metadata. `ProfileBuilder.build()` filters by `tier_level` only when no vendor template is given:

```python
if tier_level < 3 and not vendor_template:
    allowed_fields = set(self.tier_1_fields)
    if tier_level >= 2:
        allowed_fields.update(self.tier_2_fields)
    profile_data = {
        k: v
        for k, v in profile_data.items()
        if k in allowed_fields or k in self.required_fields
    }
```

### CLI Integration

```bash
# Tier 1 artifact (core fields)
tf-generate --tier-level 1 --sbom sbom.json --baseline TF_CORE_V1 --no-interactive

# Tier 2 artifact (core + extended)
tf-generate --tier-level 2 --sbom sbom.json --vex vex.json --baseline TF_CORE_V1 --no-interactive

# Tier 3 artifact (all fields)
tf-generate --tier-level 3 --sbom sbom.json --vex vex.json --baseline TF_CORE_V1 --no-interactive
```

---

## Testing Strategy

### Unit Tests

Test file: `tests/unit/cli/test_profile_factory.py` (63 tests)

**Run Tests:**
```bash
# All factory tests
python -m pytest tests/unit/cli/test_profile_factory.py -v

# Coverage report
python -m pytest tests/unit/cli/test_profile_factory.py \
  --cov=src/techfacts/cli/profile_factory --cov-report=html
```

### Manual Testing

```bash
# Build from an SBOM alone
tf-generate --sbom sbom.json --baseline TF_CORE_V1 --tier-level 2 \
  --no-interactive --no-sign --output test.json

# Build from a vendor template (the template can name its own BOM files)
tf-generate --input vendor-template.md --baseline TF_CORE_V1 --tier-level 2 \
  --no-interactive --no-sign --output test.json

# Check a template without generating an artifact
tf-validate-template vendor-template.md
```

---

## Troubleshooting

### Problem: "Template validation failed: unknown fields"

**Cause:** the vendor template uses field names that do not exist in the schema.

**Solution:**
```python
# Check schema field names
from techfacts.models.artifact import ConnectivityProfile
print(ConnectivityProfile.model_fields.keys())

# Update the template to match the schema
template = {
    "connectivity": {
        "network_requirements": [...],  # Current field name
        # NOT "ingress_rules" (old name)
    }
}
```

### Problem: "Profile built but fields are None"

**Cause:** the tier level is too low (without a vendor template), or the inventory has no data for the field.

**Solution:**
```python
# Increase the tier level
profiles = factory.build_from_inventory(inventory, tier_level=3)  # Was 1

# Or map an inventory attribute to a schema field
builder = ProfileBuilder(ConnectivityProfile)
profile = builder.build(
    discovered_data=inventory,
    field_mappings={"<schema_field>": "<inventory_attribute>"},
)
```

### Problem: "Factory returns an empty SecurityProfiles"

**Cause:** no BOM data and no vendor template.

**Solution:**
```python
# Check the inventory
print(f"SBOM: {inventory.sbom_ref}")
print(f"BOM types: {inventory.bom_types}")

# Or provide a vendor template
profiles = factory.build_from_inventory(
    inventory=inventory,
    vendor_template=template,  # Add template
    tier_level=2,
)
```

### Problem: "AttributeError: 'NoneType' object has no attribute"

**Cause:** you accessed a profile that the factory did not build.

**Solution:**
```python
if profiles.connectivity:
    print(profiles.connectivity.network_required)
else:
    print("Connectivity profile not built (no data available)")
```

### Problem: "The factory built only `lifecycle`"

**Cause:** you passed the whole parsed template. `parse_markdown_template` returns the profiles under `security_profiles`.

**Solution:** pass `template_profiles(template)` as `vendor_template`.

---

## Migration Guide

### From Hand-Built Profiles

**Before:**
```python
connectivity_profile = ConnectivityProfile(
    network_required=True,
    network_requirements=network_requirements,
)

security_profile = SecurityProfile(
    security_modules=inventory.security_modules,
)

profiles = SecurityProfiles(
    connectivity=connectivity_profile,
    security=security_profile,
)
```

**After:**
```python
factory = SecurityProfilesFactory()
profiles = factory.build_from_inventory(
    inventory=inventory,
    vendor_template=vendor_template,
    tier_level=2,
)
```

### Updating Field Names

| Old field | Current field |
|-----------|---------------|
| `ingress_rules` | `network_requirements` (with `direction="inbound"`) |
| `egress_rules` | `network_requirements` (with `direction="outbound"`) |
| `kernel_parameters` | `kernel_hardening_flags` |
| `auth_methods` | `authentication_methods` |
| `encryption_at_rest` | `encryption_capabilities` entry with `encryption_type="at_rest"` |
| `sbom_ref`, `sbom_format` (and the other `*_ref` fields) | `lifecycle.bom_references` |

### Adding Tier Metadata to New Fields

```python
from pydantic import Field

new_field: str | None = Field(
    None,
    description="New field description",
    json_schema_extra={
        "tier": "extended",  # core, extended, or advanced
        "why_we_need_this": "Explain why this field exists",
    },
)
```

---

## Advanced Topics

### Custom Field Mappings

For inventory objects with other attribute names:

```python
builder = ProfileBuilder(CustomProfile)

custom_mappings = {
    "schema_field_name": "nonstandard_attribute_name",
    "proper_schema_field": "another_weird_attribute",
}

profile = builder.build(
    discovered_data=custom_inventory,
    field_mappings=custom_mappings,
    tier_level=2,
)
```

### Extending the Factory

To add a profile, add its builder to `SecurityProfilesFactory.builders`, build it inside `build_from_inventory`, and add the field to the `SecurityProfiles` model. The existing `physical` and `cloud` blocks in `build_from_inventory` show the pattern.

---

## Best Practices

1. **Validate templates in CI/CD:**
   ```bash
   tf-validate-template template.md
   ```

2. **Use `tier_level=2`** (core and extended fields) as the default.

3. **Vendor templates define intent, not runtime state:**
   - Template: "We want HTTPS on port 443"
   - Discovery: "We found nginx on port 80 and 443"

4. **Name the inventory attribute** in `field_mappings` when the inventory structure does not match the schema.

---

## References

- **Implementation:** `src/techfacts/cli/profile_factory.py`
- **Tests:** `tests/unit/cli/test_profile_factory.py`
- **Schema:** `src/techfacts/models/artifact.py`, [SCHEMA.md](SCHEMA.md)
- **Callers:** `src/techfacts/cli/workflows/artifact_builder.py`, `src/techfacts/cli/validate_template.py`

---

**Questions?** File an issue at [github.com/walmartlabs/techfacts/issues](https://github.com/walmartlabs/techfacts/issues)
