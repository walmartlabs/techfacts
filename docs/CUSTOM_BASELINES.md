# Custom Baseline Guide

---

## Table of Contents

1. [Overview](#overview)
2. [File Location and Loading](#file-location-and-loading)
3. [Baseline File Format](#baseline-file-format)
4. [Creating a Custom Baseline](#creating-a-custom-baseline)
5. [Using a Custom Baseline](#using-a-custom-baseline)
6. [How Custom Controls Are Evaluated](#how-custom-controls-are-evaluated)
7. [Best Practices](#best-practices)
8. [Limits](#limits)

---

## Overview

TechFacts ships 8 built-in baselines (50 controls in total). Organizations add their own baselines as JSON files in `~/.techfacts/baselines/`. TechFacts loads each file at start-up next to the built-in baselines.

Use a custom baseline to:

- Record organization-specific requirements (a medical, automotive, or industrial control set)
- Inherit the controls of one built-in baseline with `inherits_from`
- Give buyers a named, versioned list of requirements to check

Run `tf-baselines list` to see the baselines TechFacts found, built-in and custom.

---

## File Location and Loading

```
~/.techfacts/
└── baselines/
    ├── TF_CUSTOM_MEDICAL_V1.json
    └── TF_CUSTOM_AVIATION_V1.json
```

- TechFacts reads every `*.json` file in `~/.techfacts/baselines/`. It ignores other file types, so a YAML file there is not loaded.
- A file with invalid JSON is skipped with a warning.
- A file that fails validation prints `[Plugin System] Failed to load plugin ...` and is not registered.
- A custom baseline cannot reuse the ID of a built-in baseline.
- The directory is not configurable. Set `HOME` to point TechFacts at a different directory.

The built-in baselines live in `src/techfacts/registry/core/`. Do not add custom files there.

---

## Baseline File Format

Top-level fields:

| Field | Required | Notes |
|---|---|---|
| `id` | yes | `TF_CUSTOM_` followed by uppercase letters, digits and underscores (for example `TF_CUSTOM_MEDICAL_V1`) |
| `name` | yes | Human-readable name, on one line |
| `version` | yes | Three runs of ASCII digits separated by dots (`1.0.0`, `2.1.3`). `2026.2` and ` 1.0.0` are rejected. |
| `controls` | yes | List with at least one control |
| `description` | no | Free text, on one line |
| `author` | no | Free text. Defaults to `Community Plugin` |
| `effective_date` | no | Free text. Defaults to `2026-01-01` |
| `inherits_from` | no | One baseline ID, for example `TF_CORE_V1`. If the parent is missing, or the chain leads back to the baseline itself, TechFacts skips the plugin and prints `[Plugin System] Failed to load plugin`. |

Each control:

| Field | Required | Notes |
|---|---|---|
| `id` | yes | Letters, digits, `.`, `_` and `-` only. Use at least three hyphen-separated segments, for example `ORG-MED-001`. A shorter ID such as `ORG-001` breaks artifact generation because the artifact's deviation ID pattern rejects it. |
| `title` | yes | Short name, on one line |
| `description` | yes | The requirement, on one line |
| `category` | no | Defaults to `CUSTOM` |
| `severity` | no | Defaults to `medium` |
| `references` | no | List of strings, for example `["IEC 62443-4-2 CR 1.1"]` |
| `check_logic` | no | Stored on the control. TechFacts does not run it. |
| `params` | no | Object stored on the control |
| `expected_value` | no | Stored on the control |

TechFacts prints these fields to the terminal, so the loader rejects a plugin whose `name` or control `title` holds a control character (a line break or tab included) or a bidirectional formatting character. A `description` may span lines and hold tabs, but no other control or bidirectional formatting character, and may be `null`.

---

## Creating a Custom Baseline

Generate a template with the plugin CLI. The module has no `tf-` entry point, so run it with `python -m`:

```bash
python -m techfacts.cli.plugin create TF_CUSTOM_MEDICAL_V1 \
  --name "Medical Device Security" \
  --output TF_CUSTOM_MEDICAL_V1.json
```

Edit the file, then validate and install it:

```bash
python -m techfacts.cli.plugin validate TF_CUSTOM_MEDICAL_V1.json
mkdir -p ~/.techfacts/baselines
cp TF_CUSTOM_MEDICAL_V1.json ~/.techfacts/baselines/
python -m techfacts.cli.plugin list
```

`python -m techfacts.cli.plugin info TF_CUSTOM_MEDICAL_V1` prints the loaded baseline.

Example file:

```json
{
  "id": "TF_CUSTOM_MEDICAL_V1",
  "name": "Medical Device Security",
  "version": "1.0.0",
  "description": "Extra requirements for networked medical devices",
  "author": "Example Org",
  "inherits_from": "TF_CORE_V1",
  "controls": [
    {
      "id": "MED-DEVICE-001",
      "title": "FDA 510(k) Clearance Documented",
      "description": "The vendor provides the FDA 510(k) clearance number for the device.",
      "category": "GOVERNANCE",
      "severity": "HIGH",
      "references": ["21 CFR Part 807"]
    },
    {
      "id": "MED-DEVICE-002",
      "title": "UDI Present",
      "description": "The device carries a Unique Device Identifier.",
      "category": "GOVERNANCE",
      "severity": "MEDIUM",
      "references": ["21 CFR Part 830"]
    }
  ]
}
```

---

## Using a Custom Baseline

Pass the custom ID to `tf-generate` like any built-in ID:

```bash
tf-generate \
  --input vendor-template.md \
  --baseline TF_CUSTOM_MEDICAL_V1 \
  --no-interactive \
  --output artifact.json
```

`--all-baselines` also loads every custom baseline in `~/.techfacts/baselines/`.

The artifact lists the custom ID in `meta.baseline_standards`. The buyer needs the same JSON file in `~/.techfacts/baselines/` to reproduce the validation, so publish the file with the artifact.

---

## How Custom Controls Are Evaluated

TechFacts registers automated checkers by control ID, and only for built-in control IDs (a custom baseline that sets `inherits_from` keeps the checkers of the inherited controls). A custom control has no checker. Each custom control reports MANUAL, and the artifact lists it in `deviations`.

In a test run, a custom control reported this deviation:

```json
{
  "id": "TF_CUSTOM_DEMO_V1-ORG-DEMO-001",
  "requirement": "Example control",
  "status": "UNVERIFIED",
  "justification": "Auto-generated: Review required",
  "risk_level": "UNASSESSED"
}
```

The vendor edits `justification` and `risk_level` to explain the deviation. See the deviation workflow in [INTERACTIVE_MODE.md](INTERACTIVE_MODE.md).

`check_logic` and `params` are stored on the control and not executed.

---

## Best Practices

1. **Start from a built-in baseline.** Set `inherits_from` to `TF_CORE_V1` and add only the controls your organization needs.
2. **Write each control as a requirement a reviewer can check.** Name the evidence the vendor must supply.
3. **Reference the source.** Put the standard or internal policy in `references`.
4. **Version the file.** Bump the version when the controls change. Use `major.minor.patch`.
5. **Keep IDs stable.** Artifacts record the control ID in `deviations`. Renaming a control orphans old artifacts.

---

## Limits

- TechFacts has no YAML manifest for excluding, overriding, or re-rating built-in controls. There is no `--custom-baseline` option.
- Custom controls report MANUAL. TechFacts cannot run `check_logic`.
- A custom baseline cannot replace a built-in baseline.

---

## Resources

- Built-in baseline documentation: [`src/techfacts/registry/core/TF-CORE-V1-README.md`](../src/techfacts/registry/core/TF-CORE-V1-README.md), [`TF-CRYPTO-ASSURANCE-V1-README.md`](../src/techfacts/registry/core/TF-CRYPTO-ASSURANCE-V1-README.md), [`TF-NETWORK-INTENT-V1-README.md`](../src/techfacts/registry/core/TF-NETWORK-INTENT-V1-README.md), [`TF-VEX-VALIDATION-V1-README.md`](../src/techfacts/registry/core/TF-VEX-VALIDATION-V1-README.md)
- [CLI Guide](CLI_GUIDE.md)
- [Interactive Mode](INTERACTIVE_MODE.md)
