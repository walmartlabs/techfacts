# TechFacts Development Guide

Setup, architecture, and contribution guidelines for the TechFacts project.

---

## Setup

```bash
# Create and activate virtual environment
python3 -m venv venv-techfacts
source venv-techfacts/bin/activate

# Install in editable mode with dev dependencies
pip install -e ".[dev]"

# Verify CLI tools are available
tf-generate --version
tf-baselines list

# Run tests
pytest

# Run with coverage
pytest --cov=techfacts --cov-report=html

# Lint
python3 -m ruff check src/ tests/

# Type checking
mypy src/
```

---

## Architecture

### Data flow

```
Vendor Template (.md or .json) + BOM files
        ↓  tf-generate --input template.md --all-baselines
   [file_loaders.py] → SystemInventory (Pydantic)
        ↓
   [ValidationEngine] → [BaselineRegistry] → [Checker classes]
        ↓
   [TechFactsArtifact (Pydantic)] → model_dump(by_alias=True, exclude_none=True)
        ↓                    ↓
   JSON artifact         HTML Label (label_generator.py)
```

### Key rules

- **Pydantic is source of truth.** `src/techfacts/models/artifact.py` defines the schema. Never build artifact dicts manually. Use `model_dump(by_alias=True, exclude_none=True)` for JSON output.
- **Baselines are immutable.** Registry JSON files in `src/techfacts/registry/core/` are read-only versioned artifacts. Template data is injected via `control.params` at registration time, not by editing the JSON.
- **BOM loading before validation.** `file_loaders.py` loads BOM files into `SystemInventory`. `ValidationEngine` validates that inventory. The two responsibilities do not cross.
- **Deviations only.** The artifact lists `FAIL`, `MANUAL` and `ERROR` results as deviations. `ERROR` means the checker raised; it gets a `NON_COMPLIANT` deviation that names the exception type. Passed controls are implied by the baseline ID in the artifact.
- **HTML from models.** `label_generator.py` reads models via dot notation (`artifact.meta.assurance_level`). Use f-strings only, no template engine.
- **Sort at construction.** Build Pydantic models from discovery data in sorted order. Do not sort at render time.

---

## Project Structure

```
src/techfacts/
├── cli/
│   ├── commands/           # generate_cmd.py (tf-generate), wizard_cmd.py and wizard.html (tf-wizard)
│   ├── workflows/          # artifact_builder.py, validation_runner.py, bom_loader.py
│   ├── generate.py, validate.py, sign.py, verify.py, validate_template.py,
│   │   init.py, convert.py, export.py, demo.py, baselines.py  # the other commands
│   └── profile_factory.py  # Builds security profiles from template + BOMs
├── models/
│   └── artifact.py         # Pydantic v2 schema (source of truth)
├── validation/
│   ├── engine.py           # ValidationEngine, CheckResult enum
│   ├── checkers/           # One class per baseline control (check() method)
│   └── file_loaders.py     # BOM loading: load_sbom_from_file(), load_vex_from_file()
├── scoring/
│   └── sl_capability.py    # IEC 62443 SL-C scoring algorithm
├── reporting/
│   └── label_generator.py  # HTML label renderer
├── bom/
│   └── aggregator.py       # Multi-BOM type aggregation
├── crypto/                 # Ed25519 and RSA-4096 signing over RFC 8785 canonical JSON
├── exporters/              # Badge and summary card exporters
├── parsers/                # BOM format parsers (CycloneDX, SPDX, CSAF)
├── platform/               # OS-specific checkers (Linux implemented, Windows stub)
├── registry/               # Baseline registry loader; core/ holds the baseline JSON files
└── schema/                 # JSON Schema validation

docs/wizard/
└── index.html              # Browser wizard; tf-wizard serves the package copy, wizard.html
```

After editing `docs/wizard/index.html`, run `python wizard/build_techfacts_wheel.py`. It copies the page to `src/techfacts/cli/commands/wizard.html` and rebuilds the wheel in `docs/wizard/dist/`; commit both. Tests fail while either copy is stale.

---

## Baselines

Baselines live in `src/techfacts/registry/core/` as JSON files. The `--all-baselines` flag loads every active file from that directory (8 baselines, 50 controls). To add a baseline, create a new JSON file following the structure of an existing one.

| File | Baseline ID |
| :--- | :--- |
| `tf-core-v1.json` | `TF_CORE_V1` |
| `tf-crypto-assurance-v1.json` | `TF_CRYPTO_ASSURANCE_V1` |
| `tf-vex-validation-v1.json` | `TF_VEX_VALIDATION_V1` |
| `tf-network-intent-v1.json` | `TF_NETWORK_INTENT_V1` |
| `tf-network-infrastructure-v1.json` | `TF_NETWORK_INFRASTRUCTURE_V1` |
| `tf-iec62443-sl-v1.json` | `TF_IEC62443_SL_V1` |
| `tf-identity-access-v1.json` | `TF_IDENTITY_ACCESS_V1` |
| `tf-lifecycle-v1.json` | `TF_LIFECYCLE_V1` |

Add `.disabled` to a filename to exclude it from `--all-baselines` without deleting it.

---

## Adding a Checker

Each control in a baseline JSON file has a corresponding Python checker class in `src/techfacts/validation/checkers/`.

1. Subclass `ControlChecker` and implement `check(self, inventory: SystemInventory) -> ControlCheckResult`.
2. Register it in the checker mapping for the relevant baseline.
3. Write a pytest test with at least one PASS case and one FAIL case.
4. Run `pytest -v` to confirm.

---

## Adding a Security Profile

1. Add Pydantic model(s) to `artifact.py`.
2. Add the profile field to `SecurityProfiles`.
3. Add rendering logic to `label_generator.py` using dot notation and f-strings.
4. Update `profile_factory.py` to populate the profile from template data.
5. Run the full test suite and generate a sample label to verify HTML output.
6. Regenerate the format reference (below).

---

## Format Reference

`docs/SCHEMA.md` and `docs/schemas/v1.0/artifact.json` come from the Pydantic models. Regenerate both after any model change:

```bash
make docs              # both files
make schema-json       # docs/schemas/v1.0/artifact.json only
make schema-markdown   # docs/SCHEMA.md only
```

`tests/unit/test_published_schema.py` fails when either file is stale.

---

## PyPI Description

pypi.org shows `docs/pypi-description.md`, not `README.md`. It is README.md with its relative links and images pointed at the repository on GitHub, because they lead nowhere on pypi.org. Regenerate it after any README change:

```bash
make pypi-description   # or: python -m techfacts.tools.pypi_readme
```

`tests/unit/test_pypi_readme.py` fails when the file is stale.

---

## Licensing Header

Every `.py` file under `src/` and `tests/` requires this header:

```python
# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.
```

Header goes first. Module docstring follows after a blank line.

---

## Code Standards

- Python 3.11.4+, Pydantic v2, full type hints.
- Use `pathlib.Path`, not `os.path`.
- Lint with `python3 -m ruff check`. Format with `python3 -m ruff format`.
- Target 85%+ test coverage. Use pytest fixtures and parametrization.
- No external API calls during validation. The tool runs offline.

---

## Known Limitations

- Windows BOM tooling gaps: `WindowsChecker` methods are stubs pending implementation.
- `AITransparencyProfile` captures vendor-supplied data but has no automated checkers. No baseline covers it.

---

## Contributing

Apache 2.0. All code must be general-purpose with no Walmart-internal dependencies. Open a pull request with tests passing and ruff clean.
