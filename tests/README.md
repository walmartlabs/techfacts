# TechFacts Test Suite

This directory contains the TechFacts test suite.

## Test Overview

The test suite validates:
- **BOM Aggregation**: Multi-BOM loading, type detection (SBOM, VEX, CBOM, HBOM, MBOM, SaaSBOM, OBOM)
- **Baseline Validation**: 8 active baselines (TF_CORE_V1, TF_CRYPTO_ASSURANCE_V1, TF_VEX_VALIDATION_V1, TF_NETWORK_INTENT_V1, TF_NETWORK_INFRASTRUCTURE_V1, TF_IEC62443_SL_V1, TF_IDENTITY_ACCESS_V1, TF_LIFECYCLE_V1)
- **Artifact Generation**: Complete end-to-end artifact creation with cryptographic signing
- **Network Intent**: 9-control network transparency validation framework
- **HTML Label Generation**: Procurement-friendly "Security Nutrition Label" export
- **Diff Validation**: Supply chain change tracking and OTA update validation
- **Interactive Workflows**: Deviation collection and template creation

## Test Structure

```
tests/
├── README.md (this file)
├── conftest.py (shared fixtures)
├── fixtures/ (advisories, MUD files, SBOMs, VEX documents)
├── integration/ (round trip, example parity, SBOM diff, disclosed deviations)
├── unit/
│   ├── baselines/ (plugin loader)
│   ├── checkers/ (control checkers)
│   ├── cli/ (CLI commands, template parsing, artifact builder, profile factory)
│   ├── crypto/ (canonical JSON, signing, pinned signature vectors)
│   ├── exporters/ (CycloneDX attestation, badge, summary card)
│   ├── reporting/ (HTML label, executive dashboard, network export)
│   ├── scoring/ (IEC 62443 SL-C scoring)
│   ├── validation/ (BOM reference detection, error deviations, MUD loader)
│   └── wizard/ (browser wizard JavaScript, run through Node.js)
└── test_*.py (functional tests)
    ├── test_baseline_integration.py
    ├── test_baselines.py
    ├── test_bom_aggregation.py
    ├── test_crypto.py
    ├── test_interactive.py
    └── test_multi_bom_integration.py
```

## Requirements

### Prerequisites
- Python 3.11.4+ (CI tests 3.11, 3.12 and 3.13)
- Node.js for the wizard tests (optional)
- TechFacts development dependencies

### Installation

```bash
# Create virtual environment
python -m venv venv-techfacts
source venv-techfacts/bin/activate  # macOS/Linux
# or
venv-techfacts\Scripts\activate  # Windows

# Install in development mode with test dependencies
pip install -e ".[dev]"
```

## Running Tests

### Run All Tests
```bash
# Activate virtual environment
source venv-techfacts/bin/activate

# Run all tests with coverage
pytest tests/ -v --cov=src/techfacts --cov-report=html

# Quick run without coverage
pytest tests/ -v
```

### Run Specific Test Files
```bash
# Baseline registry tests
pytest tests/test_baselines.py -v

# BOM aggregation tests
pytest tests/test_bom_aggregation.py -v

# Crypto signing tests
pytest tests/test_crypto.py -v

# Network intent validation tests
pytest tests/unit/cli/test_validation_runner.py -v -k test_multiple_baselines
```

### Run with Verbose Output
```bash
# Show full diffs and tracebacks
pytest tests/ -vv --tb=long

# Show print statements
pytest tests/ -v -s
```

## Test Categories

### 1. BOM Aggregation Tests (`test_bom_aggregation.py`)
Tests multi-BOM loading and type detection:
- SBOM (Software Bill of Materials) - CycloneDX/SPDX
- VEX (Vulnerability Exploitability eXchange)
- CBOM (Cryptographic Bill of Materials)
- HBOM (Hardware Bill of Materials)
- MBOM (Manufacturing Bill of Materials)
- SaaSBOM (SaaS Bill of Materials)
- OBOM (Operations Bill of Materials)

**Key Tests:**
- `test_bom_type_detection` - Auto-detect BOM types from JSON structure
- `test_sbom_aggregation` - Parse CycloneDX SBOM and extract components
- `test_multi_bom_aggregation` - Load and aggregate multiple BOM types

### 2. Baseline Validation Tests (`test_baselines.py`)
Tests the baseline registry and control loading:
- Baseline creation and validation
- Registry loading from JSON files
- Baseline inheritance resolution
- Control filtering by category
- Error handling for missing/invalid baselines

**Key Tests:**
- `test_baseline_registry_loading` - Load baselines from a registry directory
- `test_baseline_inheritance_resolution` - Resolve parent baseline controls
- `test_baseline_get_controls_by_category` - Filter controls by category

### 3. Artifact Generation Tests (`unit/cli/`, `integration/`)
Tests complete artifact creation workflow:
- Artifact and component construction (`unit/cli/test_artifact_builder.py`)
- Profile type coercion and sanitization (`unit/cli/test_profile_factory.py`)
- One-line errors for template and BOM input problems (`unit/cli/test_generate_input_errors.py`)
- Each example template generates an artifact that tf-validate accepts (`integration/test_round_trip.py`)
- The Markdown and JSON form of each example give the same results (`integration/test_example_parity.py`)
- A failed control that the vendor discloses stays in the artifact as a deviation (`integration/test_disclosed_deviation.py`)

### 4. Cryptographic Tests (`test_crypto.py`, `unit/crypto/`)
Tests signing and verification:
- Ed25519 and RSA-4096 key pair generation
- RFC 8785 canonical JSON, including the RFC test vectors (`unit/crypto/test_canonical_json.py`)
- Artifact signing and verification with Ed25519 and RSA-4096 (`unit/crypto/test_signer.py`)
- Tamper detection for artifact content and signature fields
- Two-party signatures that verify independently
- Public key export for `.well-known/techfacts/`

**Key Tests:**
- `test_sign_then_verify` - End-to-end signing workflow
- `test_modified_content_fails` - Detect modified artifacts
- `test_two_parties_sign_and_verify_independently` - Vendor and auditor signatures
- `test_export_public_key_for_wellknown` - Export public key in PEM format

### 5. Network Intent Tests (`test_validation_runner.py`)
Tests TF_NETWORK_INTENT_V1 baseline (9 controls):
- Port transparency (TF-NET-001)
- Management port security (TF-NET-002)
- Egress control (TF-NET-003)
- Documentation quality (TF-NET-004)
- Protocol validity (TF-NET-005)
- Continuous exposure justification (TF-NET-006)
- Behavior type consistency (TF-NET-007)
- Data classification encryption (TF-NET-008 - HIGH severity)
- Connection limit reasonability (TF-NET-009 - MEDIUM severity)

**Key Tests:**
- `test_multiple_baselines[TF_NETWORK_INTENT_V1]` - Validate network intent baseline
- `test_run_validation_with_vendor_template` - Inject network requirements into validation

### 6. HTML Label Generation Tests (`unit/reporting/`)
Tests procurement-friendly label generation:
- Vendor text never becomes markup (`unit/reporting/test_label_escaping.py`)
- Label sections show the artifact's answers under the schema's names (`unit/reporting/test_label_schema_reads.py`)
- BOM breakdown from BOM content, not file names (`unit/reporting/test_bom_breakdown.py`)
- Executive risk summary (`unit/reporting/test_executive_summary.py`)
- IEC 62443 SL-C rendering (`unit/reporting/test_label_sl_capability.py`)
- Network onboarding cheat sheet (`unit/reporting/test_network_onboarding.py`)

### 7. Interactive Workflow Tests (`test_interactive.py`)
Tests deviation collection and prompts:
- Default deviation creation
- Auto-accepted deviations (INFO/MANUAL status)
- Justification validation (minimum 10 characters)
- Mitigation prompts for CRITICAL/HIGH risk
- Risk level selection
- Summary display

### 8. Diff Validation Tests (`test_diff_workflow.py`)
Tests supply chain change tracking:
- Component addition/removal detection
- Vulnerability change analysis
- Risk assessment (LOW, MEDIUM, HIGH, CRITICAL)
- KEV detection
- JSON/HTML report export

## Test Fixtures

### Shared Fixtures (`conftest.py`)
- `baseline_registry` - The bundled registry from `src/techfacts/registry/core/` with all 8 baselines

Test modules define their own fixtures for BOMs, templates and inventories. Use pytest's `tmp_path` for output files.

### Bundled Baselines
| Baseline | Controls |
|---|---|
| TF_CORE_V1 | 5 |
| TF_CRYPTO_ASSURANCE_V1 | 5 |
| TF_VEX_VALIDATION_V1 | 4 |
| TF_NETWORK_INTENT_V1 | 9 |
| TF_NETWORK_INFRASTRUCTURE_V1 | 5 |
| TF_IEC62443_SL_V1 | 10 |
| TF_IDENTITY_ACCESS_V1 | 6 |
| TF_LIFECYCLE_V1 | 6 |

## Troubleshooting

### Import Errors
```
ModuleNotFoundError: No module named 'techfacts'
```

**Solution**:
```bash
# Install in editable mode
pip install -e .

# Or add src to PYTHONPATH
export PYTHONPATH="${PYTHONPATH}:$(pwd)/src"
```

### Fixture Not Found
```
fixture 'baseline_registry' not found
```

**Solution**: Ensure `conftest.py` is in the tests/ directory and properly loaded

### Test Data Missing
```
FileNotFoundError: training_data/bom-examples/SBOM/...
```

**Solution**: `test_multi_bom_integration.py` reads BOMs from a local `training_data/` directory that the repository does not ship. Those tests skip when the files are absent.

## CI/CD Integration

`.github/workflows/ci.yml` runs this suite on Ubuntu with Python 3.11, 3.12 and 3.13 and on macOS with Python 3.13, plus ruff and mypy. The wizard tests run JavaScript through Node.js; without `node` on the PATH they skip.

## Coverage

### Generate Coverage Report
```bash
# Run tests with coverage
pytest tests/ --cov=src/techfacts --cov-report=html --cov-report=term

# Open HTML report
open htmlcov/index.html  # macOS
xdg-open htmlcov/index.html  # Linux
```

## Test Development Guidelines

### Writing New Tests
1. Place unit tests in `tests/unit/`
2. Place integration tests in `tests/integration/`
3. Use descriptive test names (`test_network_intent_validates_data_classification_encryption`)
4. Add docstrings explaining what the test validates
5. Use fixtures for common setup
6. Keep tests focused (one assertion per concept)

### Example Test Structure
```python
# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""TF_CORE_V1 registry contents."""


def test_core_baseline_has_five_controls(baseline_registry):
    """TF_CORE_V1 ships five controls."""
    baseline = baseline_registry.get_baseline("TF_CORE_V1")
    assert baseline is not None
    assert len(baseline.controls) == 5
```

Every `.py` file starts with the Apache 2.0 header shown above. Validation runs offline, so tests must not call the network; patch `techfacts.registry.remote.urlopen` when you test remote fetches.

## Related Documentation
- [AGENTS.md](../AGENTS.md) - AI development guide and architectural principles
- [README.md](../README.md) - Project overview and quickstart
- [docs/SCHEMA.md](../docs/SCHEMA.md) - TechFacts v1.0 schema reference
- [examples/README.md](../examples/README.md) - Example artifacts and templates
