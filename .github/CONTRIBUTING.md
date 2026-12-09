# Contributing to TechFacts

Thank you for your interest in contributing to TechFacts. This document covers the rules, workflow, and standards every contributor must follow.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Setup](#development-setup)
- [Contribution Workflow](#contribution-workflow)
- [Commit Message Format](#commit-message-format)
- [Pull Request Requirements](#pull-request-requirements)
- [Code Standards](#code-standards)
- [Testing Requirements](#testing-requirements)
- [Documentation Standards](#documentation-standards)
- [Security](#security)
- [License](#license)

## Code of Conduct

All contributors must follow the [Code of Conduct](CODE_OF_CONDUCT.md). Violations result in removal from the project.

## Getting Started

1. Fork the repository
2. Clone your fork locally
3. Create a feature branch from `main`
4. Make your changes following the standards below
5. Submit a pull request

## Development Setup

```bash
# Clone and enter the repo
git clone https://github.com/<your-fork>/techfacts.git
cd techfacts

# Create virtual environment (Python 3.11.4 or later)
python3 -m venv venv-techfacts
source venv-techfacts/bin/activate

# Install with dev dependencies
pip install -e ".[dev]"

# Verify setup
python3 -m ruff check src/ tests/
python3 -m ruff format --check src/ tests/
mypy src/
pytest -v -m "not integration"
```

**Requirements:**
- Python 3.11.4+ (CI tests 3.11, 3.12 and 3.13)
- All dependencies declared in `pyproject.toml`
- Virtual environment named `venv-techfacts/` (git ignores it)

See [docs/DEVELOPMENT.md](../docs/DEVELOPMENT.md) for architecture and the project layout.

## Contribution Workflow

### Branch Naming

Use descriptive branch names with a category prefix:

```
feat/add-hbom-parser
fix/vex-loader-null-check
docs/update-schema-reference
test/add-crypto-checker-coverage
refactor/consolidate-bom-loaders
```

### Making Changes

1. Read [AGENTS.md](../AGENTS.md) for architecture context and design principles
2. Read [SKILL.md](../SKILL.md) if modifying the vendor template workflow
3. Check existing tests and patterns before writing new code
4. Run the full test suite before committing

## Commit Message Format

This project uses [Conventional Commits](https://www.conventionalcommits.org/). Every commit message must follow this format:

```
<type>(<scope>): <subject>

<body>

<footer>
```

### Types

| Type | Use When |
|---|---|
| `feat` | Adding a new feature or capability |
| `fix` | Fixing a bug or incorrect behavior |
| `docs` | Documentation-only changes |
| `test` | Adding or updating tests (no production code change) |
| `refactor` | Restructuring code without changing behavior |
| `perf` | Performance improvements |
| `chore` | Build process, tooling, or dependency updates |
| `ci` | CI/CD configuration changes |
| `style` | Formatting, whitespace, linting (no logic change) |

### Scope

Scope identifies the module affected. Use one of:

- `schema` - Pydantic models (`src/techfacts/models/`)
- `cli` - CLI commands and workflows (`src/techfacts/cli/`)
- `validation` - Baseline checkers and validation engine
- `parsers` - BOM file parsers (`src/techfacts/parsers/`)
- `label` - HTML label generator (`src/techfacts/reporting/`)
- `crypto` - Signing and verification (`src/techfacts/crypto/`)
- `registry` - Baseline registry files (`src/techfacts/registry/core/`)
- `examples` - Example templates and artifacts
- `deps` - Dependency changes

### Subject Line Rules

- Use imperative mood: "add parser" not "added parser" or "adds parser"
- No period at the end
- Maximum 72 characters
- Lowercase first word

### Body

- Explain **what** changed and **why**
- Wrap at 80 characters
- Reference related issues: `Closes #42` or `Refs #42`
- For schema changes: list affected Pydantic models
- For baseline changes: list affected control IDs

### Examples

```
feat(parsers): add OBOM parser for operations bill of materials

Implement CycloneDX OBOM file loader that extracts operational
components, deployment metadata, and runtime dependencies.

The parser follows the existing file_loaders.py pattern: load raw
JSON, validate CycloneDX envelope, extract components into
SystemInventory.

Closes #89
```

```
fix(validation): handle null VEX status in TF-VEX-003 checker

The VEX parser can return components with null analysis status
when the VEX document uses CSAF format without explicit status
fields. The checker now treats null status as "not_assessed"
instead of raising AttributeError.

Fixes #112
```

```
test(cli): add coverage for bom_references auto-scan path

Add parametrized tests covering:
- Template with bom_references in security_profiles.lifecycle
- Template with bom_references at top level
- Template with no bom_references (falls back to CLI args)
- Template with invalid bom_references paths
```

### Commits That Will Be Rejected

- `fix stuff`
- `WIP`
- `update`
- `changes`
- `misc fixes`
- Any commit without a type prefix

## Pull Request Requirements

Every PR must meet these criteria before merge:

### Checklist

- [ ] Branch is up to date with `main`
- [ ] All commits follow the Conventional Commits format
- [ ] Tests pass: `pytest -v -m "not integration"`
- [ ] Linter passes: `python3 -m ruff check src/ tests/`
- [ ] Formatting passes: `python3 -m ruff format --check src/ tests/`
- [ ] Type check passes: `mypy src/`
- [ ] New code has test coverage (no untested public functions)
- [ ] Documentation updated if behavior changed
- [ ] No secrets, credentials, or internal URLs in any file
- [ ] Copyright header present on all new `.py` files

### PR Description

Use the [pull request template](pull_request_template.md). Include:

1. **Summary**: 1-3 sentences on what changed and why
2. **Changes**: Bullet list of specific modifications
3. **Testing**: How you tested the changes
4. **Breaking Changes**: Any backward-incompatible changes (schema, CLI, API)

### Review Process

1. At least one maintainer approval required
2. All CI checks must pass
3. No unresolved review comments
4. Squash merge for single-purpose PRs; merge commit for multi-commit feature branches

## Code Standards

### Python Style

- **Formatter/Linter**: Ruff (`ruff format` and `ruff check`, configured in `pyproject.toml`; do not use black)
- **Type checker**: mypy (configured in `pyproject.toml`)
- **Type Hints**: Required on all public functions and methods
- **Pydantic v2**: Use `model_dump()`, `model_validate()`, `ConfigDict`
- **Pathlib**: Use `pathlib.Path` instead of `os.path`
- **F-strings**: Preferred over `.format()` or `%`

### Copyright Header

Every `.py` file must start with:

```python
# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.
```

### Architecture Rules

1. **Pydantic models are the source of truth.** Do not build raw dicts and convert to models.
2. **Baseline registry files are immutable.** Never modify baseline JSON during validation.
3. **Separate BOM loading from validation.** File loaders populate `SystemInventory`; checkers read from it.
4. **Exception-based reporting.** Only FAIL, MANUAL, ERROR and DISCLOSED results appear in deviations.
5. **HTML generation from models.** Access model properties via dot notation, not dict keys.

### What Not to Commit

- Virtual environments (`venv*/`)
- IDE settings (`.idea/`, `.vscode/settings.json`)
- Generated artifacts (`htmlcov/`, `coverage.xml`, `*.egg-info/`)
- Secrets, credentials, API keys, or PEM files
- Internal hostnames, URLs, or email addresses
- Large binary files (images, compiled assets)

## Testing Requirements

### Running Tests

```bash
# Full suite
pytest -v -m "not integration"

# Specific module
pytest tests/unit/checkers/ -v

# With coverage
pytest --cov=techfacts --cov-report=term-missing -v
```

### Test Standards

- Place unit tests in `tests/unit/` mirroring the `src/` structure
- Place integration tests in `tests/integration/` (marked with `@pytest.mark.integration`)
- Use fixtures for shared test data (see `tests/conftest.py`)
- Use parametrize for testing multiple inputs against the same logic
- Mock external dependencies; never call external services in unit tests
- Test both success and failure paths
- Name tests descriptively: `test_vex_parser_handles_null_analysis_status`

### Coverage Expectations

- New features: 80%+ line coverage on new code
- Bug fixes: Include a regression test that fails without the fix
- Refactors: Existing tests must pass without modification (unless the refactor intentionally changes behavior)

## Documentation Standards

All prose in this project (documentation, commit messages, code comments, user-facing text) must follow the stop-slop writing rules defined in [AGENTS.md Section 7](../AGENTS.md#7-writing-standards-stop-slop):

1. No filler phrases ("It's important to note", "Keep in mind")
2. No "Bottom Line:" endings
3. No fabricated quotes
4. No em dashes for emphasis
5. Active voice preferred
6. Specific language with measurable claims
7. No pull-quote closers
8. No "Short Answer / Long Answer" structure
9. No synthetic enthusiasm ("powerful", "robust", "comprehensive")
10. No emoji in technical documentation

## Security

Report security vulnerabilities privately. See [SECURITY.md](SECURITY.md) for the responsible disclosure process. Do not open public issues for security bugs.

## License

By contributing, you agree that your contributions will be licensed under the Apache License 2.0. Copyright is held by Walmart Inc. See [LICENSE.txt](../LICENSE.txt) for the full text.

All new files must include the Apache-2.0 copyright header with `Walmart Inc.` as the copyright holder. The project does not accept contributions under any other license.
