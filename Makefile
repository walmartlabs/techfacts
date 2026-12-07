# TechFacts generated docs
#
# The format reference files come from the Pydantic models in
# src/techfacts/models/, and tests/unit/test_published_schema.py fails when
# either one is stale. The PyPI description comes from README.md.

.PHONY: all docs schema schema-json schema-markdown pypi-description check watch help

VENV := venv-techfacts
PYTHON := $(VENV)/bin/python

all: docs

# Write docs/SCHEMA.md and docs/schemas/v1.0/artifact.json
docs: check
	@$(PYTHON) -m techfacts.tools.generate_schema_docs --format all

# Write the published artifact JSON Schema
schema-json: check
	@$(PYTHON) -m techfacts.schema docs/schemas/v1.0/artifact.json
	@echo "Wrote docs/schemas/v1.0/artifact.json"

# Write the Markdown format reference
schema-markdown: check
	@$(PYTHON) -m techfacts.tools.generate_schema_docs --format markdown

schema: schema-markdown

# Write docs/pypi-description.md, the PyPI project description, from README.md.
# tests/unit/test_pypi_readme.py fails when it is stale.
pypi-description:
	@$(PYTHON) -m techfacts.tools.pypi_readme

# Import the models before generating
check:
	@$(PYTHON) -c "from techfacts.models.artifact import TechFactsArtifact"

# Regenerate on each change to the models (requires entr)
watch:
	@ls src/techfacts/models/*.py | entr -c make docs

help:
	@echo "make docs             Write docs/SCHEMA.md and docs/schemas/v1.0/artifact.json (default)"
	@echo "make schema-json      Write docs/schemas/v1.0/artifact.json"
	@echo "make schema-markdown  Write docs/SCHEMA.md"
	@echo "make pypi-description Write docs/pypi-description.md from README.md"
	@echo "make watch            Regenerate on each model change (requires entr)"
