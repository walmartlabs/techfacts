# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""TechFacts schema documentation generator.

Writes the artifact format reference from the Pydantic models, so the
documents change when the models do:

- ``markdown``: docs/SCHEMA.md, one table per object and enumeration
- ``jsonschema``: docs/schemas/v1.0/artifact.json (see techfacts.schema)

Usage::

    python -m techfacts.tools.generate_schema_docs --format markdown
    python -m techfacts.tools.generate_schema_docs --format jsonschema
    python -m techfacts.tools.generate_schema_docs --format all

tests/unit/test_published_schema.py fails when either file differs from
the generator output.
"""

import argparse
import enum
import inspect
import json
import re
import types
from pathlib import Path
from typing import Annotated, Any, Literal, Union, get_args, get_origin

from pydantic import BaseModel

from techfacts.models import artifact as artifact_models
from techfacts.models import sl_capability
from techfacts.models.artifact import TechFactsArtifact
from techfacts.schema.artifact_schema import PUBLISHED_PATH as PUBLISHED_SCHEMA_PATH
from techfacts.schema.artifact_schema import artifact_json_schema
from techfacts.schema.artifact_schema import render as render_artifact_schema
from techfacts.version import FORMAT_VERSION, SCHEMA_URL, __version__

MARKDOWN_PATH = Path("docs") / "SCHEMA.md"

# Longest field description a table cell shows
_DESCRIPTION_LIMIT = 100


def _schema_classes() -> tuple[list[type[BaseModel]], list[type[enum.Enum]]]:
    """The models and enumerations the artifact schema uses: the root first, then by name."""
    modules = (artifact_models, sl_capability)
    models: list[type[BaseModel]] = [TechFactsArtifact]
    enums: list[type[enum.Enum]] = []
    for name in artifact_json_schema()["$defs"]:
        cls = next(
            (getattr(m, name) for m in modules if isinstance(getattr(m, name, None), type)), None
        )
        if cls is None:
            raise LookupError(f"$defs names {name}, which no TechFacts model module defines")
        if issubclass(cls, enum.Enum):
            enums.append(cls)
        elif issubclass(cls, BaseModel):
            models.append(cls)
    return models, enums


def _format_type(annotation: Any) -> str:
    """A type annotation as readable text, such as ``list[str] | None``."""
    if annotation is None or annotation is type(None):
        return "None"
    origin, args = get_origin(annotation), get_args(annotation)
    if origin in (Union, types.UnionType):
        return " | ".join(_format_type(arg) for arg in args)
    if origin is Literal:
        return f"Literal[{', '.join(repr(arg) for arg in args)}]"
    if origin is Annotated:
        return _format_type(args[0])
    if origin is not None:
        name = getattr(origin, "__name__", str(origin))
        return f"{name}[{', '.join(_format_type(arg) for arg in args)}]" if args else name
    if isinstance(annotation, type):
        return annotation.__name__
    return re.sub(r"\btyping\.", "", str(annotation))


def _cell(text: str) -> str:
    """Text fit for one Markdown table cell."""
    text = " ".join(text.split()).replace("|", "\\|")
    if len(text) > _DESCRIPTION_LIMIT:
        text = text[: _DESCRIPTION_LIMIT - 3] + "..."
    return text


class SchemaDocGenerator:
    """Builds the format reference documents from the Pydantic models."""

    def __init__(self) -> None:
        self.models, self.enums = _schema_classes()

    def generate_json_schema(self) -> str:
        """The published artifact JSON Schema (techfacts.schema.artifact_schema)."""
        return render_artifact_schema()

    def generate_markdown_schema(self) -> str:
        """docs/SCHEMA.md."""
        required = ", ".join(f"`{name}`" for name in artifact_json_schema()["required"])
        schema_extra = TechFactsArtifact.model_config.get("json_schema_extra")
        if not isinstance(schema_extra, dict):
            raise TypeError("TechFactsArtifact.model_config must set json_schema_extra to a dict")
        example = schema_extra["example"]
        out = [
            f"# TechFacts Artifact Format v{FORMAT_VERSION}",
            "",
            f"> **Format version:** {FORMAT_VERSION}",
            f"> **JSON Schema:** <{SCHEMA_URL}>",
            "> **Encoding:** JSON (UTF-8)",
            "",
            "`python -m techfacts.tools.generate_schema_docs --format markdown` writes this file",
            "from the Pydantic models in `src/techfacts/models/`. Do not edit it by hand.",
            "",
            "## Contents",
            "",
            "1. [Overview](#overview)",
            "2. [Objects](#objects)",
            "3. [Enumerations](#enumerations)",
            "4. [Example](#example)",
            "5. [Validation](#validation)",
            "",
            "## Overview",
            "",
            "A TechFacts artifact is a signed JSON document that states a product's security",
            "properties, network needs and baseline results.",
            "",
            "- **Deviations only:** an artifact lists the controls that failed or need review.",
            "  The baselines in `meta.baseline_standards` imply the rest passed.",
            "- **BOM-first:** `tf-generate` reads the vendor template and the BOMs it names",
            "  (SBOM, CBOM, HBOM, MBOM, OBOM, SaaSBOM, VEX). It does not inspect a running system.",
            "- **Profiles:** each component carries security profiles under `security_profiles`;",
            "  every profile is optional.",
            "",
            "## Objects",
            "",
            f"The artifact uses {len(self.models)} object types. `TechFactsArtifact` is the root.",
            "",
        ]
        for model in self.models:
            out.extend(self._model_docs(model))
        out.extend(
            [
                "## Enumerations",
                "",
            ]
        )
        for enum_class in self.enums:
            out.extend(self._enum_docs(enum_class))
        out.extend(
            [
                "## Example",
                "",
                "A short artifact the model accepts.",
                "[`examples/artifacts/`](../examples/artifacts) holds artifacts `tf-generate`",
                "wrote from the templates in [`examples/templates/`](../examples/templates).",
                "",
                "```json",
                json.dumps(example, indent=2, ensure_ascii=False),
                "```",
                "",
                "## Validation",
                "",
                f"1. **JSON Schema:** each artifact validates against <{SCHEMA_URL}>",
                f"   (`{PUBLISHED_SCHEMA_PATH}` in the repository).",
                "2. **Pydantic:** `TechFactsArtifact.model_validate(data)` also runs the model",
                "   validators a JSON Schema cannot state, such as the wildcard network rule checks.",
                f"3. **Required members:** {required}.",
                "4. **Baselines:** `components[].inheritance` names the baselines each component was",
                "   validated against; `components[].deviations` lists the controls that did not pass.",
                "5. **Signatures:** each `meta.signatures` entry signs the RFC 8785 canonical JSON of",
                '   `{"artifact": <artifact without meta.signatures>, '
                '"context": "techfacts-artifact-signature-v1", '
                '"signature": <the entry without value>}`.',
                "   Ed25519 is the default; RSA-4096 (RSASSA-PSS, SHA-256) is the alternative.",
                "   `tf-verify` checks each entry (see the",
                "   [multi-signature workflow guide](guides/multi-signature-workflow.md)).",
                "6. **Several components:** a consumer reads every entry of `components`. Each",
                "   entry's `security_profiles.lifecycle.bom_references` names that component's BOM",
                "   files only, and `iec62443_sl_capability` gives the lowest level any component",
                "   reaches (see the [schema contributor guide]"
                "(SCHEMA_GUIDE.md#artifacts-with-several-components)).",
                "",
            ]
        )
        return "\n".join(out)

    @staticmethod
    def _model_docs(model: type[BaseModel]) -> list[str]:
        out = [f"### {model.__name__}", ""]
        if model.__doc__ and model.__doc__ is not BaseModel.__doc__:
            out.extend([inspect.cleandoc(model.__doc__), ""])
        out.extend(["| Field | Type | Required | Description |", "|:--|:--|:--|:--|"])
        for name, field in model.model_fields.items():
            json_name = field.serialization_alias or field.alias or name
            label = f"`{json_name}`" if json_name == name else f"`{json_name}` ({name})"
            required = "yes" if field.is_required() else "no"
            out.append(
                f"| {label} | `{_cell(_format_type(field.annotation))}` | {required} "
                f"| {_cell(field.description or '')} |"
            )
        out.append("")
        return out

    @staticmethod
    def _enum_docs(enum_class: type[enum.Enum]) -> list[str]:
        out = [f"### {enum_class.__name__}", ""]
        if enum_class.__doc__ and enum_class.__doc__ != enum.Enum.__doc__:
            out.extend([inspect.cleandoc(enum_class.__doc__), ""])
        out.extend(["| Value |", "|:--|"])
        out.extend(f"| `{member.value}` |" for member in enum_class)
        out.append("")
        return out


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(
        description="Write the TechFacts format reference from the Pydantic models"
    )
    parser.add_argument("--output", "-o", help="Output path (default: the published path)")
    parser.add_argument(
        "--format",
        "-f",
        choices=["markdown", "jsonschema", "all"],
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument("--version", "-v", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    generator = SchemaDocGenerator()
    outputs = {
        "markdown": (MARKDOWN_PATH, generator.generate_markdown_schema),
        "jsonschema": (Path(PUBLISHED_SCHEMA_PATH), generator.generate_json_schema),
    }
    if args.format == "all":
        if args.output:
            parser.error("--output names one file; leave it out with --format all")
        selected = list(outputs.values())
    else:
        default_path, render = outputs[args.format]
        selected = [(Path(args.output) if args.output else default_path, render)]

    for path, render in selected:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render(), encoding="utf-8", newline="\n")
        print(f"Wrote {path} ({path.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
