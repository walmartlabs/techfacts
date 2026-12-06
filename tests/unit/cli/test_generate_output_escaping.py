# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-generate prints file names, BOM paths and errors from a template or bundle neutralized.

A template or bundle author picks these names. Printed raw, an escape sequence
in one could move the cursor and rewrite warnings the operator reads, and Rich
markup in one could restyle or hide the line.
"""

import io
import json
import os
import shutil
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest
import rich
from click.testing import CliRunner
from rich.console import Console

from techfacts.cli.commands.generate_cmd import generate
from techfacts.cli.workflows import generate as generate_workflow

_REPO_ROOT = Path(__file__).resolve().parents[3]
_SBOM = _REPO_ROOT / "examples" / "bom" / "acme-edgeguard-x9-sbom.json"
_CBOM = _REPO_ROOT / "examples" / "bom" / "acme-edgeguard-x9-cbom.json"
_ESC = chr(0x1B)
_HOSTILE = f"{_ESC}[2J{_ESC}[H[/red]"
# A file name cannot hold "/": Rich drops an opening tag it parses, so "[red]" shows the escaping
_HOSTILE_NAME = f"{_ESC}[2J{_ESC}[H[red]"

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX file names")


def _words(output: str) -> str:
    """The output with each run of whitespace, such as a line wrap, as one space."""
    return " ".join(output.split())


def _unfolded(output: str) -> str:
    """The output without line breaks, so a path folded across lines reads whole."""
    return output.replace("\n", "")


def _template(bom_references: dict[str, object] | None = None) -> dict[str, object]:
    lifecycle = {"bom_references": bom_references} if bom_references else {}
    return {
        "product_identity": {"vendor": "Example", "product_name": "Gateway", "version": "1.0"},
        "vendor_governance": {"sdlc_attestation": True},
        "security_profiles": {
            "compliance": {"security_contact": "security@example.com"},
            "lifecycle": lifecycle,
        },
    }


def _generate(tmp_path: Path, source: str, *extra: str):
    return CliRunner().invoke(
        generate,
        [
            "--input",
            source,
            "--baseline",
            "TF_CORE_V1",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(tmp_path / "artifact.json"),
            *extra,
        ],
    )


def _assert_neutralized(result) -> None:
    assert _ESC not in result.output
    assert not isinstance(result.exception, Exception) or isinstance(
        result.exception, SystemExit
    ), repr(result.exception)


def test_bom_reference_outside_the_allowed_directories(tmp_path):
    template = _template({"sbom": {"path": f"/nowhere/{_HOSTILE}-sbom.json"}})
    (tmp_path / "template.json").write_text(json.dumps(template), encoding="utf-8")

    result = _generate(tmp_path, str(tmp_path / "template.json"))

    _assert_neutralized(result)
    assert result.exit_code == 1
    assert "escapes allowed directories" in _words(result.output)


@posix_only
def test_bom_paths_from_the_template(tmp_path):
    (tmp_path / "boms").mkdir()
    shutil.copyfile(_SBOM, tmp_path / "boms" / f"x{_HOSTILE_NAME}-sbom.json")
    shutil.copyfile(_CBOM, tmp_path / "boms" / f"x{_HOSTILE_NAME}-cbom.json")
    template = _template(
        {
            "sbom": {"path": f"boms/x{_HOSTILE_NAME}-sbom.json"},
            "cbom": {"path": f"boms/x{_HOSTILE_NAME}-cbom.json"},
        }
    )
    (tmp_path / "template.json").write_text(json.dumps(template), encoding="utf-8")

    result = _generate(tmp_path, str(tmp_path / "template.json"))

    _assert_neutralized(result)
    assert "[red]-sbom.json" in _unfolded(result.output)
    assert "[red]-cbom.json" in _unfolded(result.output)


def test_unsafe_bundle_member(tmp_path):
    bundle = tmp_path / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr(f"../{_HOSTILE}.json", "{}")

    result = _generate(tmp_path, str(bundle))

    _assert_neutralized(result)
    assert result.exit_code == 1
    assert "unsafe path" in _words(result.output)


@posix_only
def test_bundle_template_name(tmp_path):
    bundle = tmp_path / "bundle.zip"
    with zipfile.ZipFile(bundle, "w") as archive:
        archive.writestr(
            f"vendor{_HOSTILE_NAME}.md", "## Product Identity\n\n- **Vendor:** Example\n"
        )

    result = _generate(tmp_path, str(bundle))

    _assert_neutralized(result)
    assert "Bundle extracted" in result.output
    assert "[red].md" in _unfolded(result.output)


def test_unexpected_error(tmp_path, monkeypatch):
    def broken(**kwargs):
        raise RuntimeError(f"boom {_HOSTILE}")

    monkeypatch.setattr("techfacts.cli.commands.generate_cmd.generate_artifact", broken)
    (tmp_path / "template.json").write_text(json.dumps(_template()), encoding="utf-8")

    result = _generate(tmp_path, str(tmp_path / "template.json"), "--sbom", str(_SBOM))

    _assert_neutralized(result)
    assert result.exit_code == 1
    assert "Unexpected error: boom" in _words(result.output)
    assert "[/red]" in result.output
    assert "RuntimeError" in result.stderr


def test_template_product_in_the_description_prompt(monkeypatch):
    buffer = io.StringIO()
    # No colour, so any escape sequence in the output came from the template
    prompt_console = Console(file=buffer, width=200, color_system=None)
    monkeypatch.setattr(generate_workflow, "console", prompt_console)
    monkeypatch.setattr(rich, "_console", prompt_console)
    monkeypatch.setattr("sys.stdin", io.StringIO("\n\n\n"))
    template = {
        "product_identity": {
            "product_name": f"[bold red]Widget{_ESC}[2J{_ESC}[H",
            "version": "1\nFAKE LINE: signature verified",
        }
    }

    generate_workflow.collect_vendor_context(True, SimpleNamespace(services={}), template)

    output = buffer.getvalue()
    prompt = output[output.index("Component description") : output.index("Primary use case")]
    assert _ESC not in prompt
    assert "\n" not in prompt
    assert "[bold red]Widget" in prompt
    assert "FAKE LINE" in prompt
