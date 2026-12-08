# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The wizard's bundle holds a template, its BOMs and commands that run as written.

downloadBundle() zips the files buildBundle() returns: template.md,
commands.txt and the uploaded BOMs. These tests build the bundle in Node,
extract the ZIP and run each tf-* command in commands.txt, active or
commented out, against the CLI.
"""

import json
import os
import re
import shlex
import shutil
import subprocess
import tomllib
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate
from techfacts.cli.md_parser import parse_markdown_string
from techfacts.cli.verify import main as verify_main

_REPO_ROOT = Path(__file__).resolve().parents[3]
_WIZARD_HTML = _REPO_ROOT / "docs" / "wizard" / "index.html"
_BOM_DIR = _REPO_ROOT / "examples" / "bom"
_NODE = shutil.which("node")

pytestmark = pytest.mark.skipif(_NODE is None, reason="Node.js is not installed")

_BOMS = {
    "SBOM": "acme-edgeguard-x9-sbom.json",
    "CBOM": "acme-edgeguard-x9-cbom.json",
    "VEX": "acme-edgeguard-x9-vex.json",
    "HBOM": "acme-edgeguard-x9-hbom.json",
    "MBOM": "acme-edgeguard-x9-mbom.json",
    "SaaSBOM": "acme-edgeguard-x9-saasbom.json",
    "OBOM": "acme-edgeguard-x9-obom.json",
}

_ANSWERS = {
    "Product Identity": {
        "Vendor": "Acme Industrial Systems",
        "Product Name": "EdgeGuard X9",
        "Version": "5.4.2",
    },
    "Governance": {"SDLC Attestation": "Yes"},
    "Security": {"Default Credentials": "No", "MFA Supported": "Yes"},
    "Lifecycle": {"EOL Date": "2031-12-31"},
}

# The click commands behind the console scripts that commands.txt names
_CLI = {"tf-generate": generate, "tf-verify": verify_main}

_VARIABLES = ("_BOM_TYPE_ORDER", "UNFILLED_WORDS")

_FUNCTIONS = (
    "toSlug",
    "fieldDomId",
    "getFieldValue",
    "getFieldValueByIdx",
    "isUnfilledValue",
    "isBlankAnswer",
    "freshExtras",
    "collectDisclosures",
    "generateMarkdown",
    "generateCommandsTxt",
    "buildBundle",
    "updateLifecycleBomField",
)

_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const [code, input] = process.argv.slice(2).map((path) => fs.readFileSync(path, "utf8"));
const context = vm.createContext({ INPUT: input, TextEncoder: TextEncoder });
vm.runInContext('"use strict";\n' + code + `
var document = { getElementById: function () { return null; } };
var given = JSON.parse(INPUT);
var state = { sections: SECTION_DATA, values: {}, tableData: {}, disclosures: {}, bomFiles: {} };
Object.keys(given.values).forEach(function (heading) {
    var idx = SECTION_DATA.findIndex(function (s) { return s.heading === heading; });
    if (idx < 0) throw new Error("no section " + heading);
    state.values[idx] = given.values[heading];
});
Object.keys(given.bomFiles).forEach(function (type) {
    // what an upload does
    state.bomFiles[type] = given.bomFiles[type];
    updateLifecycleBomField(type, given.bomFiles[type].name);
});
var bundle = buildBundle();
var RESULT = JSON.stringify({
    name: bundle.name,
    files: bundle.files,
    zip: Array.from(MiniZip.create(bundle.files))
});`, context);
process.stdout.write(context.RESULT);
"""


def _function(html: str, name: str) -> str:
    match = re.search(rf"^function {name}\(.*?^}}\n", html, re.MULTILINE | re.DOTALL)
    assert match, f"function {name} not found in {_WIZARD_HTML.name}"
    return match.group(0)


def _wizard_code() -> str:
    html = _WIZARD_HTML.read_text(encoding="utf-8")
    parts = [
        html[
            html.index("// === SECTION_DATA_START ===") : html.index("// === SECTION_DATA_END ===")
        ],
        *(re.search(rf"^var {name} = .*$", html, re.MULTILINE).group(0) for name in _VARIABLES),
        html[
            html.index("var MiniZip = (function () {") : html.index(
                "// ==============================\n// Bundle Export"
            )
        ],
        *(_function(html, name) for name in _FUNCTIONS),
    ]
    return "\n".join(parts)


def _bundle(tmp_path: Path, boms: dict[str, str] | None = None, stale: tuple[str, ...] = ()):
    """Build the bundle; return its file name, its files by name, and the extracted folder.

    ``stale`` names BOM types that keep their file name but lost their content,
    as after a page reload.
    """
    bom_files = {
        bom_type: {"name": name}
        if bom_type in stale
        else {"name": name, "content": (_BOM_DIR / name).read_text(encoding="utf-8")}
        for bom_type, name in (boms or {}).items()
    }
    given = {"values": _ANSWERS, "bomFiles": bom_files}
    files = {"wizard.js": _wizard_code(), "input.json": json.dumps(given), "harness.js": _HARNESS}
    for name, text in files.items():
        (tmp_path / name).write_text(text, encoding="utf-8")
    done = subprocess.run(
        [_NODE, *(str(tmp_path / name) for name in ("harness.js", "wizard.js", "input.json"))],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)

    archive = tmp_path / result["name"]
    archive.write_bytes(bytes(result["zip"]))
    work = tmp_path / "work"
    with zipfile.ZipFile(archive) as bundle:
        bundle.extractall(work)
    return result["name"], {f["name"]: f["content"] for f in result["files"]}, work


def _tf_commands(text: str) -> list[str]:
    """Every tf-* command in commands.txt, active or commented out, continuation lines joined."""
    found: list[str] = []
    pending: str | None = None
    for raw in text.splitlines():
        if pending is None:
            start = re.match(r"^(?:# )?(tf-[a-z-]+\b.*)$", raw)
            if not start:
                continue
            line = start.group(1)
        else:
            line = re.sub(r"^# ?", "", raw)
        if line.endswith("\\"):
            pending = (pending or "") + line[:-1] + " "
        else:
            found.append((pending or "") + line)
            pending = None
    return found


@pytest.mark.parametrize("boms", [_BOMS, {}], ids=["boms", "no-boms"])
def test_no_step_activates_a_virtual_environment(tmp_path, boms):
    """The bundle holds no virtual environment, and the vendor's may have any name."""
    _, files, _ = _bundle(tmp_path, boms)

    assert not re.search(r"venv-techfacts|bin/activate|^source ", files["commands.txt"], re.M)


@pytest.mark.parametrize("boms", [_BOMS, {}], ids=["boms", "no-boms"])
def test_the_signing_step_signs(tmp_path, boms):
    _, files, _ = _bundle(tmp_path, boms)
    commands = files["commands.txt"]

    signing = _tf_commands(commands[commands.index("# 5. Sign") :])[0]

    assert signing.startswith("tf-generate ")
    assert "--no-sign" not in signing


def test_the_template_names_each_uploaded_bom_once(tmp_path):
    _, files, work = _bundle(tmp_path, _BOMS)
    template = files["template.md"]

    references = parse_markdown_string(template)["security_profiles"]["lifecycle"]
    for bom_type, name in _BOMS.items():
        assert len(re.findall(rf"^- \*\*{bom_type}:\*\* ", template, re.M)) == 1, bom_type
        assert f"- **{bom_type}:** boms/{name}\n" in template
        assert references["bom_references"][bom_type.lower()]["path"] == f"boms/{name}"
        assert (work / "boms" / name).read_bytes() == (_BOM_DIR / name).read_bytes()


def test_every_command_runs_in_the_extracted_bundle(tmp_path, monkeypatch):
    bundle_name, files, work = _bundle(tmp_path, _BOMS)
    commands = files["commands.txt"]
    folder = bundle_name.removesuffix(".zip")
    assert f"unzip {bundle_name} -d {folder}\ncd {folder}\n" in commands

    home = tmp_path / "home"
    home.mkdir()
    for variable in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(variable, str(home))
    monkeypatch.chdir(work)
    scripts = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    tf_commands = _tf_commands(commands)

    assert [command.split()[0] for command in tf_commands] == [
        "tf-generate",  # step 2, the install check
        "tf-generate",  # step 3, unsigned
        "tf-generate",  # step 5, signed
        "tf-verify",
    ]
    for command in tf_commands:
        argv = shlex.split(os.path.expandvars(command))
        assert argv[0] in scripts["project"]["scripts"], command
        result = CliRunner().invoke(_CLI[argv[0]], argv[1:])
        assert result.exit_code == 0, f"{command}\n{result.output}"
    assert (work / "artifact.json").is_file()
    assert (work / "artifact.html").is_file()


def test_the_commands_name_the_boms_the_zip_leaves_out(tmp_path):
    """After a page reload the wizard keeps BOM file names but not their content."""
    _, files, work = _bundle(tmp_path, _BOMS, stale=("VEX",))

    assert "#   boms/acme-edgeguard-x9-vex.json\n" in files["commands.txt"]
    assert "- **VEX:** boms/acme-edgeguard-x9-vex.json\n" in files["template.md"]
    assert not (work / "boms" / "acme-edgeguard-x9-vex.json").exists()
    assert (work / "boms" / "acme-edgeguard-x9-sbom.json").is_file()


def test_without_boms_the_commands_say_where_to_add_them(tmp_path):
    _, files, _ = _bundle(tmp_path)

    assert "Under ## Lifecycle in template.md" in files["commands.txt"]
    lifecycle = files["template.md"].split("## Lifecycle\n", 1)[1].split("\n## ", 1)[0]
    assert "- **SBOM:** \n" in lifecycle


def test_the_commands_file_ends_with_a_newline(tmp_path):
    _, files, _ = _bundle(tmp_path)

    assert files["commands.txt"].endswith("\n")
