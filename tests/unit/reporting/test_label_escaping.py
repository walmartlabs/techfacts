# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Vendor text never becomes markup in the HTML outputs.

A buyer renders labels from artifacts and BOMs a vendor wrote. Each string
in the gold-standard template and its seven BOMs gets an HTML payload
appended; the label, the executive dashboard and the summary card must
show it as text.
"""

import contextlib
import io
import json
import re
import shutil
from pathlib import Path

import pytest

from techfacts.cli.workflows.generate import generate_artifact
from techfacts.exporters.summary_card import SummaryCardGenerator
from techfacts.reporting.bom_breakdown import load_bom_documents
from techfacts.reporting.label_generator import (
    generate_executive_dashboard,
    generate_html_label,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]

PAYLOAD = " <script>zq()</script><img src=x onerror=zq()>"
# Raw forms, matched case-blind: the label title-cases some vendor keys.
_RAW = re.compile(r"<script>zq\(\)|<img src=x onerror=zq\(\)>", re.IGNORECASE)
_ESCAPED = "&lt;script&gt;zq()&lt;/script&gt;"

# Keys whose values steer parsing (BOM type detection, enums, references).
# Poisoning them would only make the parsers skip the data.
_BOM_STRUCTURE = {
    "type", "bomFormat", "specVersion", "assetType", "primitive", "state", "severity",
    "$schema", "bom-ref", "ref", "dependsOn", "serialNumber", "timestamp", "mode",
    "cryptoFunctions", "executionEnvironment", "implementationPlatform", "format",
    "response", "justification", "method", "source", "version", "category",
    "csaf_version", "product_id", "product_ids", "known_affected", "known_not_affected",
    "fixed", "under_investigation",
}  # fmt: skip
_TEMPLATE_STRUCTURE = {"bom_references", "assurance_level"}

_BASELINES = (
    "TF_CORE_V1",
    "TF_CRYPTO_ASSURANCE_V1",
    "TF_VEX_VALIDATION_V1",
    "TF_NETWORK_INTENT_V1",
    "TF_NETWORK_INFRASTRUCTURE_V1",
    "TF_IEC62443_SL_V1",
    "TF_IDENTITY_ACCESS_V1",
    "TF_LIFECYCLE_V1",
)


def _poison(node, structure: set[str]):
    if isinstance(node, dict):
        return {k: v if k in structure else _poison(v, structure) for k, v in node.items()}
    if isinstance(node, list):
        return [_poison(v, structure) for v in node]
    if isinstance(node, str):
        return node + PAYLOAD
    return node


def _raw_payloads(html: str) -> list[str]:
    """Each raw payload with the markup before it, to find the code that wrote it."""
    return [
        re.sub(r"\s+", " ", html[max(0, m.start() - 120) : m.start()]) for m in _RAW.finditer(html)
    ]


@pytest.fixture(scope="module")
def hostile(tmp_path_factory):
    """Artifact, results and BOM documents built from poisoned vendor input."""
    work = tmp_path_factory.mktemp("hostile")
    bom_paths = []
    for bom in sorted((_REPO_ROOT / "examples" / "bom").glob("acme-edgeguard-x9-*.json")):
        target = work / bom.name
        target.write_text(json.dumps(_poison(json.loads(bom.read_text()), _BOM_STRUCTURE)))
        bom_paths.append(str(target))

    template_path = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"
    template = _poison(json.loads(template_path.read_text()), _TEMPLATE_STRUCTURE)
    template["security_profiles"]["lifecycle"].pop("bom_references", None)

    with contextlib.redirect_stdout(io.StringIO()):
        artifact, results = generate_artifact(
            vendor_template=template,
            bom_files=tuple(bom_paths),
            sbom=None,
            vex=None,
            baselines=_BASELINES,
            interactive=False,
            sbom_summary=False,
        )
    documents = load_bom_documents(bom_paths)
    yield artifact, results, documents, work
    shutil.rmtree(work, ignore_errors=True)


def test_every_bom_reaches_the_label(hostile):
    """Guard for the tests below: poisoning must not stop a BOM from loading."""
    _, _, documents, _ = hostile

    assert sorted(documents) == ["cbom", "hbom", "mbom", "obom", "saasbom", "sbom", "vex"]


def test_full_label(hostile):
    artifact, results, documents, work = hostile

    html = generate_html_label(
        artifact, results, str(work / "label.html"), bom_documents=documents
    ).read_text(encoding="utf-8")

    assert _ESCAPED in html
    assert _raw_payloads(html) == []


def test_executive_dashboard(hostile):
    artifact, results, _, work = hostile

    html = generate_executive_dashboard(artifact, results, str(work / "exec.html")).read_text(
        encoding="utf-8"
    )

    assert _ESCAPED in html
    assert _raw_payloads(html) == []


@pytest.mark.parametrize("which", ["label", "dashboard"])
def test_label_forbids_scripts(hostile, which):
    """A CSP blocks script if a vendor value ever slips past _esc.

    tf-wizard opens the label from a blob URL with the wizard's origin, so a
    script in the label could call the wizard's API.
    """
    artifact, results, documents, work = hostile
    if which == "label":
        path = generate_html_label(artifact, results, str(work / "csp.html"))
    else:
        path = generate_executive_dashboard(artifact, results, str(work / "csp-exec.html"))
    head = path.read_text(encoding="utf-8").split("</head>", 1)[0]

    assert (
        '<meta http-equiv="Content-Security-Policy" '
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">"
    ) in head


def test_summary_card(hostile):
    artifact, _, _, work = hostile
    artifact_path = work / "artifact.json"
    artifact_path.write_text(
        json.dumps(artifact.model_dump(mode="json", by_alias=True, exclude_none=True)),
        encoding="utf-8",
    )

    html = SummaryCardGenerator(artifact_path).generate_html_card()

    assert _ESCAPED in html
    assert _raw_payloads(html) == []
