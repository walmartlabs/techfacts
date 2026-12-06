# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Links that open a new tab give the opened page no handle on the label.

A page opened with target="_blank" and no rel="noopener" gets
window.opener and can send the label's tab to another address (reverse
tabnabbing). Vendors choose most of the URLs a label links to.
"""

import json
import shutil
from html.parser import HTMLParser
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate

_EXAMPLES = Path(__file__).resolve().parents[3] / "examples"
_CONTACT_URL = "https://example.com/security/report"


class _AnchorCollector(HTMLParser):
    """Collects the attributes of every <a> element."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[dict[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self.anchors.append({name: value or "" for name, value in attrs})


def _anchors(html: str) -> list[dict[str, str]]:
    collector = _AnchorCollector()
    collector.feed(html)
    collector.close()
    return collector.anchors


def _generate_label(work: Path, security_contact: str) -> str:
    template = json.loads(
        (_EXAMPLES / "templates" / "gold-standard-full-coverage.json").read_text(encoding="utf-8")
    )
    profiles = template["security_profiles"]
    profiles["compliance"]["security_contact"] = security_contact
    boms = work / "bom"
    boms.mkdir()
    for kind, reference in profiles["lifecycle"]["bom_references"].items():
        name = Path(reference["path"]).name
        shutil.copyfile(_EXAMPLES / "bom" / name, boms / name)
        profiles["lifecycle"]["bom_references"][kind] = {"path": f"bom/{name}"}
    (work / "template.json").write_text(json.dumps(template), encoding="utf-8")

    result = CliRunner().invoke(
        generate,
        [
            "--input",
            str(work / "template.json"),
            "--all-baselines",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(work / "artifact.json"),
            "--export-label",
            str(work / "label.html"),
        ],
    )
    assert result.exit_code == 0, result.output
    return (work / "label.html").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def label_html(tmp_path_factory: pytest.TempPathFactory) -> str:
    """The full-coverage example label, with a web page as the security contact."""
    return _generate_label(tmp_path_factory.mktemp("label"), _CONTACT_URL)


def test_a_web_security_contact_opens_without_the_opener(label_html: str) -> None:
    contact = [a for a in _anchors(label_html) if a.get("href") == _CONTACT_URL]

    assert len(contact) == 1
    assert contact[0].get("target") == "_blank"
    assert set(contact[0].get("rel", "").split()) >= {"noopener", "noreferrer"}


def test_an_email_security_contact_stays_a_plain_mailto_link(tmp_path: Path) -> None:
    html = _generate_label(tmp_path, "psirt@example.com")

    contact = [a for a in _anchors(html) if a.get("href") == "mailto:psirt@example.com"]

    assert len(contact) == 1
    assert "target" not in contact[0]


def test_every_link_that_opens_a_new_tab_drops_the_opener(label_html: str) -> None:
    new_tab = [a for a in _anchors(label_html) if a.get("target", "").lower() == "_blank"]

    # The full-coverage example links to advisories, policies, NVD and the IEC 62443 series
    assert len(new_tab) >= 5
    hrefs = {a["href"] for a in new_tab}
    assert any("isa-iec-62443-series" in href for href in hrefs)
    for anchor in new_tab:
        assert set(anchor.get("rel", "").split()) >= {"noopener", "noreferrer"}, anchor
