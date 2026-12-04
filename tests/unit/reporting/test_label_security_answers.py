# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The artifact keeps the vendor's security answers and the label reports them.

The label used to read names the SecurityProfile model lacks, so a vendor who
declared default credentials got a label that said "No default credentials",
and every label said "TLS not enforced".
"""

import contextlib
import copy
import io
import json
from pathlib import Path

import pytest

from techfacts.cli.commands.generate_cmd import extract_bom_paths_from_template
from techfacts.cli.workflows.generate import generate_artifact
from techfacts.reporting.decision_gate import extract_decision_gate
from techfacts.reporting.label_generator import generate_html_label

_REPO_ROOT = Path(__file__).resolve().parents[3]
_GOLD = _REPO_ROOT / "examples" / "templates" / "gold-standard-full-coverage.json"
_TEMPLATE = json.loads(_GOLD.read_text())

_NO_CREDENTIALS = '<span class="value risk-ok">No default credentials</span>'
_CREDENTIALS = '<span class="value risk-high">Default credentials present, see disclosure</span>'
_CREDENTIALS_UNKNOWN = (
    '<span class="value risk-unknown">Default credential status not declared</span>'
)
_CRITICAL_WARNING = "Default credentials present - MUST be changed before deployment"
_ABSENT = object()

# Symbols the label puts before each security answer
_KEY_LOCK = "\N{CLOSED LOCK WITH KEY}"
_LOCK = "\N{LOCK}"
_CHECK = "\N{CHECK MARK}"
_WARNING = "\N{WARNING SIGN}"


def _generate(tmp_path, **security):
    """Artifact security profile, decision gate and label for the gold template.

    Each keyword replaces that security answer; ``_ABSENT`` removes it.
    """
    template = copy.deepcopy(_TEMPLATE)
    section = template["security_profiles"]["security"]
    section["default_credentials_details"] = "See the hardening guide."
    for key, value in security.items():
        if value is _ABSENT:
            section.pop(key, None)
        else:
            section[key] = value
    refs = extract_bom_paths_from_template(template, str(_GOLD))
    with contextlib.redirect_stdout(io.StringIO()):
        artifact, results = generate_artifact(
            vendor_template=template,
            bom_files=tuple(refs["bom_files"]),
            sbom=refs["sbom"],
            vex=refs["vex"],
            baselines=("TF_IDENTITY_ACCESS_V1",),
            interactive=False,
            sbom_summary=False,
        )
        label = generate_html_label(artifact, results, str(tmp_path / "label.html"))
    component = artifact.components[0]
    gate = extract_decision_gate(artifact, component)
    return component.security_profiles.security, gate, label.read_text()


class TestDefaultCredentials:
    def test_declared_default_credentials_reach_the_artifact_and_the_label(self, tmp_path):
        security, gate, html = _generate(tmp_path, default_credentials_present=True)

        assert security.default_credentials_exist is True
        assert gate["default_credentials"] is True
        assert _CREDENTIALS in html
        assert _CRITICAL_WARNING in html
        assert _NO_CREDENTIALS not in html

    def test_no_default_credentials(self, tmp_path):
        security, gate, html = _generate(tmp_path, default_credentials_present=False)

        assert security.default_credentials_exist is False
        assert gate["default_credentials"] is False
        assert _NO_CREDENTIALS in html
        assert _CRITICAL_WARNING not in html

    @pytest.mark.parametrize("answer", [_ABSENT, "TBD"], ids=["absent", "unclear"])
    def test_an_undeclared_status_is_not_reported_as_safe(self, tmp_path, answer):
        security, gate, html = _generate(tmp_path, default_credentials_present=answer)

        assert security.default_credentials_exist is None
        assert gate["default_credentials"] is None
        assert _CREDENTIALS_UNKNOWN in html
        assert _NO_CREDENTIALS not in html


class TestTransportEncryption:
    def test_enforced_tls_reaches_the_artifact_and_the_label(self, tmp_path):
        security, gate, html = _generate(tmp_path)

        assert security.tls_enforced is True
        assert security.tls_versions == ["TLSv1.2", "TLSv1.3"]
        assert gate["encrypted_in_transit"] is True
        assert "TLS enforced" in html
        assert "TLS not enforced" not in html
        assert (
            f'{_KEY_LOCK} TLS in Transit:</span> <span class="status-pass">{_CHECK} Enforced</span>'
            in html
        )

    def test_tls_not_enforced(self, tmp_path):
        security, gate, html = _generate(tmp_path, tls_enforced=False)

        assert security.tls_enforced is False
        assert gate["encrypted_in_transit"] is False
        assert "TLS not enforced" in html

    def test_an_undeclared_tls_answer_is_not_reported_as_not_enforced(self, tmp_path):
        security, gate, html = _generate(tmp_path, tls_enforced=_ABSENT)

        assert security.tls_enforced is None
        assert gate["encrypted_in_transit"] is None
        assert "TLS enforcement not declared" in html
        assert "TLS not enforced" not in html


def _capability(encryption_type, enabled):
    return {"encryption_type": encryption_type, "enabled_by_default": enabled}


class TestEncryptionAtRest:
    def test_at_rest_encryption_on_by_default(self, tmp_path):
        _, gate, html = _generate(tmp_path, encryption_capabilities=[_capability("at_rest", True)])

        assert gate["encrypted_at_rest"] is True
        assert "data at rest encrypted" in html
        assert (
            f'{_LOCK} Encryption at Rest:</span> <span class="status-pass">{_CHECK} Enabled</span>'
            in html
        )

    def test_at_rest_encryption_off_by_default(self, tmp_path):
        _, gate, html = _generate(tmp_path, encryption_capabilities=[_capability("at_rest", False)])

        assert gate["encrypted_at_rest"] is False
        assert "data at rest encrypted" not in html
        assert "at-rest encryption off by default" in html
        assert (
            f"{_LOCK} Encryption at Rest:</span> "
            f'<span class="status-warning">{_WARNING} Off by default</span>' in html
        )

    def test_transport_encryption_alone_is_not_at_rest_encryption(self, tmp_path):
        _, gate, html = _generate(
            tmp_path, encryption_capabilities=[_capability("in_transit", True)]
        )

        assert gate["encrypted_at_rest"] is False
        assert "data at rest encrypted" not in html
        assert "Encryption at Rest:" not in html


def test_authentication_and_session_answers_reach_the_artifact(tmp_path):
    security, _, html = _generate(
        tmp_path, authentication_required=True, session_timeout_minutes=15
    )

    assert security.authentication_required is True
    assert security.session_timeout_minutes == 15
    assert (
        f'{_KEY_LOCK} Authentication:</span> <span class="status-pass">{_CHECK} Required</span>'
        in html
    )
