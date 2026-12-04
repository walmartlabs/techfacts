# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""A failed control the vendor discloses stays in the artifact as a deviation.

Deviations list every control that did not pass; a control with no
deviation reads as passed. A disclosure explains a failure, so the
artifact keeps the deviation with the vendor's reason and mitigation,
and the failure counts against the compliance percentage.
"""

import json
from pathlib import Path

from click.testing import CliRunner

from techfacts.cli.commands.generate_cmd import generate

SBOM = Path(__file__).resolve().parents[2] / "examples" / "bom" / "siemens-s7-1500-sbom.json"
REASON = "The operator console has no idle timeout"
MITIGATION = "Console sits in a locked control room"


def _template(disclosures: list[dict]) -> dict:
    return {
        "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
        "vendor_governance": {"sdlc_attestation": True},
        "security_profiles": {
            # No session_timeout_minutes, so TF-IAM-004 fails
            "security": {"default_credentials_present": False, "mfa_supported": False},
        },
        "disclosures": disclosures,
    }


def _generate(tmp_path, template: dict) -> dict:
    source = tmp_path / "template.json"
    source.write_text(json.dumps(template), encoding="utf-8")
    out = tmp_path / "artifact.json"
    result = CliRunner().invoke(
        generate,
        [
            "--input",
            str(source),
            "--sbom",
            str(SBOM),
            "--baseline",
            "TF_IDENTITY_ACCESS_V1",
            "--no-interactive",
            "--no-sign",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    return json.loads(out.read_text(encoding="utf-8"))


def _deviation(artifact: dict, control: str) -> dict | None:
    return next(
        (d for c in artifact["components"] for d in c["deviations"] if d["id"].endswith(control)),
        None,
    )


def test_disclosed_failure_keeps_its_deviation_with_the_vendor_text(tmp_path):
    disclosure = {"field": "session_timeout_minutes", "reason": REASON, "mitigation": MITIGATION}

    artifact = _generate(tmp_path, _template([disclosure]))

    deviation = _deviation(artifact, "TF-IAM-004")
    assert deviation is not None
    assert deviation["status"] == "NON_COMPLIANT"
    assert deviation["justification"] == f"Vendor disclosure: {REASON}"
    assert deviation["mitigation"] == MITIGATION
    # The vendor explained the failure; nobody rated its risk
    assert deviation["risk_level"] == "UNASSESSED"


def test_disclosure_does_not_raise_the_compliance_percentage(tmp_path):
    disclosure = {"field": "session_timeout_minutes", "reason": REASON, "mitigation": MITIGATION}

    undisclosed = _generate(tmp_path, _template([]))
    disclosed = _generate(tmp_path, _template([disclosure]))

    def percentage(artifact: dict) -> float:
        return artifact["components"][0]["baseline_compliance"]["TF_IDENTITY_ACCESS_V1"]

    # 2 of 6 controls pass (TF-IAM-001 and TF-IAM-002), with or without the disclosure
    assert percentage(undisclosed) == 33.3
    assert percentage(disclosed) == 33.3
