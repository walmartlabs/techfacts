# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Regression test for generate_artifact(), extracted from generate_cmd.py's
main() so the wizard's /api/generate handler can reuse the same pipeline
the CLI uses.
"""

from pathlib import Path

_SBOM_FIXTURE = (
    Path(__file__).resolve().parents[3] / "examples" / "bom" / "moxa-thingspro-gateway-sbom.json"
)


def test_generate_artifact_returns_usable_artifact_and_results():
    from techfacts.cli.workflows.generate import generate_artifact

    vendor_template = {
        "product_identity": {
            "vendor": "TestCo",
            "product_name": "Widget",
            "version": "1.0.0",
        },
        "vendor_governance": {
            "certifications": [],
            "sdlc_attestation": True,
        },
    }

    artifact, baseline_results = generate_artifact(
        vendor_template=vendor_template,
        bom_files=(),
        sbom=str(_SBOM_FIXTURE),
        vex=None,
        baselines=("tf_core_v1",),
        interactive=False,
        sbom_summary=False,
    )

    assert artifact.product_identity.vendor == "TestCo"
    assert artifact.product_identity.product_name == "Widget"
    assert artifact.components, "artifact must contain at least one component"
    assert "TF_CORE_V1" in baseline_results
    assert baseline_results["TF_CORE_V1"]["result"].total_controls > 0


def test_generate_artifact_baseline_ids_are_uppercased():
    from techfacts.cli.workflows.generate import generate_artifact

    vendor_template = {
        "product_identity": {
            "vendor": "TestCo",
            "product_name": "Widget",
            "version": "1.0.0",
        },
        "vendor_governance": {
            "certifications": [],
            "sdlc_attestation": True,
        },
    }

    _artifact, baseline_results = generate_artifact(
        vendor_template=vendor_template,
        bom_files=(),
        sbom=str(_SBOM_FIXTURE),
        vex=None,
        baselines=("tf_core_v1",),
        interactive=False,
        sbom_summary=False,
    )

    assert set(baseline_results.keys()) == {"TF_CORE_V1"}


def test_generate_artifact_handles_missing_vendor_template():
    """generate_artifact(vendor_template=None, ...) must not crash. The CLI
    passes None when --input is omitted; Step 4b's disclosures lookup must
    treat that as "no disclosures" rather than calling .get() on None."""
    from techfacts.cli.workflows.generate import generate_artifact

    artifact, baseline_results = generate_artifact(
        vendor_template=None,
        bom_files=(),
        sbom=str(_SBOM_FIXTURE),
        vex=None,
        baselines=("tf_core_v1",),
        interactive=False,
        sbom_summary=False,
    )

    assert artifact.product_identity is not None
    assert "TF_CORE_V1" in baseline_results


def test_generate_artifact_loads_boms_once_across_baselines(monkeypatch):
    """Validating against multiple baselines must load BOMs exactly once
    and reuse the same SystemInventory, not re-parse per baseline."""
    from techfacts.cli.workflows import BOMLoader
    from techfacts.cli.workflows.generate import generate_artifact

    call_count = {"n": 0}
    original_load_boms = BOMLoader.load_boms

    def counting_load_boms(self, *args, **kwargs):
        call_count["n"] += 1
        return original_load_boms(self, *args, **kwargs)

    monkeypatch.setattr(BOMLoader, "load_boms", counting_load_boms)

    vendor_template = {
        "product_identity": {
            "vendor": "TestCo",
            "product_name": "Widget",
            "version": "1.0.0",
        },
        "vendor_governance": {
            "certifications": [],
            "sdlc_attestation": True,
        },
    }

    _artifact, baseline_results = generate_artifact(
        vendor_template=vendor_template,
        bom_files=(),
        sbom=str(_SBOM_FIXTURE),
        vex=None,
        baselines=("tf_core_v1", "tf_crypto_assurance_v1"),
        interactive=False,
        sbom_summary=False,
    )

    assert set(baseline_results.keys()) == {"TF_CORE_V1", "TF_CRYPTO_ASSURANCE_V1"}
    assert call_count["n"] == 1, (
        f"expected BOMs to load exactly once across 2 baselines, got {call_count['n']}"
    )


def test_generate_artifact_output_is_deterministic_for_same_input():
    """Calling generate_artifact() twice with identical input produces
    identical model_dump_json() output (modulo the UUID/timestamp fields
    Meta always regenerates), proving the extraction didn't change what
    the function computes, only where it lives."""
    from techfacts.cli.workflows.generate import generate_artifact

    vendor_template = {
        "product_identity": {
            "vendor": "TestCo",
            "product_name": "Widget",
            "version": "1.0.0",
        },
        "vendor_governance": {
            "certifications": [],
            "sdlc_attestation": True,
        },
    }
    baselines = ("tf_core_v1",)

    artifact_a, _ = generate_artifact(
        vendor_template=vendor_template,
        bom_files=(),
        sbom=str(_SBOM_FIXTURE),
        vex=None,
        baselines=baselines,
        interactive=False,
        sbom_summary=False,
    )
    artifact_b, _ = generate_artifact(
        vendor_template=vendor_template,
        bom_files=(),
        sbom=str(_SBOM_FIXTURE),
        vex=None,
        baselines=baselines,
        interactive=False,
        sbom_summary=False,
    )

    dump_a = artifact_a.model_dump(by_alias=True, exclude_none=True)
    dump_b = artifact_b.model_dump(by_alias=True, exclude_none=True)
    # meta.generated_at and meta.report_uuid are always fresh per call; strip
    # them before comparing, everything else must match exactly.
    for dump in (dump_a, dump_b):
        dump["meta"].pop("generated_at", None)
        dump["meta"].pop("report_uuid", None)

    assert dump_a == dump_b
