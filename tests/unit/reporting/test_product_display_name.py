# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Tests for the product name shown on the HTML label.

Meta.source_image is optional. An artifact without it used to crash the name
lookup with a TypeError when the product identity was the placeholder or the
component described an OS or base image.
"""

from techfacts.models.artifact import (
    AssuranceLevel,
    Component,
    ComponentType,
    Meta,
    ProductIdentity,
    SecurityProfiles,
    TechFactsArtifact,
    VendorGovernance,
)
from techfacts.reporting.label_generator import _get_product_display_name
from techfacts.version import SCHEMA_URL


def _artifact(
    *, vendor: str, product: str, source_image: str | None, description: str | None
) -> tuple[TechFactsArtifact, Component]:
    component = Component(
        type=ComponentType.OPERATING_SYSTEM,
        name="Test Device",
        description=description,
        inheritance=["TF_CORE_V1"],
        security_profiles=SecurityProfiles(),
    )
    artifact = TechFactsArtifact(
        schema_=SCHEMA_URL,
        meta=Meta(
            assurance_level=AssuranceLevel.SELF_ATTESTED,
            baseline_standards=["TF_CORE_V1"],
            source_image=source_image,
        ),
        product_identity=ProductIdentity(vendor=vendor, product_name=product, version="1.0.0"),
        vendor_governance=VendorGovernance(sdlc_attestation=True),
        components=[component],
    )
    return artifact, component


def test_placeholder_identity_without_source_image_returns_placeholder_name():
    artifact, component = _artifact(
        vendor="Example Vendor", product="Example Product", source_image=None, description=None
    )
    assert _get_product_display_name(artifact, component) == "Example Vendor Example Product"


def test_os_description_without_source_image_does_not_crash():
    artifact, component = _artifact(
        vendor="Example Vendor",
        product="Example Product",
        source_image=None,
        description="Base image for the gateway",
    )
    assert _get_product_display_name(artifact, component) == "Example Vendor Example Product"


def test_placeholder_identity_uses_source_image_with_tag():
    artifact, component = _artifact(
        vendor="Example Vendor",
        product="Example Product",
        source_image="registry.example/library/node:20-alpine",
        description=None,
    )
    assert _get_product_display_name(artifact, component) == "Node 20-alpine"


def test_real_identity_wins_over_source_image():
    artifact, component = _artifact(
        vendor="Acme", product="Edge", source_image="node:20", description=None
    )
    assert _get_product_display_name(artifact, component) == "Acme Edge v1.0.0"
