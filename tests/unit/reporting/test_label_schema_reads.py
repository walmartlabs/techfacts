# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Label sections show the answers the artifact carries, under the schema's names.

The tests build real artifact models: a mock answers any attribute name, so it
cannot catch a read of a name the artifact lacks.
"""

from techfacts.models.artifact import (
    CloudProfile,
    CloudService,
    Component,
    ComponentType,
    DHCPOptions,
    IPAssignmentMethod,
    LifecycleProfile,
    NetworkInfrastructure,
    ObservabilityProfile,
    OperationalContext,
    QoSRequirements,
    SecurityProfiles,
    Supplier,
)
from techfacts.reporting.label_generator import (
    _build_cloud_service_section,
    _build_infrastructure_requirements_section,
    _build_observability_section,
    _build_supply_chain_section,
)


def _supplier(**fields):
    return Supplier(
        name="Siemens AG Amberg", part_number="6ES7-516", component_name="CPU module", **fields
    )


def _component_with_infrastructure(**fields):
    return Component(
        name="PLC firmware",
        type=ComponentType.FIRMWARE,
        inheritance=["TF_CORE_V1"],
        security_profiles=SecurityProfiles(
            network_infrastructure=NetworkInfrastructure(
                ip_assignment_method=IPAssignmentMethod.DHCP, **fields
            )
        ),
    )


class TestSupplyChain:
    def test_location_the_vendor_declared(self):
        html = _build_supply_chain_section(
            LifecycleProfile(suppliers=[_supplier(location="Nuremberg, Germany")])
        )
        assert "Nuremberg, Germany" in html

    def test_location_not_guessed_from_the_name(self):
        """A supplier without a location gets no country from its name."""
        html = _build_supply_chain_section(LifecycleProfile(suppliers=[_supplier()]))

        assert "Not declared" in html
        assert "Germany" not in html

    def test_no_nis2_compliance_claim(self):
        """A supplier list does not make a product NIS2 Article 21 compliant."""
        html = _build_supply_chain_section(LifecycleProfile(suppliers=[_supplier()]))
        assert "Compliant" not in html


def test_operational_context_fields():
    observability = ObservabilityProfile(
        operational_context=OperationalContext(
            deployment_environment="production",
            deployment_region="us-east-1",
            backup_strategy="Nightly snapshots, 30-day retention",
        )
    )

    html = _build_observability_section(observability)

    assert "production" in html
    assert "us-east-1" in html
    assert "Nightly snapshots, 30-day retention" in html


def test_cloud_service_data_types():
    cloud = CloudProfile(
        cloud_services=[CloudService(name="Telemetry", provider="AWS", dataTypes=["metrics"])]
    )
    assert '<span class="data-type-badge">metrics</span>' in _build_cloud_service_section(cloud)


class TestInfrastructureRequirements:
    def test_qos_values(self):
        component = _component_with_infrastructure(
            qos_requirements=QoSRequirements(
                dscp_marking_required=46,
                jitter_tolerance_ms=10,
                latency_sensitive=True,
                bandwidth_guarantee_required="100Mbps",
            )
        )

        html = _build_infrastructure_requirements_section(component)

        assert "DSCP 46" in html
        assert "\N{LESS-THAN OR EQUAL TO}10 ms" in html
        assert "Latency Sensitive:</span> Yes" in html
        assert "100Mbps" in html

    def test_qos_defaults_render_no_qos_block(self):
        """latency_sensitive=False is the default, not a vendor answer."""
        component = _component_with_infrastructure(qos_requirements=QoSRequirements())
        assert "QoS & Traffic Prioritization" not in _build_infrastructure_requirements_section(
            component
        )

    def test_dhcp_boot_filename(self):
        component = _component_with_infrastructure(
            dhcp_options=DHCPOptions(option_67_bootfile_name="pxelinux.0")
        )
        assert "pxelinux.0" in _build_infrastructure_requirements_section(component)
