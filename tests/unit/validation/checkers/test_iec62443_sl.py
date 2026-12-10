# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for IEC 62443-4-2 Security Level Capability checkers.

Tests each checker at all SL levels (0-4) to verify progressive capability
evaluation and evidence generation. The checkers read the profiles as the
artifact stores them, so the test templates use the schema's field names.
"""

import json
from dataclasses import dataclass, field
from typing import Any

import pytest

from techfacts.baselines.registry import BaselineControl
from techfacts.validation.checkers.iec62443_sl import (
    IEC62443_SL_CHECKERS,
    FR1_CR1_1_HumanAuthChecker,
    FR1_CR1_2_DeviceIdentityChecker,
    FR2_CR2_1_AuthorizationChecker,
    FR3_CR3_1_CommunicationIntegrityChecker,
    FR3_CR3_2_SystemIntegrityChecker,
    FR4_CR4_1_ConfidentialityChecker,
    FR5_CR5_1_NetworkSegmentationChecker,
    FR6_CR6_1_AuditLogChecker,
    FR6_CR6_2_VulnManagementChecker,
    FR7_CR7_1_ResourceAvailabilityChecker,
)
from techfacts.validation.engine import CheckResult
from techfacts.validation.file_loaders import SystemInventory

# ---------------------------------------------------------------------------
# Test fixtures
# ---------------------------------------------------------------------------


@dataclass
class MockInventory:
    """Minimal mock of SystemInventory for checker tests."""

    sbom_ref: str | None = None
    sbom_format: str | None = None
    vex_ref: str | None = None
    vex_format: str | None = None
    cbom_ref: str | None = None
    sbom_summary: dict[str, Any] | None = None
    listening_ports: list[dict[str, Any]] = field(default_factory=list)
    exposed_ports: list[int] = field(default_factory=list)
    vendor_declarations: dict[str, Any] = field(default_factory=dict)
    declared_network_intent: dict[str, Any] = field(default_factory=dict)
    declared_hardening: dict[str, Any] = field(default_factory=dict)
    vex_statements: list[dict[str, Any]] = field(default_factory=list)
    profile_data: dict[str, Any] | None = None
    bom_types: list[str] = field(default_factory=list)

    # Reads vendor_declarations the same way the real inventory does
    declared_profile = SystemInventory.declared_profile


def _profiles(**profiles: Any) -> MockInventory:
    """An inventory whose template holds these security profiles."""
    return MockInventory(vendor_declarations={"security_profiles": profiles})


def _rule(**fields: Any) -> dict[str, Any]:
    """A network requirement with the fields the schema requires."""
    return {
        "direction": "inbound",
        "port_range": "443",
        "protocol": "tcp",
        "remote_endpoint": "10.0.0.0/8",
        "purpose": "HTTPS management interface",
        **fields,
    }


def _algorithm(name: str, primitive: str, level: int = 0) -> dict:
    """A CBOM algorithm component."""
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"alg-{name}",
        "name": name,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {"primitive": primitive, "nistQuantumSecurityLevel": level},
        },
    }


def _write_cbom(tmp_path, *components: dict) -> str:
    path = tmp_path / "cbom.json"
    path.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}),
        encoding="utf-8",
    )
    return str(path)


def _make_control(control_id: str) -> BaselineControl:
    """Create a minimal BaselineControl for testing."""
    return BaselineControl(
        control_id=control_id,
        category="IEC 62443 SL",
        title=f"Test control {control_id}",
        description="Test description",
        severity="high",
    )


# ---------------------------------------------------------------------------
# FR1 CR1.1: Human User Authentication
# ---------------------------------------------------------------------------

_PASSWORD = [{"method": "local_password"}]


class TestFR1_CR1_1_HumanAuthChecker:
    """Tests for Human User Identification and Authentication checker."""

    @pytest.fixture
    def checker(self):
        return FR1_CR1_1_HumanAuthChecker(_make_control("TF-SL-FR1-CR1.1"))

    def test_sl0_no_auth(self, checker):
        """SL 0 when no authentication info is present."""
        result = checker.check(_profiles(security={}))
        assert result.details["sl_achieved"] == 0
        assert result.details["fr"] == "FR1"
        assert result.details["cr"] == "CR1.1"
        assert result.status == CheckResult.FAIL

    def test_sl1_basic_auth(self, checker):
        """SL 1 when basic authentication methods exist."""
        result = checker.check(_profiles(security={"authentication_methods": _PASSWORD}))
        assert result.details["sl_achieved"] == 1
        assert result.status == CheckResult.PASS

    def test_sl2_no_default_passwords(self, checker):
        """SL 2 when default credentials are ruled out (template name for the answer)."""
        result = checker.check(
            _profiles(
                security={"authentication_methods": _PASSWORD, "default_credentials_present": "No"}
            )
        )
        assert result.details["sl_achieved"] == 2

    def test_sl3_mfa(self, checker):
        """SL 3 when multi-factor authentication is supported."""
        result = checker.check(
            _profiles(
                security={
                    "authentication_methods": _PASSWORD,
                    "default_credentials_present": False,
                    "mfa_supported": True,
                }
            )
        )
        assert result.details["sl_achieved"] == 3

    def test_mfa_answered_no_is_no_mfa(self, checker):
        """The text "No" used to count as MFA support."""
        result = checker.check(
            _profiles(
                security={
                    "authentication_methods": _PASSWORD,
                    "default_credentials_present": False,
                    "mfa_supported": "No",
                }
            )
        )
        assert result.details["sl_achieved"] == 2

    CERT_AND_MFA = {
        "authentication_methods": [{"method": "x509_certificate"}, {"method": "local_password"}],
        "default_credentials_present": False,
        "mfa_supported": True,
    }

    def test_sl4_cert_and_hw_key(self, checker):
        """SL 4 when certificate auth + a TPM in the physical profile."""
        result = checker.check(_profiles(security=self.CERT_AND_MFA, physical={"has_tpm": True}))
        assert result.details["sl_achieved"] == 4
        assert len(result.details["evidence"]) > 0

    def test_tpm_answered_under_security_is_not_stored(self, checker):
        """The schema keeps has_tpm in the physical profile; the artifact drops it here."""
        result = checker.check(_profiles(security={**self.CERT_AND_MFA, "has_tpm": True}))
        assert result.details["sl_achieved"] == 3
        assert result.details["data_examined"]["has_tpm"] is False

    def test_evidence_is_collected(self, checker):
        """Verify evidence strings are recorded at each level."""
        result = checker.check(
            _profiles(
                security={"authentication_methods": _PASSWORD, "default_credentials_present": False}
            )
        )
        assert any("Authentication present" in e for e in result.details["evidence"])
        assert any("default passwords" in e.lower() for e in result.details["evidence"])

    @pytest.mark.parametrize(
        "security",
        [
            {"authentication_methods": "certificate"},
            {"authentication": {"methods": ["certificate"]}},
        ],
        ids=["text-for-list", "key-the-schema-lacks"],
    )
    def test_answers_the_artifact_does_not_store_name_no_method(self, checker, security):
        """The artifact drops text for the method list with its profile, and the old nested keys."""
        result = checker.check(_profiles(security=security))
        assert result.details["sl_achieved"] == 0
        assert result.details["data_examined"]["auth_methods_count"] == 0
        assert result.details["data_examined"]["cert_auth"] is False


# ---------------------------------------------------------------------------
# FR1 CR1.2: Device Identity
# ---------------------------------------------------------------------------

_SIGNED_PRODUCT = {
    "product_identity": {"version": "2.1.0", "vendor": "Acme Corp"},
    "meta": {"signatures": [{"value": "base64-sig-data"}]},
}


class TestFR1_CR1_2_DeviceIdentityChecker:
    """Tests for Device Identity checker."""

    @pytest.fixture
    def checker(self):
        return FR1_CR1_2_DeviceIdentityChecker(_make_control("TF-SL-FR1-CR1.2"))

    def test_sl0_no_identity(self, checker):
        """SL 0 when no firmware version or identity present."""
        inv = MockInventory(vendor_declarations={"product_identity": {}})
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 0
        assert result.status == CheckResult.FAIL

    def test_sl1_firmware_version(self, checker):
        """SL 1 when firmware version tracked."""
        inv = MockInventory(vendor_declarations={"product_identity": {"version": "2.1.0"}})
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 1
        assert result.status == CheckResult.PASS

    def test_sl2_sbom_and_supplier(self, checker):
        """SL 2 when SBOM + supplier present."""
        inv = MockInventory(
            sbom_ref="sbom.json",
            sbom_format="cyclonedx",
            vendor_declarations={"product_identity": {"version": "2.1.0", "vendor": "Acme Corp"}},
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 2

    def test_sl3_signed_artifact(self, checker):
        """SL 3 when artifact is signed."""
        inv = MockInventory(
            sbom_ref="sbom.json", sbom_format="cyclonedx", vendor_declarations=_SIGNED_PRODUCT
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3

    @pytest.mark.parametrize("root_of_trust", ["has_hardware_root_of_trust", "has_tpm"])
    def test_sl4_secure_boot_hw_rot(self, checker, root_of_trust):
        """SL 4 when secure boot + hardware root of trust."""
        inv = MockInventory(
            sbom_ref="sbom.json",
            sbom_format="cyclonedx",
            vendor_declarations={
                **_SIGNED_PRODUCT,
                "security_profiles": {
                    "security": {"secure_boot_enabled": True},
                    "physical": {root_of_trust: True},
                },
            },
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 4


# ---------------------------------------------------------------------------
# FR2 CR2.1: Authorization
# ---------------------------------------------------------------------------


class TestFR2_CR2_1_AuthorizationChecker:
    """Tests for Authorization Enforcement checker."""

    @pytest.fixture
    def checker(self):
        return FR2_CR2_1_AuthorizationChecker(_make_control("TF-SL-FR2-CR2.1"))

    def test_sl0_no_access_control(self, checker):
        """SL 0 when no access controls."""
        result = checker.check(_profiles(security={}))
        assert result.details["sl_achieved"] == 0

    def test_sl1_basic_access_control(self, checker):
        """SL 1 when authentication is required."""
        result = checker.check(_profiles(security={"authentication_required": True}))
        assert result.details["sl_achieved"] == 1

    def test_sl2_rbac(self, checker):
        """SL 2 with RBAC."""
        result = checker.check(_profiles(security={"rbac_supported": True}))
        assert result.details["sl_achieved"] == 2

    def test_sl3_least_privilege(self, checker):
        """SL 3 with privileged access management."""
        result = checker.check(
            _profiles(security={"rbac_supported": True, "privileged_access_management": True})
        )
        assert result.details["sl_achieved"] == 3

    def test_sl4_mac(self, checker):
        """SL 4 with SCIM provisioning and deprovisioning."""
        result = checker.check(
            _profiles(
                security={
                    "rbac_supported": True,
                    "privileged_access_management": True,
                    "identity_provisioning_method": "scim",
                    "identity_deprovisioning_supported": True,
                }
            )
        )
        assert result.details["sl_achieved"] == 4

    @pytest.mark.parametrize(
        "security",
        [
            {"authentication_methods": "password"},
            {"authentication": {"authorization_model": "RBAC"}},
        ],
        ids=["text-for-list", "key-the-schema-lacks"],
    )
    def test_answers_the_artifact_does_not_store_are_no_access_control(self, checker, security):
        result = checker.check(_profiles(security=security))
        assert result.details["sl_achieved"] == 0


# ---------------------------------------------------------------------------
# FR3 CR3.1: Communication Integrity
# ---------------------------------------------------------------------------


class TestFR3_CR3_1_CommunicationIntegrityChecker:
    """Tests for Communication Integrity checker."""

    @pytest.fixture
    def checker(self):
        return FR3_CR3_1_CommunicationIntegrityChecker(_make_control("TF-SL-FR3-CR3.1"))

    TLS12 = {"tls_enforced": True, "tls_versions": ["TLSv1.2"]}

    def test_sl0_no_encryption(self, checker):
        """SL 0 when no transport encryption."""
        result = checker.check(_profiles(security={"encryption": {"in_transit": True}}))
        assert result.details["sl_achieved"] == 0

    def test_sl1_transport_encryption(self, checker):
        """SL 1 when TLS is enforced."""
        result = checker.check(_profiles(security={"tls_enforced": True}))
        assert result.details["sl_achieved"] == 1

    def test_sl2_tls(self, checker):
        """SL 2 with TLS versions documented."""
        result = checker.check(_profiles(security=self.TLS12))
        assert result.details["sl_achieved"] == 2

    def test_sl3_mtls(self, checker):
        """SL 3 with a client certificate policy (mutual TLS)."""
        result = checker.check(
            _profiles(
                security={**self.TLS12, "certificate_policies": [{"use_case": "mtls_client"}]}
            )
        )
        assert result.details["sl_achieved"] == 3

    @pytest.mark.parametrize(("fips", "sl"), [("none", 2), ("fips_140_3_level_1", 3)])
    def test_fips_answer_none_is_no_fips(self, checker, fips, sl):
        """The answer "none" used to count as FIPS 140 compliance."""
        result = checker.check(_profiles(security={**self.TLS12, "fips_140_compliance": fips}))
        assert result.details["sl_achieved"] == sl

    TLS13_MTLS = {
        "security_profiles": {
            "security": {
                "tls_enforced": True,
                "tls_versions": ["TLSv1.3"],
                "certificate_policies": [{"use_case": "mtls_client"}],
            }
        }
    }

    def test_sl4_tls13_no_weak_ciphers(self, checker, tmp_path):
        """SL 4 with TLS 1.3 and a CBOM without weak ciphers."""
        inv = MockInventory(
            vendor_declarations=self.TLS13_MTLS,
            cbom_ref=_write_cbom(tmp_path, _algorithm("AES-256-GCM", "ae", level=5)),
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 4

    def test_weak_cipher_in_the_cbom_caps_sl3(self, checker, tmp_path):
        inv = MockInventory(
            vendor_declarations=self.TLS13_MTLS,
            cbom_ref=_write_cbom(tmp_path, _algorithm("3DES-CBC", "block-cipher")),
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3
        assert "remove weak ciphers from CBOM" in result.details["missing"][-1]

    def test_without_a_cbom_sl4_claims_no_cipher_check(self, checker):
        """profile_data holds no cipher facts; without a CBOM SL 4 is not shown."""
        inv = MockInventory(vendor_declarations=self.TLS13_MTLS, profile_data={})
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3
        assert "a CBOM that shows no weak ciphers" in result.details["missing"][-1]


# ---------------------------------------------------------------------------
# FR3 CR3.2: System Integrity
# ---------------------------------------------------------------------------


class TestFR3_CR3_2_SystemIntegrityChecker:
    """Tests for System Integrity checker."""

    @pytest.fixture
    def checker(self):
        return FR3_CR3_2_SystemIntegrityChecker(_make_control("TF-SL-FR3-CR3.2"))

    @staticmethod
    def _inventory(**profiles: Any) -> MockInventory:
        return MockInventory(
            vendor_declarations={
                "product_identity": {"version": "3.0.1"},
                "security_profiles": profiles,
            }
        )

    def test_sl0_no_firmware(self, checker):
        """SL 0 when no firmware tracking."""
        inv = MockInventory(vendor_declarations={"product_identity": {}})
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 0

    def test_sl1_firmware_tracked(self, checker):
        """SL 1 when firmware version tracked."""
        result = checker.check(self._inventory(security={}))
        assert result.details["sl_achieved"] == 1

    def test_sl2_secure_boot(self, checker):
        """SL 2 with secure boot."""
        result = checker.check(self._inventory(security={"secure_boot_enabled": True}))
        assert result.details["sl_achieved"] == 2

    def test_sl3_signed_updates(self, checker):
        """SL 3 with signed firmware updates."""
        result = checker.check(
            self._inventory(
                security={"secure_boot_enabled": True},
                lifecycle={"update_mechanism": "signed_package"},
            )
        )
        assert result.details["sl_achieved"] == 3

    def test_sl4_tpm(self, checker):
        """SL 4 with a TPM."""
        result = checker.check(
            self._inventory(
                security={"secure_boot_enabled": True},
                lifecycle={"update_mechanism": "signed_package"},
                physical={"has_tpm": True},
            )
        )
        assert result.details["sl_achieved"] == 4

    def test_keys_the_schema_lacks_earn_nothing(self, checker):
        """measured_boot and tpm_present have no field; the artifact drops them."""
        result = checker.check(
            self._inventory(
                security={"secure_boot_enabled": True, "measured_boot": True, "tpm_present": True},
                lifecycle={"update_mechanism": "signed_package"},
            )
        )
        assert result.details["sl_achieved"] == 3


# ---------------------------------------------------------------------------
# FR4 CR4.1: Data Confidentiality
# ---------------------------------------------------------------------------


class TestFR4_CR4_1_ConfidentialityChecker:
    """Tests for Data Confidentiality checker."""

    @pytest.fixture
    def checker(self):
        return FR4_CR4_1_ConfidentialityChecker(_make_control("TF-SL-FR4-CR4.1"))

    AES256_AT_REST = {
        "tls_enforced": True,
        "encryption_capabilities": [{"encryption_type": "at_rest", "algorithm": "AES-256-GCM"}],
    }

    def test_sl0_no_encryption(self, checker):
        """SL 0 when no encryption present."""
        result = checker.check(_profiles(security={"encryption": {"in_transit": True}}))
        assert result.details["sl_achieved"] == 0

    def test_sl1_transport(self, checker):
        """SL 1 with transport encryption."""
        result = checker.check(_profiles(security={"tls_enforced": True}))
        assert result.details["sl_achieved"] == 1

    def test_sl2_at_rest(self, checker):
        """SL 2 with at-rest encryption."""
        result = checker.check(
            _profiles(
                security={
                    "tls_enforced": True,
                    "encryption_capabilities": [{"encryption_type": "at_rest"}],
                }
            )
        )
        assert result.details["sl_achieved"] == 2

    def test_sl3_aes256(self, checker):
        """SL 3 with AES-256."""
        result = checker.check(_profiles(security=self.AES256_AT_REST))
        assert result.details["sl_achieved"] == 3

    def test_tpm_answered_under_security_is_not_stored(self, checker, tmp_path):
        """The Moxa example answers has_tpm under security, where the schema has no field."""
        inv = MockInventory(
            vendor_declarations={
                "security_profiles": {"security": {**self.AES256_AT_REST, "has_tpm": True}}
            },
            cbom_ref=_write_cbom(tmp_path, _algorithm("ML-KEM-768", "kem", level=3)),
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3

    HW_BACKED_AES256 = {
        "security_profiles": {"security": AES256_AT_REST, "physical": {"has_tpm": True}}
    }

    def test_sl4_hw_backed_quantum(self, checker, tmp_path):
        """SL 4 with hardware-backed encryption and a CBOM with no quantum-vulnerable algorithm."""
        inv = MockInventory(
            vendor_declarations=self.HW_BACKED_AES256,
            cbom_ref=_write_cbom(
                tmp_path,
                _algorithm("AES-256-GCM", "ae", level=5),
                _algorithm("ML-KEM-768", "kem", level=3),
            ),
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 4

    def test_rsa_is_not_quantum_safe_at_any_stated_level(self, checker, tmp_path):
        """The Siemens example CBOM gives RSA quantum level 1; RSA still falls to Shor."""
        inv = MockInventory(
            vendor_declarations=self.HW_BACKED_AES256,
            cbom_ref=_write_cbom(tmp_path, _algorithm("RSA with SHA-256", "signature", level=1)),
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3

    def test_example_cbom_is_not_quantum_safe(self, checker):
        inv = MockInventory(
            vendor_declarations=self.HW_BACKED_AES256,
            cbom_ref="examples/bom/siemens-s7-1500-cbom.json",
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3


# ---------------------------------------------------------------------------
# FR5 CR5.1: Network Segmentation
# ---------------------------------------------------------------------------


class TestFR5_CR5_1_NetworkSegmentationChecker:
    """Tests for Network Segmentation checker."""

    @pytest.fixture
    def checker(self):
        return FR5_CR5_1_NetworkSegmentationChecker(_make_control("TF-SL-FR5-CR5.1"))

    @staticmethod
    def _rules(*rules: dict) -> MockInventory:
        return _profiles(connectivity={"network_requirements": list(rules)})

    def test_sl0_no_network_reqs(self, checker):
        """SL 0 when no network requirements documented."""
        result = checker.check(self._rules())
        assert result.details["sl_achieved"] == 0

    def test_sl1_ports_documented(self, checker):
        """SL 1 when network requirements are documented."""
        result = checker.check(self._rules(_rule()))
        assert result.details["sl_achieved"] >= 1

    def test_sl2_no_wildcard(self, checker):
        """SL 2 when no wildcard egress or open management ports."""
        result = checker.check(
            self._rules(
                _rule(),
                _rule(
                    direction="outbound",
                    port_range="53",
                    protocol="udp",
                    remote_endpoint="10.0.0.1",
                ),
            )
        )
        assert result.details["sl_achieved"] == 2

    def test_sl2_blocked_by_wildcard_egress(self, checker):
        """Stays at SL 1 when wildcard egress present."""
        result = checker.check(
            self._rules(_rule(), _rule(direction="outbound", port_range="any", remote_endpoint="*"))
        )
        assert result.details["sl_achieved"] == 1

    @pytest.mark.parametrize("endpoint", ["Any", " * ", "::/0"])
    def test_sl2_blocked_by_wildcard_egress_in_any_case(self, checker, endpoint):
        result = checker.check(
            self._rules(_rule(), _rule(direction="outbound", remote_endpoint=endpoint))
        )
        assert result.details["sl_achieved"] == 1

    @pytest.mark.parametrize("direction", ["Inbound", "both"])
    def test_sl2_blocked_by_ssh_open_to_any_address(self, checker, direction):
        """A management port open to every address, in a rule that is inbound in any case."""
        rule = _rule(direction=direction, port_range="22", remote_endpoint="Any")
        result = checker.check(self._rules(rule))
        assert result.details["sl_achieved"] == 1

    def test_sl3_data_classification(self, checker):
        """SL 3 with data classification on rules."""
        result = checker.check(self._rules(_rule(data_classification="internal")))
        assert result.details["sl_achieved"] == 3

    def test_sl4_fail_closed(self, checker):
        """SL 4 with fail-closed + all rules have purpose."""
        result = checker.check(
            self._rules(_rule(data_classification="internal", fallback_behavior="fail-closed"))
        )
        assert result.details["sl_achieved"] == 4

    def test_rule_without_a_purpose_stays_and_blocks_sl4(self, checker):
        """The artifact keeps a rule with no purpose, with the purpose blank.

        SL 4 needs a purpose on every rule, so the rule stops at SL 3.
        """
        rule = _rule(data_classification="internal", fallback_behavior="fail-closed")
        del rule["purpose"]
        result = checker.check(self._rules(rule))
        assert result.details["sl_achieved"] == 3


# ---------------------------------------------------------------------------
# FR6 CR6.1: Audit Logging
# ---------------------------------------------------------------------------

_LOCAL_LOG = {"destination_type": "local_file", "log_format": "text"}
_SYSLOG = {"destination_type": "remote_syslog", "log_format": "syslog"}


class TestFR6_CR6_1_AuditLogChecker:
    """Tests for Audit Log Accessibility checker."""

    @pytest.fixture
    def checker(self):
        return FR6_CR6_1_AuditLogChecker(_make_control("TF-SL-FR6-CR6.1"))

    def test_sl0_no_logging(self, checker):
        """SL 0 when no logging configured."""
        result = checker.check(_profiles(observability={}))
        assert result.details["sl_achieved"] == 0

    def test_sl1_logging_present(self, checker):
        """SL 1 when logging configured."""
        result = checker.check(_profiles(observability={"log_destinations": [_LOCAL_LOG]}))
        assert result.details["sl_achieved"] == 1

    @pytest.mark.parametrize(
        "destination", [_SYSLOG, {"destination_type": "local_file", "log_format": "json"}]
    )
    def test_sl2_structured_logging(self, checker, destination):
        """SL 2 with syslog or structured (JSON) logging."""
        result = checker.check(_profiles(observability={"log_destinations": [destination]}))
        assert result.details["sl_achieved"] == 2

    @pytest.mark.parametrize(
        "observability",
        [
            {"log_destinations": [{**_SYSLOG, "tamper_proof": True}]},
            {"log_destinations": [_SYSLOG], "alerting_mechanisms": ["snmp_trap"]},
            {"log_destinations": [_SYSLOG], "log_retention_policy": "90 days"},
        ],
        ids=["tamper-proof", "alerting", "retention"],
    )
    def test_sl3_log_integrity(self, checker, observability):
        """SL 3 with log integrity, alerting or a retention policy."""
        result = checker.check(_profiles(observability=observability))
        assert result.details["sl_achieved"] == 3

    def test_sl4_tracing_with_alerting(self, checker):
        """SL 4 with distributed tracing and alerting."""
        result = checker.check(
            _profiles(
                observability={
                    "log_destinations": [_SYSLOG],
                    "alerting_mechanisms": ["syslog"],
                    "supports_distributed_tracing": True,
                }
            )
        )
        assert result.details["sl_achieved"] == 4

    def test_keys_the_schema_lacks_earn_nothing(self, checker):
        """log_formats, syslog_support and the nested logging object have no field."""
        result = checker.check(
            _profiles(
                observability={
                    "log_formats": ["syslog"],
                    "syslog_support": True,
                    "logging": {"enabled": True},
                    "tamper_proof_audit": True,
                    "automated_response": True,
                }
            )
        )
        assert result.details["sl_achieved"] == 0


# ---------------------------------------------------------------------------
# FR6 CR6.2: Vulnerability Management
# ---------------------------------------------------------------------------


class TestFR6_CR6_2_VulnManagementChecker:
    """Tests for Vulnerability Disclosure and Patch Management checker."""

    @pytest.fixture
    def checker(self):
        return FR6_CR6_2_VulnManagementChecker(_make_control("TF-SL-FR6-CR6.2"))

    @staticmethod
    def _compliance(**fields: Any) -> dict[str, Any]:
        return {"security_profiles": {"compliance": fields}}

    def test_sl0_no_disclosure(self, checker):
        """SL 0 when the template declares no compliance profile."""
        inv = MockInventory(vendor_declarations={})
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 0

    def test_sl0_ignores_removed_top_level_section(self, checker):
        """tf-generate moves a legacy vulnerability_disclosure section before checks run."""
        inv = MockInventory(
            vendor_declarations={
                "vulnerability_disclosure": {"policy_url": "https://example.com/security"}
            }
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 0

    def test_sl1_disclosure_contact_only(self, checker):
        """SL 1 with a security contact and no policy URL."""
        inv = MockInventory(
            vendor_declarations=self._compliance(security_contact="security@example.com")
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 1
        assert any("cve_publication_process" in m for m in result.details["missing"])

    def test_sl1_reads_top_level_profiles(self, checker):
        """A template without a security_profiles section lists profiles at the top level."""
        inv = MockInventory(
            vendor_declarations={"compliance": {"security_contact": "security@example.com"}}
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 1

    def test_sl2_with_policy_url(self, checker):
        """SL 2 when a policy URL is present (doubles as CVE tracking evidence)."""
        inv = MockInventory(
            vendor_declarations=self._compliance(
                vulnerability_disclosure_policy_url="https://example.com/security"
            )
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 2

    def test_sl2_cve_tracking(self, checker):
        """SL 2 with a CVE publication process and a patch SLA."""
        inv = MockInventory(
            vendor_declarations=self._compliance(
                security_contact="security@example.com",
                cve_publication_process="CVEs published to NVD within 30 days",
                patch_sla_critical_hours=48,
            )
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 2
        assert "CVE tracking active, patch SLA: 48 hours" in result.details["evidence"]

    def test_sl3_vex_no_kev(self, checker):
        """SL 3 with VEX published + no KEV."""
        inv = MockInventory(
            vex_ref="vex.json",
            vex_statements=[{"vulnerability": "CVE-2024-1234", "status": "not_affected"}],
            vendor_declarations=self._compliance(
                vulnerability_disclosure_policy_url="https://example.com/security",
                patch_sla_critical_hours=720,
            ),
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3

    def test_sl3_blocked_by_kev(self, checker):
        """Stays at SL 2 when KEV vulnerability present."""
        inv = MockInventory(
            vex_ref="vex.json",
            vex_statements=[{"vulnerability": "CVE-2024-9999", "kev": True, "status": "affected"}],
            vendor_declarations=self._compliance(
                vulnerability_disclosure_policy_url="https://example.com/security",
                patch_sla_critical_hours=720,
            ),
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 2

    @pytest.mark.parametrize("iso_29147", [True, "Yes", "true - per ISO/IEC 29147:2018"])
    def test_sl4_coordinated_auto_update(self, checker, iso_29147):
        """SL 4 with coordinated disclosure + automated updates."""
        inv = MockInventory(
            vex_ref="vex.json",
            vex_statements=[{"vulnerability": "CVE-2024-1234", "status": "not_affected"}],
            vendor_declarations={
                "security_profiles": {
                    "compliance": {
                        "vulnerability_disclosure_policy_url": "https://example.com/security",
                        "patch_sla_critical_hours": 720,
                        "iso_29147_compliant": iso_29147,
                    },
                    "lifecycle": {"update_mechanism": "automatic_update"},
                },
            },
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 4
        assert (
            "Coordinated disclosure (ISO 29147) + automated updates" in result.details["evidence"]
        )

    def test_sl4_through_a_disclosure_window(self, checker):
        """A disclosure window meets SL 4 without ISO 29147, and the evidence says so."""
        inv = MockInventory(
            vex_ref="vex.json",
            vex_statements=[{"vulnerability": "CVE-2024-1234", "status": "not_affected"}],
            vendor_declarations={
                "security_profiles": {
                    "compliance": {
                        "vulnerability_disclosure_policy_url": "https://example.com/security",
                        "coordinated_disclosure_window_days": 90,
                    },
                    "lifecycle": {"update_mechanism": "automatic_update"},
                },
            },
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 4
        assert (
            "Coordinated disclosure (90-day disclosure window) + automated updates"
            in result.details["evidence"]
        )

    @pytest.mark.parametrize("iso_29147", [False, "No", "Planned"])
    def test_sl3_without_coordinated_disclosure(self, checker, iso_29147):
        """An ISO 29147 answer other than yes is not coordinated disclosure, so SL 4 stays out of reach."""
        inv = MockInventory(
            vex_ref="vex.json",
            vex_statements=[{"vulnerability": "CVE-2024-1234", "status": "not_affected"}],
            vendor_declarations={
                "security_profiles": {
                    "compliance": {
                        "vulnerability_disclosure_policy_url": "https://example.com/security",
                        "iso_29147_compliant": iso_29147,
                    },
                    "lifecycle": {"update_mechanism": "automatic_update"},
                },
            },
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3
        assert any(
            "iso_29147_compliant" in m and "coordinated_disclosure_window_days" in m
            for m in result.details["missing"]
        ), "the missing text names both routes to SL 4"

    def test_update_text_the_schema_rejects_is_no_automated_update(self, checker):
        """ "automatic OTA" maps to no update_mechanism value, so the artifact drops lifecycle."""
        inv = MockInventory(
            vex_ref="vex.json",
            vex_statements=[{"vulnerability": "CVE-2024-1234", "status": "not_affected"}],
            vendor_declarations={
                "security_profiles": {
                    "compliance": {
                        "vulnerability_disclosure_policy_url": "https://example.com/security",
                        "iso_29147_compliant": True,
                    },
                    "lifecycle": {"update_mechanism": "automatic OTA"},
                },
            },
        )
        result = checker.check(inv)
        assert result.details["sl_achieved"] == 3


# ---------------------------------------------------------------------------
# FR7 CR7.1: Resource Availability
# ---------------------------------------------------------------------------


class TestFR7_CR7_1_ResourceAvailabilityChecker:
    """Tests for Resource Availability checker."""

    @pytest.fixture
    def checker(self):
        return FR7_CR7_1_ResourceAvailabilityChecker(_make_control("TF-SL-FR7-CR7.1"))

    EOL = {"eol_date": "2030-12-31"}

    def test_sl0_no_lifecycle(self, checker):
        """SL 0 when no EOL date."""
        result = checker.check(_profiles(lifecycle={}, physical={}, security={}))
        assert result.details["sl_achieved"] == 0

    def test_sl1_eol_defined(self, checker):
        """SL 1 when EOL date is defined."""
        result = checker.check(_profiles(lifecycle=self.EOL))
        assert result.details["sl_achieved"] == 1

    def test_sl2_connection_limits(self, checker):
        """SL 2 with connection limits."""
        result = checker.check(
            _profiles(
                lifecycle=self.EOL,
                connectivity={"network_requirements": [_rule(max_connections=100)]},
            )
        )
        assert result.details["sl_achieved"] == 2

    def test_sl3_graceful_degradation(self, checker):
        """SL 3 with graceful degradation."""
        result = checker.check(
            _profiles(
                lifecycle=self.EOL,
                connectivity={"network_requirements": [_rule(fallback_behavior="degrade")]},
            )
        )
        assert result.details["sl_achieved"] == 3

    def test_rate_limiting_key_earns_nothing(self, checker):
        """The schema has no rate_limiting field."""
        result = checker.check(
            _profiles(
                lifecycle=self.EOL,
                connectivity={"network_requirements": [_rule(max_connections=100)]},
                security={"rate_limiting": True},
            )
        )
        assert result.details["sl_achieved"] == 2

    def test_tamper_detection_stops_at_sl3_without_a_redundancy_field(self, checker):
        """The schema records no redundancy, so tamper detection alone gives no SL 4."""
        result = checker.check(
            _profiles(
                lifecycle=self.EOL,
                connectivity={"network_requirements": [_rule(fallback_behavior="degrade")]},
                physical={"has_tamper_detection": True, "redundancy": True},
            )
        )
        assert result.details["sl_achieved"] == 3
        assert "Tamper detection: True" in result.details["evidence"]
        assert result.details["missing"] == ["Add redundancy support for full SL 4 (SL 4)"]


# FR7 CR7.1 reaches SL 2 with an EOL date and a connection limit
_SL2 = {
    "lifecycle": {"eol_date": "2030-12-31"},
    "connectivity": {"network_requirements": [_rule(max_connections=100)]},
}


class TestProfileLookup:
    """The checkers read the profiles the artifact builder builds."""

    @pytest.mark.parametrize(
        ("declarations", "profile_data", "sl_achieved"),
        [
            ({"security_profiles": _SL2}, None, 2),
            # No security_profiles object: the template lists its profiles at the top level
            (_SL2, {"lifecycle": {}, "connectivity": {}}, 2),
            ({"security_profiles": "n/a", **_SL2}, None, 2),
            # The artifact takes the profiles from security_profiles and leaves these out
            ({"security_profiles": {"security": {}}, **_SL2}, None, 0),
            # The artifact merges the BOM data with the template
            ({"product_identity": {}}, _SL2, 2),
            ({}, _SL2, 2),
            ({"security_profiles": {"security": {}}}, _SL2, 2),
            # A value the schema rejects drops the whole profile from the artifact
            (
                {
                    "security_profiles": {
                        **_SL2,
                        "lifecycle": {**_SL2["lifecycle"], "update_mechanism": "carrier pigeon"},
                    }
                },
                None,
                0,
            ),
        ],
        ids=[
            "nested",
            "top-level",
            "security-profiles-not-an-object",
            "beside-security-profiles",
            "template-without-profiles",
            "no-template",
            "bom-data-beside-template-profiles",
            "profile-the-schema-rejects",
        ],
    )
    def test_profile_lookup(self, declarations, profile_data, sl_achieved):
        checker = FR7_CR7_1_ResourceAvailabilityChecker(_make_control("TF-SL-FR7-CR7.1"))
        inv = MockInventory(vendor_declarations=declarations, profile_data=profile_data)

        assert checker.check(inv).details["sl_achieved"] == sl_achieved

    def test_checking_leaves_the_template_unchanged(self):
        declarations = {
            "security_profiles": {
                **_SL2,
                "connectivity": {
                    "network_requirements": [_rule(max_connections=100)],
                    "wireless_capabilities": [{"technology": "wifi"}],
                },
            }
        }
        before = json.dumps(declarations, sort_keys=True)
        for control_id, checker_class in IEC62443_SL_CHECKERS.items():
            checker_class(_make_control(control_id)).check(
                MockInventory(vendor_declarations=declarations)
            )

        assert json.dumps(declarations, sort_keys=True) == before


# ---------------------------------------------------------------------------
# Registry & Cross-cutting
# ---------------------------------------------------------------------------


class TestIEC62443Registry:
    """Tests for the checker registry and common behaviors."""

    def test_all_10_checkers_registered(self):
        """Verify all 10 checker classes are in the registry."""
        assert len(IEC62443_SL_CHECKERS) == 10

    def test_registry_keys_match_pattern(self):
        """All keys follow TF-SL-FRn-CRn.n pattern."""
        import re

        for key in IEC62443_SL_CHECKERS:
            assert re.match(r"TF-SL-FR\d-CR\d\.\d", key), f"Bad key: {key}"

    def test_all_checkers_instantiable(self):
        """All checkers can be instantiated with a BaselineControl."""
        for control_id, checker_class in IEC62443_SL_CHECKERS.items():
            control = _make_control(control_id)
            checker = checker_class(control)
            assert checker.control.control_id == control_id

    def test_all_checkers_return_fr_and_cr(self):
        """Every checker populates fr and cr in details."""
        inv = MockInventory(vendor_declarations={})
        for control_id, checker_class in IEC62443_SL_CHECKERS.items():
            checker = checker_class(_make_control(control_id))
            result = checker.check(inv)
            assert "fr" in result.details, f"{control_id} missing 'fr'"
            assert "cr" in result.details, f"{control_id} missing 'cr'"
            assert "sl_achieved" in result.details, f"{control_id} missing 'sl_achieved'"
            assert isinstance(result.details["sl_achieved"], int)
            assert 0 <= result.details["sl_achieved"] <= 4

    def test_empty_inventory_all_sl0(self):
        """With empty inventory, all checkers should report SL 0."""
        inv = MockInventory(vendor_declarations={})
        for control_id, checker_class in IEC62443_SL_CHECKERS.items():
            checker = checker_class(_make_control(control_id))
            result = checker.check(inv)
            assert result.details["sl_achieved"] == 0, (
                f"{control_id} should be SL 0 with empty inventory, got SL {result.details['sl_achieved']}"
            )

    def test_sl_levels_are_progressive(self):
        """SL levels can't skip: a checker gives SL 3 only after SL 2 passes."""
        # Use FR1 CR1.1 as representative: provide MFA without ruling out default credentials
        checker = FR1_CR1_1_HumanAuthChecker(_make_control("TF-SL-FR1-CR1.1"))
        result = checker.check(
            _profiles(security={"authentication_methods": _PASSWORD, "mfa_supported": True})
        )
        # Should be SL 1 (has auth) but not SL 2 (defaults not ruled out)
        assert result.details["sl_achieved"] == 1
