# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""IEC 62443-4-2 Security Level Capability checkers.

Each checker evaluates a single Component Requirement (CR) from IEC 62443-4-2
against TechFacts security profile data. Checkers determine the highest SL (0-4)
achievable for that CR based on the vendor's attested security capabilities.

These are attestation-based assessments, not lab-certified evaluations.
The SL-C score is a "modified" capability assessment derived from vendor-provided
TechFacts artifacts and BOM data.
"""

from typing import TYPE_CHECKING, Any

from techfacts.models.artifact import covers_direction, is_any_address
from techfacts.parsers.cbom_parser import CbomParser
from techfacts.validation.checkers.iot_core import is_http_url
from techfacts.validation.engine import CheckResult, ControlChecker, ControlCheckResult
from techfacts.validation.file_loaders import template_section

if TYPE_CHECKING:
    from techfacts.validation.file_loaders import SystemInventory


def _get_security_profiles(inventory: "SystemInventory") -> dict[str, Any]:
    """Return the security profiles the checkers evaluate, as the artifact stores them.

    The profiles merge the vendor template with the BOM data, as
    ArtifactBuilder builds them. An SL credits only a capability the
    artifact records: a template key the schema lacks, or a profile the
    schema rejects, earns nothing.
    """
    # The CLI layer owns profile building; importing it at module load
    # would tie the checker package to the CLI package
    from techfacts.cli.profile_factory import stored_profiles

    return stored_profiles(inventory, inventory.vendor_declarations or {})


def _get_lifecycle(inventory: "SystemInventory") -> dict[str, Any]:
    """Extract lifecycle data."""
    section: dict[str, Any] = _get_security_profiles(inventory).get("lifecycle", {})
    return section


def _get_connectivity(inventory: "SystemInventory") -> dict[str, Any]:
    """Extract connectivity data."""
    section: dict[str, Any] = _get_security_profiles(inventory).get("connectivity", {})
    return section


def _get_security(inventory: "SystemInventory") -> dict[str, Any]:
    """Extract security configuration data."""
    section: dict[str, Any] = _get_security_profiles(inventory).get("security", {})
    return section


def _get_observability(inventory: "SystemInventory") -> dict[str, Any]:
    """Extract observability data."""
    section: dict[str, Any] = _get_security_profiles(inventory).get("observability", {})
    return section


def _cbom_path(inventory: "SystemInventory") -> str | None:
    """The CBOM file the crypto checkers read, or None when there is none."""
    cbom_ref = getattr(inventory, "cbom_ref", None)
    return cbom_ref if cbom_ref and CbomParser.read_problem(cbom_ref) is None else None


def _cbom_weak_ciphers(inventory: "SystemInventory") -> list[dict] | None:
    """Weak ciphers in the CBOM by the TF-CRYPTO-001 rules; None without a CBOM."""
    cbom_path = _cbom_path(inventory)
    return None if cbom_path is None else CbomParser.get_weak_ciphers(cbom_path)


def _cbom_quantum_safe(inventory: "SystemInventory") -> bool:
    """Whether the CBOM lists algorithms and none of them is quantum-vulnerable.

    Uses the TF-CRYPTO-004 rules. Without a CBOM, or with no algorithm in it,
    nothing shows the product is quantum-safe.
    """
    cbom_path = _cbom_path(inventory)
    if cbom_path is None:
        return False
    levels = CbomParser.get_quantum_security_level(cbom_path)
    return bool(levels) and not any(level["quantum_vulnerable"] for level in levels)


def _get_physical(inventory: "SystemInventory") -> dict[str, Any]:
    """Extract physical security data."""
    section: dict[str, Any] = _get_security_profiles(inventory).get("physical", {})
    return section


def _get_compliance(inventory: "SystemInventory") -> dict[str, Any]:
    """Extract compliance data."""
    section: dict[str, Any] = _get_security_profiles(inventory).get("compliance", {})
    return section


# ---------------------------------------------------------------------------
# FR1: Identification and Authentication Control (IAC)
# ---------------------------------------------------------------------------


class FR1_CR1_1_HumanAuthChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 1.1: Human User Identification and Authentication.

    Evaluates authentication capabilities from SecurityProfile.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        security = _get_security(inventory)
        physical = _get_physical(inventory)

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Any authentication method present
        auth_methods = security.get("authentication_methods", [])
        auth_required = security.get("authentication_required", False)
        if auth_methods or auth_required:
            sl_achieved = 1
            if auth_methods:
                method_names = [m.get("method") for m in auth_methods]
                evidence.append(f"Authentication present: {method_names}")
            else:
                evidence.append("Authentication required")
        else:
            missing.append("Provide at least one authentication method (SL 1)")

        # SL 2: No default credentials (the template answers default_credentials_present)
        default_creds = security.get("default_credentials_exist")
        has_no_defaults = default_creds is False
        session_timeout = security.get("session_timeout_minutes")
        if sl_achieved >= 1 and has_no_defaults:
            sl_achieved = 2
            evidence.append("No default passwords / credentials")
            if session_timeout:
                evidence.append(f"Session timeout: {session_timeout}")
        elif sl_achieved == 1:
            missing.append(
                "Remove default credentials (set default_credentials_present: false) (SL 2)"
            )

        # SL 3: Multi-factor authentication
        mfa = security.get("mfa_supported", False) or security.get("mfa_enforced_by_default", False)
        if sl_achieved >= 2 and mfa:
            sl_achieved = 3
            evidence.append("Multi-factor authentication supported")
        elif sl_achieved == 2:
            missing.append("Enable multi-factor authentication (mfa_supported: true) (SL 3)")

        # SL 4: Certificate-based + hardware-backed (TPM)
        cert_auth = any("certificate" in m.get("method", "") for m in auth_methods)
        has_tpm = physical.get("has_tpm", False)
        if sl_achieved >= 3 and cert_auth and has_tpm:
            sl_achieved = 4
            evidence.append("Certificate auth with hardware key storage (TPM)")
        elif sl_achieved == 3:
            items = []
            if not cert_auth:
                items.append("certificate-based authentication")
            if not has_tpm:
                items.append("hardware key storage (physical has_tpm: true)")
            missing.append(f"Add {' and '.join(items)} (SL 4)")

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR1 CR1.1: SL {sl_achieved} achieved for Human User Authentication",
            details={
                "fr": "FR1",
                "cr": "CR1.1",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
                "data_examined": {
                    "auth_methods_count": len(auth_methods),
                    "default_credentials_exist": default_creds,
                    "mfa": mfa,
                    "cert_auth": cert_auth,
                    "has_tpm": has_tpm,
                },
            },
        )


class FR1_CR1_2_DeviceIdentityChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 1.2: Software Process and Device Identification.

    Evaluates device identity and firmware provenance.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        product = template_section(inventory.vendor_declarations, "product_identity")
        security = _get_security(inventory)
        physical = _get_physical(inventory)

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Device identity present (firmware version tracked)
        fw_version = product.get("version")
        if fw_version:
            sl_achieved = 1
            evidence.append(f"Firmware version: {fw_version}")
        else:
            missing.append("Provide firmware/software version in product_identity (SL 1)")

        # SL 2: SBOM with supplier metadata
        has_sbom = bool(inventory.sbom_ref)
        supplier = product.get("vendor")
        if sl_achieved >= 1 and has_sbom and supplier:
            sl_achieved = 2
            evidence.append(f"SBOM provided ({inventory.sbom_format}), supplier: {supplier}")
        elif sl_achieved == 1:
            items = []
            if not has_sbom:
                items.append("SBOM")
            if not supplier:
                items.append("supplier/vendor metadata")
            missing.append(f"Provide {' and '.join(items)} (SL 2)")

        # SL 3: Signed artifact
        signatures = template_section(inventory.vendor_declarations, "meta").get("signatures")
        if sl_achieved >= 2 and signatures:
            sl_achieved = 3
            evidence.append("Artifact cryptographically signed")
        elif sl_achieved == 2:
            missing.append("Sign the TechFacts artifact cryptographically (SL 3)")

        # SL 4: Secure boot + hardware root of trust
        secure_boot = security.get("secure_boot_enabled", False)
        hw_rot = physical.get("has_hardware_root_of_trust", False) or physical.get("has_tpm", False)
        if sl_achieved >= 3 and secure_boot:
            sl_achieved = 4 if hw_rot else 3
            evidence.append(f"Secure boot: {secure_boot}, HW root of trust: {hw_rot}")
            if not hw_rot:
                missing.append("Add hardware root of trust (TPM) (SL 4)")
        elif sl_achieved == 3:
            missing.append("Enable secure boot with hardware root of trust (SL 4)")

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR1 CR1.2: SL {sl_achieved} achieved for Device Identity",
            details={
                "fr": "FR1",
                "cr": "CR1.2",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
            },
        )


# ---------------------------------------------------------------------------
# FR2: Use Control (UC)
# ---------------------------------------------------------------------------


class FR2_CR2_1_AuthorizationChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 2.1: Authorization Enforcement.

    Evaluates access control model from SecurityProfile.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        security = _get_security(inventory)

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Access controls exist
        rbac = security.get("rbac_supported", False)
        auth_required = security.get("authentication_required", False)
        auth_methods = security.get("authentication_methods", [])
        if rbac or auth_required or auth_methods:
            sl_achieved = 1
            evidence.append(
                f"Access control present (RBAC: {rbac}, auth_required: {auth_required})"
            )
        else:
            missing.append(
                "Enable access controls (authentication_required: true or define authentication_methods) (SL 1)"
            )

        # SL 2: Role-based access
        if sl_achieved >= 1 and rbac:
            sl_achieved = 2
            evidence.append("Role-based access control (RBAC) supported")
        elif sl_achieved == 1:
            missing.append("Enable RBAC (rbac_supported: true) (SL 2)")

        # SL 3: Least privilege (PAM implies least-privilege enforcement)
        pam = security.get("privileged_access_management", False)
        if sl_achieved >= 2 and pam:
            sl_achieved = 3
            evidence.append(f"Least privilege enforced (PAM: {pam})")
        elif sl_achieved == 2:
            missing.append(
                "Enable privileged access management (privileged_access_management: true) (SL 3)"
            )

        # SL 4: Mandatory access control (strong identity lifecycle = MAC-equivalent)
        scim = security.get("identity_provisioning_method") == "scim"
        deprov = security.get("identity_deprovisioning_supported", False)
        if sl_achieved >= 3 and scim and deprov:
            sl_achieved = 4
            evidence.append(
                f"Mandatory access control (SCIM provisioning: {scim}, deprovisioning: {deprov})"
            )
        elif sl_achieved == 3:
            items = []
            if not scim:
                items.append("SCIM provisioning (identity_provisioning_method: scim)")
            if not deprov:
                items.append("deprovisioning support (identity_deprovisioning_supported: true)")
            missing.append(f"Add {' and '.join(items)} (SL 4)")

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR2 CR2.1: SL {sl_achieved} achieved for Authorization Enforcement",
            details={
                "fr": "FR2",
                "cr": "CR2.1",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
            },
        )


# ---------------------------------------------------------------------------
# FR3: System Integrity (SI)
# ---------------------------------------------------------------------------


class FR3_CR3_1_CommunicationIntegrityChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 3.1: Communication Integrity.

    Evaluates transport encryption and cryptographic integrity.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        security = _get_security(inventory)

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Transport encryption present
        tls_enforced = security.get("tls_enforced", False)
        if tls_enforced:
            sl_achieved = 1
            evidence.append(f"Transport encryption: TLS enforced={tls_enforced}")
        else:
            missing.append("Enable transport encryption (tls_enforced: true) (SL 1)")

        # SL 2: Specific TLS versions documented
        tls_versions = security.get("tls_versions", [])
        if sl_achieved >= 1 and tls_versions:
            sl_achieved = 2
            evidence.append(f"TLS versions: {tls_versions}")
        elif sl_achieved == 1:
            missing.append(
                "Document supported TLS versions (tls_versions: [TLSv1.2, TLSv1.3]) (SL 2)"
            )

        # SL 3: Mutual TLS / FIPS 140 compliance (cryptographic integrity verified)
        cert_policies = security.get("certificate_policies", [])
        has_mtls = any("client" in cp.get("use_case", "") for cp in cert_policies)
        # "none" is the answer for no FIPS 140 validation
        fips = security.get("fips_140_compliance", "none") != "none"
        if sl_achieved >= 2 and (has_mtls or fips):
            sl_achieved = 3
            evidence.append(
                f"Crypto integrity: mTLS={has_mtls}, FIPS={security.get('fips_140_compliance')}"
            )
        elif sl_achieved == 2:
            missing.append(
                "Add mutual TLS (certificate_policies with client cert) or FIPS 140 compliance (SL 3)"
            )

        # SL 4: TLS 1.3 + no weak ciphers
        tls_13 = any("1.3" in v for v in tls_versions)
        # The CBOM must show no weak ciphers (TF-CRYPTO-001 rules); without a
        # CBOM nothing shows that
        weak_ciphers = _cbom_weak_ciphers(inventory)
        no_weak = weak_ciphers == []
        if sl_achieved >= 3 and tls_13 and no_weak:
            sl_achieved = 4
            evidence.append("TLS 1.3 enforced, no weak ciphers in the CBOM")
        elif sl_achieved == 3:
            items = []
            if not tls_13:
                items.append("TLS 1.3 support")
            if weak_ciphers is None:
                items.append("a CBOM that shows no weak ciphers")
            elif weak_ciphers:
                items.append("remove weak ciphers from CBOM")
            missing.append(f"Add {' and '.join(items)} (SL 4)")

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR3 CR3.1: SL {sl_achieved} achieved for Communication Integrity",
            details={
                "fr": "FR3",
                "cr": "CR3.1",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
            },
        )


class FR3_CR3_2_SystemIntegrityChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 3.2: System Integrity During Operation.

    Evaluates software and configuration integrity mechanisms.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        security = _get_security(inventory)
        lifecycle = _get_lifecycle(inventory)
        physical = _get_physical(inventory)

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Firmware version tracked
        product = template_section(inventory.vendor_declarations, "product_identity")
        fw = product.get("version")
        if fw:
            sl_achieved = 1
            evidence.append(f"Firmware tracked: {fw}")
        else:
            missing.append("Provide firmware/software version in product_identity (SL 1)")

        # SL 2: Secure boot
        secure_boot = security.get("secure_boot_enabled", False)
        if sl_achieved >= 1 and secure_boot:
            sl_achieved = 2
            evidence.append("Secure boot enabled")
        elif sl_achieved == 1:
            missing.append("Enable secure boot (secure_boot_enabled: true) (SL 2)")

        # SL 3: Signed updates
        update_mech = lifecycle.get("update_mechanism", "")
        if sl_achieved >= 2 and "signed" in update_mech:
            sl_achieved = 3
            evidence.append(f"Signed updates: {update_mech}")
        elif sl_achieved == 2:
            missing.append("Implement signed updates (update_mechanism: signed_package) (SL 3)")

        # SL 4: TPM (the schema records no measured boot)
        tpm = physical.get("has_tpm", False)
        if sl_achieved >= 3 and tpm:
            sl_achieved = 4
            evidence.append(f"TPM: {tpm}")
        elif sl_achieved == 3:
            missing.append("Add a TPM (physical has_tpm: true) (SL 4)")

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR3 CR3.2: SL {sl_achieved} achieved for System Integrity",
            details={
                "fr": "FR3",
                "cr": "CR3.2",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
            },
        )


# ---------------------------------------------------------------------------
# FR4: Data Confidentiality (DC)
# ---------------------------------------------------------------------------


class FR4_CR4_1_ConfidentialityChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 4.1: Information Confidentiality.

    Evaluates encryption at rest and in transit.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        security = _get_security(inventory)
        physical = _get_physical(inventory)

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Transport encryption present
        tls_enforced = security.get("tls_enforced", False)
        if tls_enforced:
            sl_achieved = 1
            evidence.append(f"Transport encryption present (TLS enforced: {tls_enforced})")
        else:
            missing.append("Enable transport encryption (tls_enforced: true) (SL 1)")

        # SL 2: At-rest encryption: encrypted_backups or an at_rest encryption capability
        enc_caps = security.get("encryption_capabilities", [])
        has_at_rest = security.get("encrypted_backups", False) or any(
            c.get("encryption_type") == "at_rest" for c in enc_caps
        )
        if sl_achieved >= 1 and has_at_rest:
            sl_achieved = 2
            evidence.append(
                f"At-rest encryption enabled (encrypted_backups: {security.get('encrypted_backups', False)})"
            )
        elif sl_achieved == 1:
            missing.append(
                "Enable at-rest encryption (encrypted_backups: true or add at_rest encryption_capability) (SL 2)"
            )

        # SL 3: AES-256
        aes_256 = any(
            "AES-256" in algo or "AES256" in algo
            for algo in (str(cap.get("algorithm", "")).upper() for cap in enc_caps)
        )
        if sl_achieved >= 2 and aes_256:
            sl_achieved = 3
            evidence.append("AES-256 encryption confirmed")
        elif sl_achieved == 2:
            missing.append(
                "Use AES-256 encryption (add encryption_capability with algorithm: AES-256) (SL 3)"
            )

        # SL 4: Hardware-backed (TPM) + quantum-safe (TF-CRYPTO-004 rules on the CBOM)
        has_tpm = physical.get("has_tpm", False)
        quantum = _cbom_quantum_safe(inventory)
        if sl_achieved >= 3 and has_tpm:
            sl_achieved = 4 if quantum else 3
            evidence.append(f"Hardware encryption (TPM: {has_tpm}), Quantum-safe: {quantum}")
            if not quantum:
                missing.append("Add quantum-safe cryptography for full SL 4 (SL 4)")
        elif sl_achieved == 3:
            missing.append(
                "Add hardware-backed encryption (physical has_tpm: true) "
                "and quantum-safe crypto (SL 4)"
            )

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR4 CR4.1: SL {sl_achieved} achieved for Data Confidentiality",
            details={
                "fr": "FR4",
                "cr": "CR4.1",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
            },
        )


# ---------------------------------------------------------------------------
# FR5: Restricted Data Flow (RDF)
# ---------------------------------------------------------------------------


class FR5_CR5_1_NetworkSegmentationChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 5.1: Network Segmentation.

    Evaluates network transparency and firewall-readiness from ConnectivityProfile.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        connectivity = _get_connectivity(inventory)
        net_reqs = connectivity.get("network_requirements", [])

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Ports documented
        if net_reqs:
            sl_achieved = 1
            evidence.append(f"{len(net_reqs)} network requirement(s) documented")
        else:
            missing.append("Document network requirements (ports, protocols, endpoints) (SL 1)")

        # SL 2: No wildcard egress + no any-source management
        egress = [r for r in net_reqs if covers_direction(r.get("direction"), "outbound")]
        wildcard_egress = [r for r in egress if is_any_address(r.get("remote_endpoint"))]
        mgmt_ports = [
            r
            for r in net_reqs
            if covers_direction(r.get("direction"), "inbound")
            and str(r.get("port_range", "")) in ("22", "443", "80", "3389")
            and is_any_address(r.get("remote_endpoint"))
        ]
        if sl_achieved >= 1 and not wildcard_egress and not mgmt_ports:
            sl_achieved = 2
            evidence.append("No wildcard egress, management ports scoped")
        elif sl_achieved == 1:
            items = []
            if wildcard_egress:
                items.append("remove wildcard egress rules (0.0.0.0/0)")
            if mgmt_ports:
                items.append("scope management port sources (not 0.0.0.0/0)")
            missing.append(f"Restrict network rules: {', '.join(items)} (SL 2)")

        # SL 3: Data classification + management ports scoped
        has_classification = any(r.get("data_classification") for r in net_reqs)
        if sl_achieved >= 2 and has_classification:
            sl_achieved = 3
            evidence.append("Data classification present on network rules")
        elif sl_achieved == 2:
            missing.append("Add data_classification to network requirements (SL 3)")

        # SL 4: Fail-closed + all rules have purpose
        fail_closed = any(r.get("fallback_behavior") == "fail-closed" for r in net_reqs)
        all_have_purpose = all(r.get("purpose") for r in net_reqs) if net_reqs else False
        if sl_achieved >= 3 and fail_closed and all_have_purpose:
            sl_achieved = 4
            evidence.append("Fail-closed behavior + all rules documented")
        elif sl_achieved == 3:
            items = []
            if not fail_closed:
                items.append("add fallback_behavior: fail-closed")
            if not all_have_purpose:
                items.append("add purpose to all network rules")
            missing.append(f"Configure fail-closed: {', '.join(items)} (SL 4)")

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR5 CR5.1: SL {sl_achieved} achieved for Network Segmentation",
            details={
                "fr": "FR5",
                "cr": "CR5.1",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
                "network_requirements_count": len(net_reqs),
            },
        )


# ---------------------------------------------------------------------------
# FR6: Timely Response to Events (TRE)
# ---------------------------------------------------------------------------


class FR6_CR6_1_AuditLogChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 6.1: Audit Log Accessibility.

    Evaluates logging and monitoring from ObservabilityProfile.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        observability = _get_observability(inventory)

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Logging present
        log_destinations = observability.get("log_destinations", [])
        supports_remote = observability.get("supports_remote_logging", False)
        log_formats = [d["log_format"] for d in log_destinations if "log_format" in d]
        if log_destinations or supports_remote:
            sl_achieved = 1
            dest_types = [d.get("destination_type") for d in log_destinations]
            evidence.append(f"Logging configured: {dest_types or 'present'}")
        else:
            missing.append(
                "Configure logging (add log_destinations or supports_remote_logging) (SL 1)"
            )

        # SL 2: Syslog / remote logging
        has_syslog = any(
            "syslog" in d.get("destination_type", "") or d.get("log_format") == "syslog"
            for d in log_destinations
        )
        structured = "json" in log_formats
        if sl_achieved >= 1 and (has_syslog or supports_remote or structured):
            sl_achieved = 2
            evidence.append(f"Remote logging: syslog={has_syslog}, remote={supports_remote}")
        elif sl_achieved == 1:
            missing.append(
                "Enable remote logging (supports_remote_logging: true or add syslog destination) (SL 2)"
            )

        # SL 3: Alerting mechanisms + log retention
        alerting_mechanisms = observability.get("alerting_mechanisms", [])
        log_retention = observability.get("log_retention_policy")
        tamper_proof = any(d.get("tamper_proof", False) for d in log_destinations)
        has_alerting = bool(alerting_mechanisms)
        has_retention = bool(log_retention)
        if sl_achieved >= 2 and (has_alerting or has_retention or tamper_proof):
            sl_achieved = 3
            evidence.append(
                f"Alerting: {len(alerting_mechanisms)} mechanism(s), Retention: {bool(log_retention)}"
            )
        elif sl_achieved == 2:
            missing.append(
                "Add alerting mechanisms or log retention policy (alerting_mechanisms or log_retention_policy) (SL 3)"
            )

        # SL 4: Distributed tracing + alerting (comprehensive event correlation)
        # (the schema records no automated response, the other route to SL 4)
        dist_tracing = observability.get("supports_distributed_tracing", False)
        if sl_achieved >= 3 and dist_tracing and has_alerting:
            sl_achieved = 4
            evidence.append(
                f"Comprehensive monitoring: distributed_tracing={dist_tracing}, alerting={has_alerting}"
            )
        elif sl_achieved == 3:
            missing.append("Enable distributed tracing with alerting (SL 4)")

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR6 CR6.1: SL {sl_achieved} achieved for Audit Logging",
            details={
                "fr": "FR6",
                "cr": "CR6.1",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
            },
        )


class FR6_CR6_2_VulnManagementChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 6.2: Vulnerability Disclosure and Patch Management.

    Evaluates vulnerability handling from the declared compliance profile,
    VEX data and the lifecycle profile.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        compliance = _get_compliance(inventory)
        lifecycle = _get_lifecycle(inventory)

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: Disclosure policy exists
        declared_url = compliance.get("vulnerability_disclosure_policy_url")
        policy_url = declared_url if is_http_url(declared_url) else None
        if policy_url or compliance.get("security_contact"):
            sl_achieved = 1
            evidence.append(f"Vulnerability disclosure: {policy_url or 'contact present'}")
        else:
            missing.append(
                "Provide vulnerability_disclosure_policy_url or security_contact "
                "in the compliance profile (SL 1)"
            )

        # SL 2: CVE tracking + patch SLA
        cve_tracking = bool(compliance.get("cve_publication_process") or policy_url)
        patch_sla_hours = compliance.get("patch_sla_critical_hours") or compliance.get(
            "patch_sla_high_hours"
        )
        if sl_achieved >= 1 and (cve_tracking or patch_sla_hours):
            sl_achieved = 2
            found = ["CVE tracking active"] if cve_tracking else []
            if patch_sla_hours:
                found.append(f"patch SLA: {patch_sla_hours} hours")
            evidence.append(", ".join(found))
        elif sl_achieved == 1:
            missing.append(
                "Add cve_publication_process, vulnerability_disclosure_policy_url or "
                "patch_sla_critical_hours to the compliance profile (SL 2)"
            )

        # SL 3: VEX published + no KEV
        has_vex = bool(inventory.vex_ref) or bool(inventory.vex_statements)
        has_kev = (
            any(
                v.get("kev", False) or "KEV" in str(v.get("source", ""))
                for v in inventory.vex_statements
            )
            if inventory.vex_statements
            else False
        )
        if sl_achieved >= 2 and has_vex and not has_kev:
            sl_achieved = 3
            evidence.append("VEX published, no KEV vulnerabilities")
        elif sl_achieved == 2:
            items = []
            if not has_vex:
                items.append("publish a VEX document")
            if has_kev:
                items.append("remediate KEV (Known Exploited Vulnerabilities)")
            if items:
                missing.append(f"{', '.join(items).capitalize()} (SL 3)")
            else:
                missing.append("Publish VEX with no KEV vulnerabilities (SL 3)")

        # SL 4: Coordinated disclosure + automated updates
        iso_29147 = compliance.get("iso_29147_compliant") is True
        window_days = compliance.get("coordinated_disclosure_window_days")
        coordinated = iso_29147 or bool(window_days)
        auto_update = "automatic" in lifecycle.get("update_mechanism", "")
        if sl_achieved >= 3 and coordinated and auto_update:
            sl_achieved = 4
            route = "ISO 29147" if iso_29147 else f"{window_days}-day disclosure window"
            evidence.append(f"Coordinated disclosure ({route}) + automated updates")
        elif sl_achieved == 3:
            items = []
            if not coordinated:
                items.append(
                    "coordinated disclosure (iso_29147_compliant: true or "
                    "coordinated_disclosure_window_days)"
                )
            if not auto_update:
                items.append("automated updates (update_mechanism: automatic)")
            missing.append(f"Add {' and '.join(items)} (SL 4)")

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR6 CR6.2: SL {sl_achieved} achieved for Vulnerability Management",
            details={
                "fr": "FR6",
                "cr": "CR6.2",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
            },
        )


# ---------------------------------------------------------------------------
# FR7: Resource Availability (RA)
# ---------------------------------------------------------------------------


class FR7_CR7_1_ResourceAvailabilityChecker(ControlChecker):
    """
    IEC 62443-4-2 CR 7.1: Resource Availability and DoS Protection.

    Evaluates availability mechanisms from mixed profiles.
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        lifecycle = _get_lifecycle(inventory)
        connectivity = _get_connectivity(inventory)
        physical = _get_physical(inventory)
        net_reqs = connectivity.get("network_requirements", [])

        sl_achieved = 0
        evidence = []
        missing = []

        # SL 1: EOL date defined
        eol = lifecycle.get("eol_date")
        if eol:
            sl_achieved = 1
            evidence.append(f"EOL date defined: {eol}")
        else:
            missing.append("Define end-of-life date (eol_date in lifecycle profile) (SL 1)")

        # SL 2: Connection limits + fallback behavior
        has_limits = any(r.get("max_connections") for r in net_reqs)
        has_fallback = any(r.get("fallback_behavior") for r in net_reqs)
        if sl_achieved >= 1 and (has_limits or has_fallback):
            sl_achieved = 2
            evidence.append(f"Connection limits: {has_limits}, Fallback behavior: {has_fallback}")
        elif sl_achieved == 1:
            missing.append(
                "Add connection limits (max_connections) or fallback behavior to network rules (SL 2)"
            )

        # SL 3: Graceful degradation (the schema records no rate limiting)
        graceful = any(r.get("fallback_behavior") in ("degrade", "fail-closed") for r in net_reqs)
        if sl_achieved >= 2 and graceful:
            sl_achieved = 3
            evidence.append(f"Graceful degradation: {graceful}")
        elif sl_achieved == 2:
            missing.append(
                "Add graceful degradation (fallback_behavior: degrade or fail-closed) (SL 3)"
            )

        # SL 4: Physical tamper detection + redundancy. The schema records no
        # redundancy, so no artifact reaches SL 4 here yet.
        tamper = physical.get("has_tamper_detection", False)
        if sl_achieved >= 3 and tamper:
            evidence.append(f"Tamper detection: {tamper}")
            missing.append("Add redundancy support for full SL 4 (SL 4)")
        elif sl_achieved == 3:
            missing.append(
                "Add physical tamper detection (has_tamper_detection: true) and redundancy (SL 4)"
            )

        return self._create_result(
            status=CheckResult.PASS if sl_achieved > 0 else CheckResult.FAIL,
            message=f"FR7 CR7.1: SL {sl_achieved} achieved for Resource Availability",
            details={
                "fr": "FR7",
                "cr": "CR7.1",
                "sl_achieved": sl_achieved,
                "evidence": evidence,
                "missing": missing,
            },
        )


# ---------------------------------------------------------------------------
# Registry: Maps control IDs to checker classes
# ---------------------------------------------------------------------------

IEC62443_SL_CHECKERS: dict[str, type[ControlChecker]] = {
    "TF-SL-FR1-CR1.1": FR1_CR1_1_HumanAuthChecker,
    "TF-SL-FR1-CR1.2": FR1_CR1_2_DeviceIdentityChecker,
    "TF-SL-FR2-CR2.1": FR2_CR2_1_AuthorizationChecker,
    "TF-SL-FR3-CR3.1": FR3_CR3_1_CommunicationIntegrityChecker,
    "TF-SL-FR3-CR3.2": FR3_CR3_2_SystemIntegrityChecker,
    "TF-SL-FR4-CR4.1": FR4_CR4_1_ConfidentialityChecker,
    "TF-SL-FR5-CR5.1": FR5_CR5_1_NetworkSegmentationChecker,
    "TF-SL-FR6-CR6.1": FR6_CR6_1_AuditLogChecker,
    "TF-SL-FR6-CR6.2": FR6_CR6_2_VulnManagementChecker,
    "TF-SL-FR7-CR7.1": FR7_CR7_1_ResourceAvailabilityChecker,
}
