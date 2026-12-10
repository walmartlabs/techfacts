# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Control checkers for the TF_CORE_V1 baseline.

Static file-based validation using SystemInventory.
Validates from pre-generated SBOM/VEX files without requiring Docker/root access.

Active checkers:
    - UpdateMechanismChecker (TF-CORE-007): Software update mechanism validation
    - VulnerabilityDisclosureChecker (TF-CORE-009): Vulnerability disclosure policy check
"""

from typing import TYPE_CHECKING, Any

from pydantic import HttpUrl, TypeAdapter, ValidationError

from techfacts.validation.engine import CheckResult, ControlChecker, ControlCheckResult
from techfacts.validation.file_loaders import parse_yes_no, template_profiles, template_section

if TYPE_CHECKING:
    from techfacts.validation.file_loaders import SystemInventory

_HTTP_URL = TypeAdapter(HttpUrl)


def is_http_url(value: Any) -> bool:
    """Whether ``value`` passes the artifact's ``HttpUrl`` validation.

    tf-generate leaves an invalid ``vulnerability_disclosure_policy_url`` out of
    the artifact, so a checker must not count it either.
    """
    if not isinstance(value, str):
        return False
    try:
        _HTTP_URL.validate_python(value)
    except ValidationError:
        return False
    return True


class UpdateMechanismChecker(ControlChecker):
    """
    TF-CORE-007: Software Update Mechanism

    Checks for presence of OTA update mechanism and signature verification.
    Enhanced to validate cryptographic signature verification is enabled.
    """

    # Common update mechanisms and their config paths
    UPDATE_SYSTEMS = {
        "swupdate": {
            "config": "/etc/swupdate.cfg",
            "signature_keys": ["public-key", "pubkey", "verification"],
        },
        "mender": {
            "config": "/etc/mender/mender.conf",
            "signature_keys": ["ArtifactVerifyKey", "ServerCertificate"],
        },
        "rauc": {
            "config": "/etc/rauc/system.conf",
            "signature_keys": ["keyring", "certificate"],
        },
        "fwupd": {
            "config": "/etc/fwupd/remotes.d/",
            "signature_keys": ["SignatureKey", "Keyring"],
        },
        "ostree": {
            "config": "/etc/ostree/remotes.d/",
            "signature_keys": ["gpgkeypath", "gpgverify"],
        },
    }

    # Vendor template update_mechanism values that indicate OTA support
    TEMPLATE_UPDATE_MECHANISMS = {
        "automatic_update",
        "manual_update",
        "ota",
        "ota_signed",
        "apt",
        "yum",
        "container_update",
        "a_b_partition",
    }

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        """Check for update mechanism using vendor template, MBOM, and SBOM data."""
        # FIRST: Check vendor template declarations (lifecycle.update_mechanism),
        # read from the lifecycle profile the artifact holds
        lifecycle_decl = template_section(
            template_profiles(inventory.vendor_declarations or {}), "lifecycle"
        )

        template_mechanism = lifecycle_decl.get("update_mechanism")
        template_rollback = lifecycle_decl.get("rollback_supported", False)

        # Also check control params (injected by runner)
        if not template_mechanism:
            template_mechanism = self.control.params.get("update_mechanism")
            template_rollback = self.control.params.get("rollback_supported", False)

        # If vendor declares update mechanism in template, validate it
        if template_mechanism:
            is_signed = "sign" in str(template_mechanism).lower() or template_mechanism in {
                "automatic_update",
                "ota_signed",
                "a_b_partition",
            }
            details: dict = {
                "update_mechanism": template_mechanism,
                "rollback_supported": template_rollback,
                "data_source": "Vendor template declaration",
                "signed_updates_inferred": is_signed,
            }
            if is_signed:
                return self._create_result(
                    status=CheckResult.PASS,
                    message=f"Update mechanism declared: {template_mechanism} (signed updates inferred)",
                    details=details,
                )
            else:
                return self._create_result(
                    status=CheckResult.MANUAL,
                    message=f"Update mechanism declared: {template_mechanism} — verify signature verification is enabled",
                    details=details,
                )

        # SECOND: Check MBOM for update workflows
        update_workflows = []
        if inventory.profile_data:
            lifecycle = inventory.profile_data.get("lifecycle", {})
            supply_chain = lifecycle.get("supply_chain", {})
            workflows = supply_chain.get("workflows", [])

            for workflow in workflows:
                task_types = workflow.get("taskTypes", [])
                if any(task in ["update", "deploy", "release"] for task in task_types):
                    update_workflows.append(workflow)

        # THIRD: Check SBOM for update mechanism packages
        found_mechanisms = []
        if inventory.sbom_summary:
            components = inventory.sbom_summary.get("components", [])
            for comp in components:
                comp_name = comp.get("name", "").lower()
                for service, _config in self.UPDATE_SYSTEMS.items():
                    if service in comp_name:
                        found_mechanisms.append(
                            {
                                "name": service,
                                "version": comp.get("version"),
                                "purl": comp.get("purl"),
                            }
                        )
                        break

        if not found_mechanisms and not update_workflows:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No update mechanism in template, SBOM, or MBOM — manual verification required",
                details={
                    "guidance": "Declare update_mechanism in template lifecycle section, or provide MBOM with update workflows, or include update packages in SBOM",
                    "severity": "HIGH - Update mechanism is critical for security patches",
                    "data_source": "Template + SBOM + MBOM analysis",
                },
            )

        # Validate signature verification from MBOM workflows
        signature_verified = False
        if update_workflows:
            for workflow in update_workflows:
                steps = workflow.get("steps", [])
                # Check for signature verification steps
                for step in steps:
                    step_name = step.get("name", "").lower()
                    command = step.get("command", "").lower()
                    if (
                        "sign" in step_name
                        or "verify" in step_name
                        or "gpg" in command
                        or "signature" in command
                    ):
                        signature_verified = True
                        break

        # Build signature verification details
        signature_verification = {}
        for mechanism in found_mechanisms:
            mech_name = mechanism["name"]
            signature_verification[mech_name] = {
                "found_in_sbom": True,
                "version": mechanism.get("version"),
                "signature_enabled": signature_verified,  # From MBOM workflows
            }

        # Determine result based on signature verification
        verified_mechanisms = [
            m for m, info in signature_verification.items() if info.get("signature_enabled") is True
        ]
        _unverified_mechanisms = [
            m
            for m, info in signature_verification.items()
            if info.get("signature_enabled") in [False, "UNKNOWN"]
        ]

        if verified_mechanisms or (found_mechanisms and signature_verified):
            return self._create_result(
                status=CheckResult.PASS,
                message="Update mechanism(s) with signature verification detected",
                details={
                    "mechanisms_in_sbom": found_mechanisms,
                    "workflows_in_mbom": len(update_workflows),
                    "signature_verified": signature_verified,
                    "signature_details": signature_verification,
                    "data_source": "SBOM packages + MBOM workflows",
                },
            )

        if found_mechanisms and not signature_verified:
            return self._create_result(
                status=CheckResult.MANUAL,
                message=f"Update mechanism(s) found but signature verification not confirmed: {', '.join([m['name'] for m in found_mechanisms])}",
                details={
                    "mechanisms": found_mechanisms,
                    "signature_details": signature_verification,
                    "data_source": "SBOM + MBOM analysis",
                    "guidance": "Provide MBOM with signature verification steps in update workflows or verify signature validation is enabled in update system configuration",
                },
            )

        # Found workflows but no SBOM packages
        return self._create_result(
            status=CheckResult.MANUAL,
            message=f"Update workflow(s) detected in MBOM: {len(update_workflows)} - manual verification of signature validation required",
            details={
                "workflows_found": len(update_workflows),
                "signature_verified": signature_verified,
                "data_source": "MBOM workflows",
                "guidance": "Verify update mechanism uses cryptographic signature verification (Ed25519, RSA, ECDSA) before applying updates",
            },
        )


class VulnerabilityDisclosureChecker(ControlChecker):
    """
    TF-CORE-009: Vulnerability Disclosure Policy

    Reads the disclosure fields of the compliance profile the vendor template
    declares (``security_profiles.compliance``). Without any of them the
    control needs manual verification.

    Pass criteria:
    - security_contact present (PSIRT or security team)
    - a valid vulnerability_disclosure_policy_url, or iso_29147_compliant is true
    """

    def check(self, inventory: "SystemInventory") -> "ControlCheckResult":
        """Check the vulnerability disclosure fields the vendor declares."""
        compliance = inventory.declared_profile("compliance")
        contact = compliance.get("security_contact")
        declared_url = compliance.get("vulnerability_disclosure_policy_url")
        policy_url = declared_url if is_http_url(declared_url) else None
        iso_29147 = parse_yes_no(compliance.get("iso_29147_compliant")) is True
        pgp_key = compliance.get("pgp_key_id")

        if not (contact or declared_url or iso_29147 or pgp_key):
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No vulnerability disclosure data in vendor template; manual verification required",
                details={
                    "guidance": "Add security_contact and vulnerability_disclosure_policy_url "
                    "to security_profiles.compliance in the vendor template",
                    "requirements": [
                        "Published security contact (email, web form, or bug bounty)",
                        "Process for receiving vulnerability reports",
                        "Expected response timeframe",
                    ],
                },
            )

        # Must have a security contact
        if not contact:
            return self._create_result(
                status=CheckResult.FAIL,
                message="Vulnerability disclosure declared without security_contact (PSIRT contact required)",
                details={
                    "missing": "security_contact",
                    "guidance": "Add security_contact (PSIRT or security team) to security_profiles.compliance",
                },
            )

        # Must have at least one disclosure mechanism
        if not (policy_url or iso_29147):
            manual_details: dict[str, Any] = {
                "security_contact": contact,
                "guidance": "Add vulnerability_disclosure_policy_url (security.txt or VDP page) "
                "or iso_29147_compliant: true to security_profiles.compliance",
            }
            if declared_url:
                manual_details["invalid_policy_url"] = declared_url
            return self._create_result(
                status=CheckResult.MANUAL,
                message=f"Security contact declared ({contact}) but no disclosure policy URL or ISO 29147 attestation",
                details=manual_details,
            )

        # Full pass
        details: dict[str, Any] = {
            "security_contact": contact,
            "vulnerability_disclosure_policy_url": policy_url,
            "iso_29147_compliant": iso_29147,
        }
        if pgp_key:
            details["pgp_key_id"] = pgp_key
            details["encrypted_reporting"] = True

        return self._create_result(
            status=CheckResult.PASS,
            message="Vulnerability disclosure policy verified from vendor template",
            details=details,
        )
