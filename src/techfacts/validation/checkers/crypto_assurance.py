# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Control checkers for TF_CRYPTO_ASSURANCE_V1 baseline.

This baseline validates cryptographic posture from CBOM data, enforcing:
- No weak/deprecated ciphers (RC4, 3DES, MD5, SHA1)
- Minimum key sizes (RSA-2048, AES-128, ECC-256)
- Certificate expiration monitoring (90-day threshold)
- Quantum-safe cryptography awareness
- Secure key storage (HSM/TPM, not filesystem)

All checks are BOM-based (static validation) - no runtime access required.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from techfacts.parsers.cbom_parser import CbomParser
from techfacts.validation.engine import CheckResult, ControlChecker

if TYPE_CHECKING:
    from techfacts.validation.engine import ControlCheckResult
    from techfacts.validation.file_loaders import SystemInventory


def _unreadable_cbom(
    checker: ControlChecker, cbom_path: str, status: CheckResult = CheckResult.MANUAL
) -> ControlCheckResult | None:
    """A result for a CBOM the parser cannot read, or None when it can.

    CbomParser returns no findings for a file it cannot read, which would
    pass "no weak ciphers" and "no expiring certificates" on a missing file.
    """
    problem = CbomParser.read_problem(cbom_path)
    if problem is None:
        return None
    return checker._create_result(
        status=status,
        message=f"Cannot read the CBOM: {problem}",
        details={
            "cbom_ref": cbom_path,
            "guidance": "Check the CBOM path in bom_references and that the file is CycloneDX JSON",
        },
    )


class NoWeakCiphersChecker(ControlChecker):
    """
    TF-CRYPTO-001: No Weak or Deprecated Ciphers

    Validates that device does not use cryptographically broken algorithms:
    - DES (56-bit key, broken in 1997)
    - 3DES (deprecated by NIST in 2023)
    - RC4 (stream cipher with known biases)
    - MD5 (hash collision attacks feasible)
    - SHA1 (deprecated for signatures - SHAttered attack)
    - RSA-1024 (factorable by nation-states)
    - NULL ciphers (no encryption)

    Data Source: CBOM cryptographic components
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for weak ciphers in CBOM."""
        cbom_path = inventory.cbom_ref

        if not cbom_path:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No CBOM provided - cannot validate cryptographic algorithms",
                details={
                    "guidance": "Provide CBOM file with cryptographic asset inventory",
                    "remediation": "Generate CBOM using syft, trivy, or cdxgen with crypto analysis",
                },
            )

        if unreadable := _unreadable_cbom(self, cbom_path):
            return unreadable

        # Use CbomParser to extract weak ciphers
        weak_ciphers = CbomParser.get_weak_ciphers(cbom_path)

        if not weak_ciphers:
            return self._create_result(
                status=CheckResult.PASS,
                message="No weak or deprecated ciphers detected in CBOM",
                details={
                    "cbom_ref": cbom_path,
                    "validation_method": "NIST deprecated algorithm list",
                },
            )

        # Failure - weak ciphers found
        return self._create_result(
            status=CheckResult.FAIL,
            message=f"Found {len(weak_ciphers)} weak/deprecated cipher(s)",
            details={
                "weak_ciphers": weak_ciphers,
                "severity": "CRITICAL - Cryptographically broken algorithms in use",
                "remediation": "Replace with modern alternatives: AES-256, RSA-2048+, SHA-256+, TLS 1.3",
                "nist_reference": "NIST SP 800-131A Rev. 2 (Deprecated Algorithms)",
            },
        )


class MinimumKeySizesChecker(ControlChecker):
    """
    TF-CRYPTO-002: Minimum Key Sizes

    Enforces industry-standard minimum key sizes:
    - Symmetric: AES-128 minimum (128-bit block ciphers)
    - Asymmetric: RSA-2048 minimum (2048-bit keys)
    - ECC: P-256 minimum (256-bit elliptic curves)
    - Hash: SHA-256 minimum (256-bit digests)

    Rationale: NIST recommends these sizes for 2030+ security margin.
    Smaller keys are vulnerable to brute-force or cryptanalysis.

    Data Source: CBOM algorithm properties (parameterSetIdentifier, key sizes)
    """

    MINIMUM_KEY_SIZES = {
        "symmetric": 128,  # AES-128, ChaCha20
        "asymmetric": 2048,  # RSA-2048, DH-2048
        "ecc": 256,  # P-256, Curve25519
        "hash": 256,  # SHA-256, SHA3-256
    }

    # CycloneDX algorithmProperties.primitive values of symmetric ciphers
    SYMMETRIC_PRIMITIVES = {"symmetric", "block-cipher", "stream-cipher", "ae"}
    EC_NAME_MARKERS = ("ecdsa", "ecdh", "ecc", "ed25519", "x25519", "curve25519", "ed448")

    def _minimum_size(self, key_info: dict) -> int | None:
        """Minimum key size for one CBOM entry, or None for a type this control skips.

        An elliptic curve key (one with a curve, or an EC algorithm name) gets
        the ECC minimum. "asymmetric" contains "symmetric", so the type is
        compared whole, never by substring.
        """
        alg_type = (key_info.get("type") or "").lower()
        name = key_info["algorithm"].lower()
        if (
            key_info.get("curve")
            or "ecc" in alg_type
            or "elliptic" in alg_type
            or any(marker in name for marker in self.EC_NAME_MARKERS)
        ):
            return self.MINIMUM_KEY_SIZES["ecc"]
        if alg_type == "asymmetric" or "rsa" in name:
            return self.MINIMUM_KEY_SIZES["asymmetric"]
        if alg_type in self.SYMMETRIC_PRIMITIVES:
            return self.MINIMUM_KEY_SIZES["symmetric"]
        if alg_type == "hash":
            return self.MINIMUM_KEY_SIZES["hash"]
        return None

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check key sizes meet minimum requirements."""
        cbom_path = inventory.cbom_ref

        if not cbom_path:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No CBOM provided - cannot validate key sizes",
                details={"guidance": "Provide CBOM with cryptographic algorithm details"},
            )

        if unreadable := _unreadable_cbom(self, cbom_path):
            return unreadable

        # Extract key sizes from CBOM
        key_sizes = CbomParser.get_key_sizes(cbom_path)

        if not key_sizes:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No key size data in CBOM - manual verification required",
                details={
                    "guidance": "Ensure CBOM includes algorithmProperties.parameterSetIdentifier"
                },
            )

        # Check for undersized keys
        violations = []

        for key_info in key_sizes:
            algorithm = key_info["algorithm"]
            key_size = key_info["key_size"]
            alg_type = key_info["type"]

            min_size = self._minimum_size(key_info)
            if min_size is None:
                continue  # Unknown type, skip

            if key_size < min_size:
                violations.append(
                    {
                        "algorithm": algorithm,
                        "key_size": key_size,
                        "minimum_required": min_size,
                        "type": alg_type,
                    }
                )

        if violations:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Found {len(violations)} algorithm(s) with inadequate key size",
                details={
                    "violations": violations,
                    "severity": "HIGH - Inadequate cryptographic strength",
                    "remediation": "Upgrade to minimum key sizes: RSA-2048, AES-128, ECC-256, SHA-256",
                    "nist_reference": "NIST SP 800-57 Part 1 Rev. 5 (Key Management)",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {len(key_sizes)} cryptographic algorithm(s) meet minimum key size requirements",
            details={"validated_algorithms": len(key_sizes), "cbom_ref": cbom_path},
        )


class CertificateExpirationChecker(ControlChecker):
    """
    TF-CRYPTO-003: Certificate Expiration Monitoring

    Validates that no certificates are expired or expiring within 90 days.

    Rationale: Expired certificates cause service outages and prevent TLS connections.
    90-day threshold allows time for renewal and deployment.

    Data Source: CBOM certificateProperties (notValidBefore/notValidAfter)
    """

    DEFAULT_THRESHOLD_DAYS = 90

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for expiring certificates."""
        cbom_path = inventory.cbom_ref

        if not cbom_path:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No CBOM provided - cannot validate certificate expiration",
                details={"guidance": "Provide CBOM with certificate inventory"},
            )

        if unreadable := _unreadable_cbom(self, cbom_path):
            return unreadable

        # Extract expiring certificates
        expiring = CbomParser.get_expiring_certificates(
            cbom_path, days_threshold=self.DEFAULT_THRESHOLD_DAYS
        )

        if not expiring:
            return self._create_result(
                status=CheckResult.PASS,
                message="No certificates expiring within 90 days",
                details={"threshold_days": self.DEFAULT_THRESHOLD_DAYS, "cbom_ref": cbom_path},
            )

        # Check for already expired certificates
        expired = [cert for cert in expiring if cert["expired"]]
        expiring_soon = [cert for cert in expiring if not cert["expired"]]

        if expired:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Found {len(expired)} EXPIRED certificate(s)",
                details={
                    "expired_certificates": expired,
                    "expiring_soon": expiring_soon,
                    "severity": "CRITICAL - Expired certificates will break TLS connections",
                    "remediation": "Renew expired certificates immediately",
                },
            )

        # Warning for expiring soon
        return self._create_result(
            status=CheckResult.MANUAL,
            message=f"Found {len(expiring_soon)} certificate(s) expiring within {self.DEFAULT_THRESHOLD_DAYS} days",
            details={
                "expiring_soon": expiring_soon,
                "threshold_days": self.DEFAULT_THRESHOLD_DAYS,
                "guidance": "Renew certificates before expiration to avoid service disruption",
            },
        )


class QuantumSafeCryptographyChecker(ControlChecker):
    """
    TF-CRYPTO-004: Quantum-Safe Cryptography Awareness

    Validates awareness of quantum computing threat to current cryptography.

    NIST Quantum Security Levels:
    - Level 0: No quantum resistance (RSA-2048, ECDSA P-256) ❌
    - Level 1: 128-bit security (AES-128, SHA-256) ✅
    - Level 3: 256-bit security (AES-256, SHA-512) ✅
    - Level 5: Post-quantum algorithms (Kyber, Dilithium, SPHINCS+) ✅✅

    This check identifies quantum-vulnerable algorithms (RSA, ECDSA) and
    recommends migration to post-quantum cryptography (PQC).

    Rationale: NIST expects quantum computers capable of breaking RSA-2048
    by 2030-2035. Devices with 10+ year lifecycles need PQC migration plans.

    Data Source: CBOM algorithmProperties.nistQuantumSecurityLevel
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check for quantum-vulnerable algorithms."""
        cbom_path = inventory.cbom_ref

        if not cbom_path:
            return self._create_result(
                status=CheckResult.INFO,
                message="No CBOM provided - quantum-safety assessment unavailable",
                details={"guidance": "Provide CBOM with NIST quantum security level metadata"},
            )

        if unreadable := _unreadable_cbom(self, cbom_path, CheckResult.INFO):
            return unreadable

        # Extract quantum security levels
        quantum_levels = CbomParser.get_quantum_security_level(cbom_path)

        if not quantum_levels:
            return self._create_result(
                status=CheckResult.INFO,
                message="No quantum security level data in CBOM",
                details={"guidance": "This is informational only - quantum threat assessment"},
            )

        # Count quantum-vulnerable algorithms
        vulnerable = [alg for alg in quantum_levels if alg.get("quantum_vulnerable", False)]
        quantum_safe = [alg for alg in quantum_levels if alg.get("quantum_safe", False)]

        if vulnerable:
            return self._create_result(
                status=CheckResult.INFO,
                message=f"Found {len(vulnerable)} quantum-vulnerable algorithm(s) (informational)",
                details={
                    "quantum_vulnerable": vulnerable,
                    "quantum_safe": quantum_safe,
                    "guidance": "RSA/ECDSA are vulnerable to quantum attacks (Shor's algorithm)",
                    "recommendation": "Plan migration to NIST post-quantum algorithms (Kyber, Dilithium)",
                    "timeline": "NIST expects quantum threat by 2030-2035",
                    "nist_reference": "NIST IR 8413 - Status Report on PQC",
                },
            )

        return self._create_result(
            status=CheckResult.INFO,
            message=f"All {len(quantum_levels)} algorithm(s) are quantum-resistant",
            details={
                "quantum_safe": quantum_safe,
                "guidance": "Device uses quantum-safe cryptography",
            },
        )


class SecureKeyStorageChecker(ControlChecker):
    """
    TF-CRYPTO-005: Secure Key Storage

    Validates that cryptographic keys are stored in hardware security modules,
    not in filesystem or environment variables.

    Secure storage:
    - Hardware Security Module (HSM)
    - Trusted Platform Module (TPM)
    - Secure Enclave (Apple T2/M1)
    - Cloud Key Management Service (AWS KMS, Azure Key Vault)

    Insecure storage:
    - Filesystem (plaintext config files)
    - Environment variables (visible in process list)
    - Application memory (extractable via memory dump)

    Data Source: CBOM component properties or descriptions mentioning key storage
    """

    def check(self, inventory: SystemInventory) -> ControlCheckResult:
        """Check key storage mechanisms."""
        cbom_path = inventory.cbom_ref

        if not cbom_path:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No CBOM provided - cannot validate key storage",
                details={"guidance": "Provide CBOM with key storage metadata"},
            )

        if unreadable := _unreadable_cbom(self, cbom_path):
            return unreadable

        # Extract key storage locations
        storage_locations = CbomParser.get_key_storage_locations(cbom_path)

        if not storage_locations:
            return self._create_result(
                status=CheckResult.MANUAL,
                message="No key storage information in CBOM - manual verification required",
                details={
                    "guidance": "Document key storage mechanisms (HSM, TPM, KMS) in CBOM properties"
                },
            )

        # Check for insecure storage
        insecure = [loc for loc in storage_locations if not loc["secure"]]
        secure = [loc for loc in storage_locations if loc["secure"]]

        if insecure:
            return self._create_result(
                status=CheckResult.FAIL,
                message=f"Found {len(insecure)} key(s) in insecure storage",
                details={
                    "insecure_storage": insecure,
                    "secure_storage": secure,
                    "severity": "HIGH - Keys extractable from filesystem/memory",
                    "remediation": "Migrate keys to HSM, TPM, or cloud KMS",
                    "nist_reference": "NIST SP 800-57 Part 2 (Key Storage)",
                },
            )

        return self._create_result(
            status=CheckResult.PASS,
            message=f"All {len(secure)} key(s) stored in secure hardware",
            details={"secure_storage": secure, "cbom_ref": cbom_path},
        )
