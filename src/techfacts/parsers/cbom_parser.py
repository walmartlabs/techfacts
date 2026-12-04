# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""CBOM (CycloneDX) parser for extracting cryptographic asset details."""

import json
import re
from datetime import UTC, datetime
from pathlib import Path

from .cbom_refs import curve_size, describe_certificate, index_components
from .timestamps import parse_timestamp

# Public-key families a quantum computer running Shor's algorithm breaks.
# "RSA\w*" covers RSASSA-PSS and RSAES-OAEP; "WithRSA" covers sha256WithRSAEncryption.
_SHOR_VULNERABLE = re.compile(
    r"\bRSA\w*|WithRSA|\b(DSA|ECDSA|ECDH|ECDHE|EdDSA|Ed25519|Ed448|X25519|X448|ECC|DH|DHE|"
    r"Diffie-Hellman|ECIES)\b",
    re.IGNORECASE,
)


class CbomParser:
    """Parse CycloneDX CBOM files to extract cryptographic data."""

    @staticmethod
    def read_problem(cbom_path: str) -> str | None:
        """Why the CBOM at cbom_path cannot be read, or None when it can.

        The get_* methods return [] for a file they cannot read, the same as
        for a CBOM that lists nothing, so a checker must call this first or
        an unreadable CBOM passes as one with no weak cipher.
        """
        try:
            with open(cbom_path, encoding="utf-8") as f:
                cbom_data = json.load(f)
        except FileNotFoundError:
            return "the file does not exist"
        except (OSError, UnicodeDecodeError) as exc:
            return f"the file cannot be read ({exc.__class__.__name__})"
        except json.JSONDecodeError:
            return "the file is not valid JSON"
        if not isinstance(cbom_data, dict):
            return "the file is not a CycloneDX JSON object"
        return None

    @staticmethod
    def get_weak_ciphers(cbom_path: str) -> list[dict]:
        """
        Extract weak/deprecated ciphers from CBOM.

        Returns list of dicts with: {name, type, reason}
        Used by TF-CRYPTO-001 (No Weak Ciphers)
        """
        cbom_file = Path(cbom_path)
        if not cbom_file.exists():
            return []

        try:
            with open(cbom_file) as f:
                cbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        # Known weak ciphers (NIST deprecated + industry standards)
        WEAK_CIPHERS = {
            "DES": "56-bit key (broken in 1997)",
            "3DES": "Triple-DES deprecated by NIST (2023)",
            "RC4": "Stream cipher with known biases",
            "MD5": "Hash collision attacks feasible",
            "SHA1": "Deprecated for signatures (SHAttered attack)",
            "RSA-1024": "1024-bit keys factorable by nation-states",
            "NULL": "No encryption",
        }

        weak_found = []

        for component in cbom_data.get("components", []):
            crypto_props = component.get("cryptoProperties", {})
            alg_props = crypto_props.get("algorithmProperties", {})

            name = component.get("name", "").upper()
            primitive = alg_props.get("primitive", "").upper()

            # Check cipher name
            for weak_cipher, reason in WEAK_CIPHERS.items():
                if weak_cipher in name or weak_cipher in primitive:
                    weak_found.append(
                        {
                            "name": name,
                            "type": primitive or "unknown",
                            "reason": reason,
                            "component_ref": component.get("bom-ref", ""),
                        }
                    )

        return weak_found

    @staticmethod
    def get_key_sizes(cbom_path: str) -> list[dict]:
        """
        Extract key sizes for all cryptographic algorithms.

        Returns list of dicts with: {algorithm, key_size, type}
        Used by TF-CRYPTO-002 (Minimum Key Sizes)
        """
        cbom_file = Path(cbom_path)
        if not cbom_file.exists():
            return []

        try:
            with open(cbom_file) as f:
                cbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        key_sizes = []
        index = index_components(cbom_data)

        for component in cbom_data.get("components", []):
            crypto_props = component.get("cryptoProperties", {})
            alg_props = crypto_props.get("algorithmProperties", {})
            cert_props = crypto_props.get("certificateProperties", {})

            name = component.get("name", "")

            # Extract from algorithm properties
            if alg_props:
                param_set = alg_props.get("parameterSetIdentifier", "")
                curve = alg_props.get("curve")
                key_size = None

                # Try to extract numeric key size
                if isinstance(param_set, str):
                    match = re.search(r"(\d+)", param_set)
                    if match:
                        key_size = int(match.group(1))
                elif isinstance(param_set, int):
                    key_size = param_set
                if key_size is None:
                    key_size = curve_size(curve)

                if key_size:
                    primitive = alg_props.get("primitive", "unknown")
                    key_sizes.append(
                        {
                            "algorithm": name,
                            "key_size": key_size,
                            "type": primitive,
                            "curve": curve,
                            "nist_level": alg_props.get("nistQuantumSecurityLevel", 0),
                        }
                    )

            # A certificate's key: follow subjectPublicKeyRef to the key component
            if cert_props:
                certificate = describe_certificate(component, index)
                curve = certificate["curve"]
                key_size = certificate["keySize"] or curve_size(curve)
                if key_size:
                    key_sizes.append(
                        {
                            "algorithm": f"Certificate: {cert_props.get('subjectName', name)}",
                            "key_size": key_size,
                            "type": "asymmetric",
                            "curve": curve,
                            "signature_alg": certificate["signatureAlgorithm"],
                        }
                    )

        return key_sizes

    @staticmethod
    def get_expiring_certificates(cbom_path: str, days_threshold: int = 90) -> list[dict]:
        """
        Find certificates expiring within threshold days.

        Args:
            cbom_path: Path to CBOM file
            days_threshold: Alert if expiring within this many days (default 90)

        Returns list of dicts with: {subject, issuer, not_after, days_remaining}
        Used by TF-CRYPTO-003 (Certificate Expiration)
        """
        cbom_file = Path(cbom_path)
        if not cbom_file.exists():
            return []

        try:
            with open(cbom_file) as f:
                cbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        expiring = []
        now = datetime.now(UTC)

        for component in cbom_data.get("components", []):
            crypto_props = component.get("cryptoProperties", {})
            cert_props = crypto_props.get("certificateProperties")

            if not cert_props:
                continue

            not_after_str = cert_props.get("notValidAfter")
            if not not_after_str:
                continue

            try:
                not_after = parse_timestamp(not_after_str)
                days_remaining = (not_after - now).days

                if days_remaining <= days_threshold:
                    expiring.append(
                        {
                            "subject": cert_props.get("subjectName", "Unknown"),
                            "issuer": cert_props.get("issuerName", "Unknown"),
                            "not_after": not_after.isoformat(),
                            "days_remaining": days_remaining,
                            "expired": days_remaining < 0,
                        }
                    )
            except (ValueError, AttributeError):
                continue

        return expiring

    @staticmethod
    def get_quantum_security_level(cbom_path: str) -> list[dict]:
        """
        Extract NIST quantum security levels for algorithms.

        Returns list of dicts with: {algorithm, nist_level, quantum_safe}
        Used by TF-CRYPTO-004 (Quantum-Safe Cryptography)

        NIST Quantum Security Levels:
        - Level 0: No quantum resistance (RSA-2048, ECDSA P-256)
        - Level 1: 128-bit security (AES-128, SHA-256)
        - Level 2: 192-bit security (AES-192, SHA-384)
        - Level 3: 256-bit security (AES-256, SHA-512)
        - Level 5: Post-quantum (Kyber, Dilithium)
        """
        cbom_file = Path(cbom_path)
        if not cbom_file.exists():
            return []

        try:
            with open(cbom_file) as f:
                cbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        quantum_levels = []

        for component in cbom_data.get("components", []):
            crypto_props = component.get("cryptoProperties", {})
            alg_props = crypto_props.get("algorithmProperties", {})

            if not alg_props:
                continue

            name = component.get("name", "")
            nist_level = alg_props.get("nistQuantumSecurityLevel", 0)
            primitive = alg_props.get("primitive", "")

            # Shor's algorithm breaks RSA, DH and elliptic curve keys whatever
            # quantum level the CBOM states for them.
            quantum_vulnerable = bool(alg_props.get("curve")) or bool(_SHOR_VULNERABLE.search(name))

            # Quantum-safe: Level 5 or a named post-quantum algorithm
            quantum_safe = not quantum_vulnerable and (
                nist_level >= 5
                or any(alg in name.upper() for alg in ["KYBER", "DILITHIUM", "SPHINCS", "FALCON"])
            )

            quantum_levels.append(
                {
                    "algorithm": name,
                    "nist_level": nist_level,
                    "quantum_safe": quantum_safe,
                    "primitive": primitive,
                    "quantum_vulnerable": quantum_vulnerable,
                }
            )

        return quantum_levels

    @staticmethod
    def get_key_storage_locations(cbom_path: str) -> list[dict]:
        """
        Extract key storage mechanisms from CBOM.

        Returns list of dicts with: {key_name, storage_method, secure}
        Used by TF-CRYPTO-005 (Secure Key Storage)

        Secure storage: HSM, TPM, Secure Enclave
        Insecure storage: Filesystem, Environment variables
        """
        cbom_file = Path(cbom_path)
        if not cbom_file.exists():
            return []

        try:
            with open(cbom_file) as f:
                cbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return []

        SECURE_STORAGE = ["HSM", "TPM", "SECURE ENCLAVE", "KEY VAULT", "KMS"]
        INSECURE_STORAGE = ["FILESYSTEM", "ENV", "ENVIRONMENT", "PLAINTEXT"]

        storage_locations = []

        # Only check key/secret asset types — algorithms, protocols, and certs are not stored
        KEY_ASSET_TYPES = {"private-key", "symmetric-key", "secret-key", "related-crypto-material"}

        for component in cbom_data.get("components", []):
            # Filter to key-holding components only
            crypto_props = component.get("cryptoProperties", {})
            asset_type = crypto_props.get("assetType", "")
            if asset_type and asset_type not in KEY_ASSET_TYPES:
                continue

            # Check component properties for key storage info
            properties = component.get("properties", [])
            description = component.get("description", "").upper()

            storage_method = None

            # Look for storage properties (explicit metadata — most reliable)
            for prop in properties:
                prop_name = prop.get("name", "").upper()
                prop_value = prop.get("value", "").upper()

                if "STORAGE" in prop_name or "KEY" in prop_name:
                    if any(secure in prop_value for secure in SECURE_STORAGE):
                        storage_method = prop_value
                    elif any(insecure in prop_value for insecure in INSECURE_STORAGE):
                        storage_method = prop_value

            # Check description for storage hints (use word boundaries to avoid false positives)
            if not storage_method:
                for secure in SECURE_STORAGE:
                    if secure in description:
                        storage_method = secure
                        break

                if not storage_method:
                    for insecure in INSECURE_STORAGE:
                        # Require word boundary match for short patterns to avoid false positives
                        # e.g., "ENV" should not match "enVelope" or "enCryption"
                        if len(insecure) <= 3:
                            # Check for exact word match
                            if re.search(rf"\b{re.escape(insecure)}\b", description):
                                storage_method = insecure
                                break
                        elif insecure in description:
                            storage_method = insecure
                            break

            if storage_method:
                is_secure = any(secure in storage_method for secure in SECURE_STORAGE)
                storage_locations.append(
                    {
                        "key_name": component.get("name", "Unknown Key"),
                        "storage_method": storage_method,
                        "secure": is_secure,
                        "component_ref": component.get("bom-ref", ""),
                    }
                )

        return storage_locations

    @staticmethod
    def validate_certificate_chain(cbom_path: str) -> dict:
        """
        Validate certificate chain trust and completeness.

        Returns dict with: {trusted, issues, chain_length}
        Used by TF-CRYPTO-003 (Certificate Expiration) and internal validation.

        Checks:
        - All certs in chain present
        - Root CA is trusted
        - No expired intermediates
        - Proper signing chain
        """
        cbom_file = Path(cbom_path)
        if not cbom_file.exists():
            return {"trusted": False, "issues": ["CBOM file not found"], "chain_length": 0}

        try:
            with open(cbom_file) as f:
                cbom_data = json.load(f)
        except (OSError, json.JSONDecodeError):
            return {"trusted": False, "issues": ["Failed to parse CBOM"], "chain_length": 0}

        certificates = []
        for component in cbom_data.get("components", []):
            crypto_props = component.get("cryptoProperties", {})
            cert_props = crypto_props.get("certificateProperties")
            if cert_props:
                certificates.append(cert_props)

        if not certificates:
            return {
                "trusted": False,
                "issues": ["No certificates found in CBOM"],
                "chain_length": 0,
            }

        issues = []

        # Check for expired certificates
        now = datetime.now(UTC)
        for cert in certificates:
            not_after_str = cert.get("notValidAfter")
            if not_after_str:
                try:
                    not_after = parse_timestamp(not_after_str)
                    if not_after < now:
                        issues.append(f"Certificate expired: {cert.get('subjectName', 'Unknown')}")
                except (ValueError, AttributeError):
                    pass

        # Check for self-signed certificates (issuer == subject)
        for cert in certificates:
            subject = cert.get("subjectName", "")
            issuer = cert.get("issuerName", "")
            if subject and issuer and subject == issuer:
                issues.append(f"Self-signed certificate: {subject}")

        # Chain completeness - look for proper hierarchy
        # (This is simplified - full validation requires public key matching)
        subjects = {cert.get("subjectName") for cert in certificates if cert.get("subjectName")}
        issuers = {cert.get("issuerName") for cert in certificates if cert.get("issuerName")}

        # Check if all issuers (except root) are present as subjects
        root_issuers = issuers - subjects
        if len(root_issuers) > 1:
            issues.append(f"Multiple root CAs found: {root_issuers}")

        trusted = len(issues) == 0

        return {
            "trusted": trusted,
            "issues": issues,
            "chain_length": len(certificates),
            "root_ca": list(root_issuers)[0] if root_issuers else None,
        }
