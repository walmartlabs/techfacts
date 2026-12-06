# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Sign and verify TechFacts artifacts.

An artifact carries its signatures in ``meta.signatures``. Each entry signs
the RFC 8785 canonical form (see ``techfacts.crypto.canonical``) of::

    {"artifact": <the artifact without meta.signatures>,
     "context": "techfacts-artifact-signature-v1",
     "signature": <the entry without its "value" member>}

A signature covers the artifact content and its own algorithm, role, signer
identity, timestamp and key fields, so relabeling an entry breaks it. The
``context`` member keeps a TechFacts signature from verifying as a signature
over some other JSON document. Entries do not cover each other: parties sign
in any order, and removing one entry leaves the others valid.

Algorithms (``SignatureAlgorithm``):

- ``Ed25519``: RFC 8032 (default)
- ``RSA-4096``: RSASSA-PSS with SHA-256, MGF1-SHA-256 and a 32-byte salt

``value`` holds the signature in base64 with padding (RFC 4648 section 4).
``public_key_fingerprint`` holds the lowercase hex SHA-256 of the DER-encoded
SubjectPublicKeyInfo of the signing key.
"""

import base64
import binascii
import contextlib
import copy
import os
import stat
import tempfile
import warnings
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

from techfacts.crypto.canonical import CanonicalizationError, canonicalize
from techfacts.exceptions import SignatureError
from techfacts.models.artifact import SignatureAlgorithm, SignerRole

PrivateKey = ed25519.Ed25519PrivateKey | rsa.RSAPrivateKey
PublicKey = ed25519.Ed25519PublicKey | rsa.RSAPublicKey

SignatureStatus = Literal["valid", "invalid", "unverified"]

SIGNATURE_CONTEXT = "techfacts-artifact-signature-v1"

_RSA_KEY_SIZE = 4096
_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


@dataclass(frozen=True)
class SignatureResult:
    """Outcome of checking one ``meta.signatures`` entry against the supplied keys.

    ``valid``: a supplied key verifies the entry.
    ``invalid``: the entry names the fingerprint of a supplied key, and that
    key does not verify it or the entry is malformed.
    ``unverified``: the entry names no supplied key, and no supplied key
    verifies it. This covers entries from other signers, entries in a format
    this version does not support and entries that are not JSON objects.
    """

    index: int  # 1-based position in meta.signatures
    role: str
    signer_identity: str
    algorithm: str
    timestamp: str
    status: SignatureStatus
    detail: str
    key_fingerprint: str | None = None  # fingerprint of the supplied key that verified it


@dataclass(frozen=True)
class PrivateKeyFile:
    """A private key read by ``CryptoSigner.read_private_key``."""

    pem: bytes
    readable_by_others: bool  # group or other users have access (POSIX only)


class CryptoSigner:
    """Key handling, signing and verification for TechFacts artifacts."""

    SUPPORTED_ALGORITHMS = [algorithm.value for algorithm in SignatureAlgorithm]
    DEFAULT_ALGORITHM = SignatureAlgorithm.ED25519.value

    @staticmethod
    def generate_keypair(
        algorithm: str = DEFAULT_ALGORITHM,
        output_dir: Path | None = None,
    ) -> tuple[bytes, bytes]:
        """Generate a key pair and return ``(private_pem, public_pem)``.

        With ``output_dir``, also writes ``private_key.pem`` (mode 0600) and
        ``public_key.pem``. It never overwrites an existing private key.
        """
        private_key: PrivateKey
        if algorithm == SignatureAlgorithm.ED25519.value:
            private_key = ed25519.Ed25519PrivateKey.generate()
        elif algorithm == SignatureAlgorithm.RSA_4096.value:
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=_RSA_KEY_SIZE)
        else:
            raise SignatureError(
                f"Unsupported algorithm: {algorithm}. "
                f"Supported: {CryptoSigner.SUPPORTED_ALGORITHMS}"
            )

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        public_pem = _public_pem(private_key.public_key())

        if output_dir is not None:
            output_dir = Path(output_dir)
            output_dir.mkdir(parents=True, exist_ok=True)
            CryptoSigner.write_keypair(
                private_pem,
                public_pem,
                output_dir / "private_key.pem",
                output_dir / "public_key.pem",
            )
        return private_pem, public_pem

    @staticmethod
    def write_keypair(
        private_pem: bytes, public_pem: bytes, private_path: Path, public_path: Path
    ) -> None:
        """Write a key pair. The private key gets mode 0600 and never replaces a file."""
        try:
            _write_new_file(private_path, private_pem, 0o600)
        except FileExistsError as e:
            raise SignatureError(
                f"Refusing to overwrite existing private key: {private_path}"
            ) from e
        _replace_file(public_path, public_pem, 0o644)

    @staticmethod
    def ensure_keypair(
        private_path: Path, public_path: Path, algorithm: str = DEFAULT_ALGORITHM
    ) -> bool:
        """Create a key pair at these paths unless the private key already exists.

        Returns True when it created a new pair. An existing private key is
        reused (and restricted to mode 0600 if other users could read it), and a
        missing public key is derived from it. Use this only for key paths that
        TechFacts manages, such as the default key and the tf-init workspace.

        Raises SignatureError when the private key path is a symbolic link, is
        not a regular file, or belongs to another user: whoever planted that key
        holds it and could sign as this user.
        """
        return CryptoSigner.ensure_private_key(private_path, public_path, algorithm)[1]

    @staticmethod
    def ensure_private_key(
        private_path: Path, public_path: Path, algorithm: str = DEFAULT_ALGORITHM
    ) -> tuple[bytes, bool]:
        """Do what ``ensure_keypair`` does and return ``(private_pem, created)``.

        ``private_pem`` holds the bytes that passed the checks. Sign with them:
        a second read of ``private_path`` could read a file someone put there
        after the check.
        """
        if not private_path.exists() and not private_path.is_symlink():
            private_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            private_pem, public_pem = CryptoSigner.generate_keypair(algorithm)
            try:
                _write_new_file(private_path, private_pem, 0o600)
            except FileExistsError:
                # Another process created the key first and may not have written
                # its public key yet, so write the one that matches its key
                private_pem = _read_own_private_key(private_path)
                public_key = _load_private_key(private_pem).public_key()
                _replace_file(public_path, _public_pem(public_key), 0o644)
                return private_pem, False
            _replace_file(public_path, public_pem, 0o644)
            return private_pem, True

        private_pem = _read_own_private_key(private_path)
        public_key = _load_private_key(private_pem).public_key()
        if not public_path.exists():
            _replace_file(public_path, _public_pem(public_key), 0o644)
        elif _fingerprint(_load_public_key(public_path.read_bytes())) != _fingerprint(public_key):
            raise SignatureError(f"{public_path} does not match the private key {private_path}")
        return private_pem, False

    @staticmethod
    def read_private_key(path: Path) -> "PrivateKeyFile":
        """Read a private key file that the user names, such as ``tf-sign --key``.

        Opens the path once, follows symbolic links (Kubernetes secret volumes
        present keys through links) and checks the file it opened: it must be
        a regular file that this user or root owns. Never changes the file's
        mode, since secret mounts are often read-only. Sign with the returned
        bytes, not with a second read of the path.

        Raises SignatureError when the file is not a regular file, such as a
        FIFO, or another user owns it: whoever planted that key holds it and
        could sign as this user. Windows has no POSIX owners or modes, so
        there only the file type is checked.
        """
        # O_NONBLOCK: opening a FIFO with no writer returns instead of waiting
        flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(path, flags)
        except OSError as e:
            raise SignatureError(f"Cannot read private key {path}: {e.strerror}") from e
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise SignatureError(
                    f"Refusing to use private key {path}: it is not a regular file"
                )
            if hasattr(os, "geteuid") and info.st_uid not in (os.geteuid(), 0):
                raise SignatureError(
                    f"Refusing to use private key {path}: another user owns it and could sign as you"
                )
            readable = os.name == "posix" and bool(info.st_mode & 0o077)
            with os.fdopen(fd, "rb", closefd=False) as handle:
                return PrivateKeyFile(pem=handle.read(), readable_by_others=readable)
        finally:
            os.close(fd)

    @staticmethod
    def make_key_dir(path: Path, mode: int) -> bool:
        """Create the key directory ``path`` with ``mode`` unless it exists, then check it.

        Returns True when it created the directory. Use it for ``.techfacts``
        (mode 0755) and ``.techfacts/keys`` (mode 0700), parent first. Raises
        SignatureError, existing or new, when the directory is a symbolic link,
        is not a directory, belongs to another user, or gives group or other
        users a permission that ``mode`` does not: whoever controls it can
        swap the key TechFacts signs with.

        A directory that ``mode`` lets the group read (``.techfacts``) may
        also be group-writable, with a warning: a umask of 002 creates it that
        way, and the group is often the user's own. Write access for other
        users is refused.
        """
        try:
            path.mkdir(mode=mode)
        except FileExistsError:
            created = False
        else:
            created = True
        forbidden = ~mode & 0o077
        if mode & 0o040:
            forbidden &= ~0o020
        _check_private_dir(path, forbidden)
        if mode & 0o040 and hasattr(os, "geteuid") and path.lstat().st_mode & 0o020:
            warnings.warn(
                f"Key directory {path} is group-writable; group members could swap the "
                f"keys in it. Run chmod g-w on it unless the group holds only you.",
                stacklevel=2,
            )
        return created

    @staticmethod
    def key_algorithm(private_key_pem: bytes) -> str:
        """Return the ``SignatureAlgorithm`` value for a PEM private key."""
        return _algorithm_of(_load_private_key(private_key_pem))

    @staticmethod
    def get_key_fingerprint(key_pem: bytes, is_private: bool = False) -> str:
        """Hex SHA-256 of the DER SubjectPublicKeyInfo (private keys use their public half)."""
        try:
            if is_private:
                return _fingerprint(_load_private_key(key_pem).public_key())
            return _fingerprint(_load_public_key(key_pem))
        except SignatureError as e:
            raise SignatureError(f"Failed to generate key fingerprint: {e}") from e

    @staticmethod
    def signing_input(artifact: dict[str, Any], entry: dict[str, Any]) -> bytes:
        """Return the bytes that the signature in ``entry`` covers."""
        document = dict(artifact)
        meta = document.get("meta")
        if isinstance(meta, dict):
            document["meta"] = {name: value for name, value in meta.items() if name != "signatures"}
        claims = {name: value for name, value in entry.items() if name != "value"}
        try:
            return canonicalize(
                {"artifact": document, "context": SIGNATURE_CONTEXT, "signature": claims}
            )
        except CanonicalizationError as e:
            raise SignatureError(f"Artifact has no canonical JSON form: {e}") from e

    @staticmethod
    def sign_artifact(
        artifact: dict[str, Any],
        private_key_pem: bytes,
        *,
        role: str,
        signer_identity: str,
        public_key_ref: str | None = None,
        replace: bool = False,
        timestamp: datetime | None = None,
    ) -> dict[str, Any]:
        """Return a copy of ``artifact`` with a new entry in ``meta.signatures``.

        Args:
            artifact: Parsed artifact JSON (not modified).
            private_key_pem: PEM private key (Ed25519 or RSA-4096). The key type
                sets the algorithm.
            role: A ``SignerRole`` value.
            signer_identity: Email address, DID or organization name of the signer.
            public_key_ref: Where verifiers find the public key. Defaults to
                ``sha256:<fingerprint>``.
            replace: Drop existing signatures instead of appending.
            timestamp: Signing time (default: now, UTC).
        """
        try:
            signer_role = SignerRole(role)
        except ValueError as e:
            raise SignatureError(f"Unknown signer role: {role!r}") from e
        if not signer_identity:
            raise SignatureError("Signer identity is required")

        private_key = _load_private_key(private_key_pem)
        fingerprint = _fingerprint(private_key.public_key())
        signed_at = (timestamp or datetime.now(UTC)).astimezone(UTC)
        entry: dict[str, Any] = {
            "algorithm": _algorithm_of(private_key),
            "public_key_ref": public_key_ref or f"sha256:{fingerprint}",
            "role": signer_role.value,
            "signer_identity": signer_identity,
            "timestamp": signed_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "public_key_fingerprint": fingerprint,
        }

        document = copy.deepcopy(artifact)
        meta = document.setdefault("meta", {})
        existing = [] if replace else list(meta.get("signatures") or [])
        signature = _sign(private_key, CryptoSigner.signing_input(document, entry))
        entry["value"] = base64.b64encode(signature).decode("ascii")
        meta["signatures"] = [*existing, entry]
        return document

    @staticmethod
    def verify_signatures(
        artifact: dict[str, Any], public_keys_pem: Iterable[bytes]
    ) -> list[SignatureResult]:
        """Check every ``meta.signatures`` entry against the supplied public keys.

        Pass the artifact as parsed from the file (``canonical.parse_json``), not
        a re-serialized model, so the check covers exactly what the signer signed.
        Treat only ``valid`` results as signatures: an entry that names no
        supplied key comes back ``unverified`` whatever its content.
        """
        keys = [(_fingerprint(key), key) for key in map(_load_public_key, public_keys_pem)]
        meta = artifact.get("meta")
        entries = meta.get("signatures") if isinstance(meta, dict) else None
        if not isinstance(entries, list):
            return []
        return [
            _check_entry(artifact, index, entry, keys) for index, entry in enumerate(entries, 1)
        ]

    @staticmethod
    def export_public_key_for_wellknown(
        public_key_path: Path,
        vendor_name: str,
        output_dir: Path | None = None,
    ) -> Path:
        """Copy a public key to ``.well-known/techfacts/<vendor>-pubkey.pem`` for publication."""
        if output_dir is None:
            output_dir = Path.cwd() / ".well-known" / "techfacts"

        output_dir.mkdir(parents=True, exist_ok=True)

        safe_vendor = vendor_name.lower().replace(" ", "-").replace("/", "-")
        output_path = output_dir / f"{safe_vendor}-pubkey.pem"

        output_path.write_bytes(public_key_path.read_bytes())
        output_path.chmod(0o644)
        return output_path


def _check_entry(
    artifact: dict[str, Any], index: int, entry: Any, keys: list[tuple[str, PublicKey]]
) -> SignatureResult:
    if not isinstance(entry, dict):
        return SignatureResult(
            index, "", "", "", "", "unverified", "Signature entry is not an object"
        )

    def result(
        status: SignatureStatus, detail: str, fingerprint: str | None = None
    ) -> SignatureResult:
        return SignatureResult(
            index=index,
            role=str(entry.get("role", "")),
            signer_identity=str(entry.get("signer_identity", "")),
            algorithm=str(entry.get("algorithm", "")),
            timestamp=str(entry.get("timestamp", "")),
            status=status,
            detail=detail,
            key_fingerprint=fingerprint,
        )

    claimed = entry.get("public_key_fingerprint")
    if isinstance(claimed, str):
        claimed = claimed.lower()
    candidates = [(fp, key) for fp, key in keys if claimed is None or claimed == fp]
    if not candidates:
        return result("unverified", "No supplied public key matches this signature")
    # A bad entry that names a supplied key means tampering. One that names no
    # key may come from a signer whose key the verifier does not hold.
    failed: SignatureStatus = "invalid" if claimed is not None else "unverified"

    algorithm = entry.get("algorithm")
    if algorithm not in CryptoSigner.SUPPORTED_ALGORITHMS:
        return result(failed, f"Unsupported algorithm: {algorithm!r}")
    value = entry.get("value")
    if not isinstance(value, str):
        return result(failed, "Malformed signature: value is not a string")
    try:
        signature = base64.b64decode(value, validate=True)
        message = CryptoSigner.signing_input(artifact, entry)
    except (binascii.Error, ValueError, SignatureError) as e:
        return result(failed, f"Malformed signature: {e}")
    if base64.b64encode(signature).decode("ascii") != value:
        return result(failed, "Malformed signature: value is not canonical base64")

    for fingerprint, key in candidates:
        key_algorithm = _algorithm_of(key)
        if key_algorithm != algorithm:
            if claimed is not None:
                return result(
                    "invalid", f"{algorithm} signature, but the matching key is {key_algorithm}"
                )
            continue
        if _verify(key, signature, message):
            return result("valid", f"Valid {algorithm} signature", fingerprint)

    if claimed is not None:
        return result("invalid", "Signature does not match the artifact or its signature fields")
    return result("unverified", "No supplied public key verifies this signature")


def _write_new_file(path: Path, data: bytes, mode: int) -> None:
    """Create ``path`` holding ``data``; raise FileExistsError if it exists.

    The data goes to a temporary file first and is linked into place, so no
    reader sees a partly written key.
    """
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            _set_mode(handle.fileno(), temporary, mode)
        try:
            os.link(temporary, path)
        except FileExistsError:
            raise
        except OSError:
            # File systems without hard links: create the file in place
            with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode), "wb") as out:
                out.write(data)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _replace_file(path: Path, data: bytes, mode: int) -> None:
    """Write ``path`` through a temporary file and an atomic rename."""
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            _set_mode(handle.fileno(), temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        Path(temporary).unlink(missing_ok=True)
        raise


def _set_mode(fd: int, path: str, mode: int) -> None:
    """Set the mode of the open file ``fd``, which was created at ``path``.

    A chmod by path changes whatever the path names by then, such as a link to
    another file that someone who can write to the directory swapped in.
    """
    if hasattr(os, "fchmod"):
        os.fchmod(fd, mode)
    else:  # Windows before Python 3.13
        os.chmod(path, mode)


def _read_own_private_key(path: Path) -> bytes:
    """Read a private key file that this user owns, never through a symbolic link.

    A key that other users can read is restricted to mode 0600 first.
    """
    try:
        info = path.lstat()
    except OSError as e:
        raise SignatureError(f"Cannot read private key {path}: {e.strerror}") from e
    if stat.S_ISLNK(info.st_mode):
        raise SignatureError(f"Refusing to use private key {path}: it is a symbolic link")
    if not stat.S_ISREG(info.st_mode):
        raise SignatureError(f"Refusing to use private key {path}: it is not a regular file")

    # Check the file actually opened, in case someone replaced the path since.
    # O_NONBLOCK: a FIFO swapped in returns from open instead of waiting
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags | getattr(os, "O_BINARY", 0))
    except OSError as e:
        raise SignatureError(f"Cannot read private key {path}: {e.strerror}") from e
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise SignatureError(f"Refusing to use private key {path}: it is not a regular file")
        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
            raise SignatureError(
                f"Refusing to use private key {path}: another user owns it and could sign as you"
            )
        if os.name == "posix" and info.st_mode & 0o077:
            with contextlib.suppress(PermissionError):  # file systems without modes
                os.fchmod(fd, 0o600)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read()
    finally:
        os.close(fd)


def _check_private_dir(path: Path, forbidden_mode_bits: int) -> None:
    """Refuse a key directory that another user set up or can change.

    The directory must not be a symbolic link, must belong to this user and
    must have none of ``forbidden_mode_bits`` set. Checks nothing on systems
    without POSIX owners.
    """
    if not hasattr(os, "geteuid"):
        return
    try:
        info = path.lstat()
    except OSError as e:
        raise SignatureError(f"Cannot check key directory {path}: {e.strerror}") from e
    refusal = f"Refusing to use key directory {path}"
    if stat.S_ISLNK(info.st_mode):
        raise SignatureError(f"{refusal}: it is a symbolic link")
    if not stat.S_ISDIR(info.st_mode):
        raise SignatureError(f"{refusal}: it is not a directory")
    if info.st_uid != os.geteuid():
        raise SignatureError(f"{refusal}: another user owns it and could plant a key in it")
    if info.st_mode & forbidden_mode_bits:
        access = "access" if forbidden_mode_bits & 0o044 else "write to"
        permissions = "".join(
            letter
            for letter, bit in (("r", 4), ("w", 2), ("x", 1))
            if (forbidden_mode_bits | forbidden_mode_bits >> 3) & bit
        )
        raise SignatureError(
            f"{refusal}: group or other users can {access} it; run chmod go-{permissions} on it"
        )


def _load_private_key(pem: bytes) -> PrivateKey:
    try:
        key = serialization.load_pem_private_key(pem, password=None)
    except TypeError as e:
        raise SignatureError("Encrypted private keys are not supported") from e
    except (ValueError, UnsupportedAlgorithm) as e:
        raise SignatureError(f"Not a PEM private key: {e}") from e
    _algorithm_of(key)
    return key  # type: ignore[return-value]  # _algorithm_of rejects other key types


def _load_public_key(pem: bytes) -> PublicKey:
    try:
        key = serialization.load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm) as e:
        raise SignatureError(f"Not a PEM public key: {e}") from e
    _algorithm_of(key)
    return key  # type: ignore[return-value]  # _algorithm_of rejects other key types


def _algorithm_of(key: object) -> str:
    if isinstance(key, ed25519.Ed25519PrivateKey | ed25519.Ed25519PublicKey):
        return SignatureAlgorithm.ED25519.value
    if isinstance(key, rsa.RSAPrivateKey | rsa.RSAPublicKey):
        if key.key_size != _RSA_KEY_SIZE:
            raise SignatureError(f"RSA keys must be {_RSA_KEY_SIZE} bits, not {key.key_size}")
        return SignatureAlgorithm.RSA_4096.value
    raise SignatureError(f"Unsupported key type {type(key).__name__}; use Ed25519 or RSA-4096")


def _sign(key: PrivateKey, message: bytes) -> bytes:
    if isinstance(key, ed25519.Ed25519PrivateKey):
        return key.sign(message)
    return key.sign(message, _PSS, hashes.SHA256())


def _verify(key: PublicKey, signature: bytes, message: bytes) -> bool:
    try:
        if isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(signature, message)
        else:
            key.verify(signature, message, _PSS, hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def _public_pem(public_key: PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _fingerprint(public_key: PublicKey) -> str:
    der = public_key.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    digest = hashes.Hash(hashes.SHA256())
    digest.update(der)
    return digest.finalize().hex()
