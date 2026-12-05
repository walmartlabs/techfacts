# Multi-Signature Workflow

A TechFacts artifact can carry signatures from several parties. The vendor signs at release. An auditor signs after an assessment, and a buyer can sign after approval. Each signature covers the whole artifact, so `tf-verify` fails when anyone changes a signed value.

This guide covers the signer roles, the commands, the signature format and key handling. The [CLI guide](../CLI_GUIDE.md) lists every option of `tf-sign` and `tf-verify`.

## Signer Roles

| Role | Typical signer | When |
|---|---|---|
| `vendor` | Manufacturer or software vendor | At release, with `tf-generate` or `tf-sign` |
| `auditor` | Third-party assessor or test lab | After assessing the release |
| `buyer` | Procurement or security approver | After internal approval |
| `integrator` | System integrator or reseller | After integration testing |
| `third_party` | Any other party | As agreed between the parties |

Each signature covers its own role and signer identity. Changing an auditor entry to read `vendor` breaks that signature. The role is still the signer's own claim: anyone with a key can sign as `auditor`. You decide whose auditor signature counts by binding the auditor's key to the role when you verify (step 4).

## Workflow

### 1. The vendor signs at release

`tf-generate` signs with the vendor key unless you pass `--no-sign`. The signer identity is `product_identity.vendor`.

```bash
tf-generate --input vendor-template.md --all-baselines --no-interactive \
  --key-file vendor-private.pem -o artifact.json
```

To sign an artifact that already exists:

```bash
tf-sign artifact.json --key vendor-private.pem
```

### 2. The vendor publishes the artifact and public key

Publish the public key where buyers can fetch it, for example `https://vendor.example/.well-known/techfacts/pubkey.pem`. To record that URL in the signature entry, sign with `tf-sign --public-key-ref URL`; `tf-generate` records `sha256:<fingerprint>`. Publish the key fingerprint through a second channel, such as the product security page, so buyers can check the key they downloaded.

```bash
# Fingerprint: hex SHA-256 of the DER public key, as stored in public_key_fingerprint
openssl pkey -pubin -in vendor-public.pem -outform DER | openssl dgst -sha256
```

### 3. An auditor verifies, assesses and signs

```bash
tf-verify artifact.json --public-key vendor-public.pem
tf-sign artifact.json --key auditor-private.pem --role auditor --identity audit@example.com
```

`tf-sign` appends the auditor entry. The vendor signature stays valid because signatures do not cover each other.

### 4. The buyer verifies against its policy

Bind each key to the role you expect it to sign with:

```bash
tf-verify artifact.json \
  --public-key vendor=vendor-public.pem \
  --public-key auditor=auditor-public.pem
```

```text
                                        Signatures in artifact.json
┏━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━┓
┃ # ┃ Role    ┃ Signer            ┃ Algorithm ┃ Signed               ┃ Status  ┃ Details                  ┃
┡━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━┩
│ 1 │ vendor  │ Siemens AG        │ Ed25519   │ 2026-11-25T14:51:47Z │ ✓ valid │ Valid Ed25519 signature  │
│ 2 │ auditor │ audit@example.com │ RSA-4096  │ 2026-11-25T14:51:51Z │ ✓ valid │ Valid RSA-4096 signature │
└───┴─────────┴───────────────────┴───────────┴──────────────────────┴─────────┴──────────────────────────┘

✓ Verified 2 of 2 signature(s)
```

`tf-verify` exits 0 only when all of these hold:

- The artifact has at least one signature.
- No signature fails verification.
- Every `--public-key` verified at least one signature.
- Every `ROLE=PATH` key verified a signature with that role.
- With `--max-age DAYS`, no verified signature is older than the limit or dated more than 5 minutes in the future.

A signature from a key you did not pass shows as unverified and does not fail the check. A buyer who holds only the vendor key can still verify the vendor signature.

Trust comes from the keys you pass, not from the role names. Suppose the vendor key signs a second entry with `--role auditor`. That entry verifies, but the binding still fails, because the auditor key signed nothing:

```text
$ tf-verify artifact.json -k vendor=vendor-public.pem -k auditor=auditor-public.pem
...
✗ Verification failed
  - No valid signature from auditor-public.pem
```

### 5. The buyer signs (optional)

```bash
tf-sign artifact.json --key buyer-private.pem --role buyer --identity procurement@example.com \
  -o artifact-approved.json
```

## Signature Format

Signatures live in `meta.signatures`:

```json
{
  "meta": {
    "signatures": [
      {
        "algorithm": "Ed25519",
        "public_key_ref": "sha256:db92e2cd8b3be84d274a7e128508d62d9ec6a4326e0028cf35e578eedefffcaa",
        "role": "vendor",
        "signer_identity": "Siemens AG",
        "timestamp": "2026-11-25T14:51:47Z",
        "public_key_fingerprint": "db92e2cd8b3be84d274a7e128508d62d9ec6a4326e0028cf35e578eedefffcaa",
        "value": "G3wxy6bPTJSFBck4T/frU1P5D22Ghwc1z3PApf907xyVvoqXEvmqhUT1nZOjNQ6hogzeNnJWNL2U0X5zmxuYDw=="
      }
    ]
  }
}
```

| Field | Required | Content |
|---|---|---|
| `algorithm` | yes | `Ed25519` or `RSA-4096` |
| `value` | yes | The signature, base64 with padding (RFC 4648 section 4). Verifiers reject any other encoding of the same bytes. |
| `public_key_ref` | yes | Where verifiers get the public key: a URL, or `sha256:<fingerprint>` (the `tf-sign` default) |
| `role` | yes | `vendor`, `auditor`, `buyer`, `integrator` or `third_party` |
| `signer_identity` | yes | Email address, DID or organization name |
| `timestamp` | yes | Signing time in UTC, `YYYY-MM-DDTHH:MM:SSZ` |
| `public_key_fingerprint` | no | 64 hex digits: the SHA-256 of the DER SubjectPublicKeyInfo. TechFacts writes lowercase and accepts either case. Verifiers use it to pick the key; without it, they try every key. |

### What a Signature Covers

Each entry signs the [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785) canonical JSON (JCS) bytes of this object:

```text
{"artifact": <the artifact without meta.signatures>,
 "context": "techfacts-artifact-signature-v1",
 "signature": <this entry without its "value" member>}
```

The `context` member marks the bytes as a TechFacts artifact signature, so a signature the same key made over some other JSON document does not verify as one.

As a result:

- Changing any artifact value breaks every signature. Changing, adding or removing a member of an entry, such as its role, identity, timestamp or key reference, breaks that entry's signature.
- Signatures do not cover each other. Parties sign in any order, and removing one entry leaves the others valid. To require a signer, pass that signer's key to `tf-verify`.
- Indentation, whitespace and member order in the file do not affect signatures.
- `tf-verify` checks the file as parsed. It rejects duplicate member names, `NaN` and `Infinity`. Canonicalization also rejects integers outside plus or minus 2^53 - 1 and strings with unpaired surrogates.

[`tests/unit/crypto/test_signature_vectors.py`](../../tests/unit/crypto/test_signature_vectors.py) pins the exact signing input for a sample artifact, an Ed25519 signature made with the RFC 8032 test key and an RSA-4096 signature. Check another implementation against it.

### Algorithms

| `algorithm` | Key | Scheme |
|---|---|---|
| `Ed25519` (default) | Ed25519 | RFC 8032 |
| `RSA-4096` | RSA, exactly 4096 bits | RSASSA-PSS, SHA-256, MGF1 with SHA-256, 32-byte salt |

TechFacts rejects other key types, other RSA sizes and passphrase-encrypted PEM files.

## Python API

```python
import json
from pathlib import Path

from techfacts.crypto import CryptoSigner, parse_json

# Verify: pass the parsed file, not a re-serialized model
artifact = parse_json(Path("artifact.json").read_text(encoding="utf-8"))
results = CryptoSigner.verify_signatures(artifact, [Path("vendor-public.pem").read_bytes()])
for r in results:
    print(r.index, r.role, r.signer_identity, r.status, r.detail)

# Sign: returns a copy with one more entry in meta.signatures
signed = CryptoSigner.sign_artifact(
    artifact,
    Path("buyer-private.pem").read_bytes(),
    role="buyer",
    signer_identity="procurement@example.com",
)
Path("artifact-approved.json").write_text(
    json.dumps(signed, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
)
```

`status` is `valid` (a supplied key verifies the entry), `invalid` (the entry names a supplied key, and that key does not verify it or the entry is malformed) or `unverified` (the entry names no supplied key, and no supplied key verifies it). Entries from other signers, entries in a format this version does not support and entries that are not objects come back `unverified`, so they never fail a check on their own. `CryptoSigner.signing_input(artifact, entry)` returns the exact bytes an entry signs, for checks with other tools.

## Key Management

Generate keys with `tf-init`, let `tf-generate` create its default key, or use OpenSSL:

```bash
# Ed25519
(umask 077; openssl genpkey -algorithm ed25519 -out vendor-private.pem)
openssl pkey -in vendor-private.pem -pubout -out vendor-public.pem

# RSA-4096
(umask 077; openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out auditor-private.pem)
openssl pkey -in auditor-private.pem -pubout -out auditor-public.pem
```

- `tf-init` writes `.techfacts/keys/ed25519-private.pem` with mode 600, plus an optional RSA-4096 pair. `tf-generate` without `--key-file` uses `~/.techfacts/keys/ed25519-private.pem` and creates it on first use. Neither command overwrites an existing private key.
- `tf-sign` and `tf-generate` warn when other users can read the private key. `tf-generate` and `tf-init` restrict the keys they manage to mode 600 when they reuse them, and refuse a managed key that is a symbolic link or that another user owns. `tf-init` creates `.techfacts/keys` with mode 700.
- In CI, store the private key in the secrets store. Write it with `umask 077` and delete it after signing.
- Each party signs with its own key pair and keeps its private key to itself.

### Rotation and Compromise

TechFacts has no revocation list. To rotate a key, generate a new pair, publish the new public key and fingerprint, and re-sign current artifacts. Keep the old public key published while buyers still verify older artifacts.

If a private key leaks, publish a new key and tell buyers to remove the old key from their verification policy. Signatures made with the old key stay valid against that key, so the buyer's choice of keys is what stops trusting them.

## Limits

- The `timestamp` is the signer's own clock. The signature covers it, but no timestamp authority attests to it.
- TechFacts does not use certificates or a PKI. Buyers decide which public keys to trust.
- A signature shows who signed and that nothing changed since. It does not show that the security claims inside the artifact are true.

## Troubleshooting

| Message | Cause | Fix |
|---|---|---|
| `Signature does not match the artifact or its signature fields` | Someone changed the artifact or the entry after signing | Get a fresh copy from the publisher |
| `No valid signature from KEY` | That key signed nothing in this artifact | Check that you have the signer's current key and fingerprint |
| `No supplied public key matches this signature` | The entry came from a key you did not pass | Add that signer's public key, or ignore the entry if you do not need it |
| `No valid auditor signature from KEY (it signed as vendor)` | The key you bound to `auditor` signed, but with another role | Check that you bound the right key to the role |
| `Signature N (ROLE) is dated in the future` | With `--max-age`, the timestamp is more than 5 minutes ahead of your clock | Check both clocks, then ask the signer to sign again |
| `Malformed signature: value is not canonical base64` | The tool that wrote `value` used non-standard base64 | Sign again with `tf-sign` |
| `RSA keys must be 4096 bits, not 2048` | The key has the wrong size | Generate an RSA-4096 or Ed25519 key |
| `Encrypted private keys are not supported` | The PEM file has a passphrase | Export an unencrypted copy into a mode 600 file for signing |
