# Remote Registry Guide

> **TechFacts Feature:** Remote artifact retrieval for artifact comparison

---

## Table of Contents

1. [Overview](#overview)
2. [Architecture](#architecture)
3. [Quick Start](#quick-start)
4. [Authentication Methods](#authentication-methods)
5. [Caching Behavior](#caching-behavior)
6. [Security Considerations](#security-considerations)
7. [Integration Examples](#integration-examples)
8. [Troubleshooting](#troubleshooting)

---

## Overview

The remote registry client downloads a TechFacts artifact from an `http://` or `https://` URL, validates it against the `TechFactsArtifact` model, and caches it locally.

One CLI command uses it: `python -m techfacts.cli.diff artifacts` (see the [Artifact Diff Guide](sbom-diff-validation.md)). Either argument of that command can be a URL. `tf-verify`, `tf-sign`, and `tf-validate` take local files only. Download an artifact with `curl` before you verify it.

### Features

- **HTTP and HTTPS:** HTTPS is the intended scheme. HTTP works and prints a warning.
- **Authentication:** Bearer token (`--auth-token`) and API key (`--api-key`, sent as `X-API-Key`)
- **Caching:** One file per URL under `~/.techfacts/cache/`
- **Retries:** Up to 3 attempts with exponential backoff for 5xx responses and network errors
- **Mixed mode:** Compare a local file with a remote URL

### Use Cases

| Use Case | Command Example |
|----------|----------------|
| **Compare against a vendor baseline** | `python -m techfacts.cli.diff artifacts https://vendor.example.com/baseline.json local-build.json` |
| **Compare two remote versions** | `python -m techfacts.cli.diff artifacts https://reg.example.com/v1.json https://reg.example.com/v2.json` |
| **OTA update validation** | `python -m techfacts.cli.diff artifacts production.json https://updates.example.com/v2.0.1.json` |

The client does not verify signatures. After a download, save the file and run `tf-verify` on it to check `meta.signatures`.

---

## Architecture

### Component Diagram

```
┌──────────────────────────────────────────────────────────┐
│  python -m techfacts.cli.diff artifacts                  │
│            │                                             │
│            ▼                                             │
│  techfacts.registry.load_artifact()                      │
│            │                                             │
│            ▼                                             │
│  RemoteRegistryClient.download_artifact()                │
│    - URL validation   - cache lookup                     │
│    - retry logic      - TechFactsArtifact validation     │
└────────────┬─────────────────────────┬───────────────────┘
             │                         │
             ▼                         ▼
   ┌──────────────────┐      ┌──────────────────┐
   │ Remote Registry  │      │ Local Cache      │
   │ (urllib.request) │      │ ~/.techfacts/    │
   │                  │      │ cache/           │
   └──────────────────┘      └──────────────────┘
```

### Data Flow

1. **URL detection:** `is_url()` returns true for a path that starts with `http://` or `https://`.
2. **URL validation:** The client rejects a URL with no scheme, no host, or a scheme other than `http` and `https`. For `http`, it issues a `UserWarning`.
3. **Cache check:** The client looks for `~/.techfacts/cache/<sha256-of-url>.json`. A valid cache hit returns without any network request.
4. **Authentication:** The client adds `Authorization` (Bearer token) and `X-API-Key` headers when you provide them.
5. **Download:** `urllib.request.urlopen()` with a 30-second timeout and up to 3 attempts.
6. **Validation:** The client parses the JSON and builds a `TechFactsArtifact`.
7. **Cache write:** The client saves the raw JSON after validation succeeds.

### Dependencies

The HTTP, cache, and retry code uses the Python standard library (`urllib`, `json`, `hashlib`, `pathlib`, `time`). Artifact validation uses the `TechFactsArtifact` model, which depends on `pydantic`.

---

## Quick Start

### Prerequisites

- TechFacts installed: `pip install techfacts`
- Network access to the registry
- Credentials, if the registry needs them

### Basic Usage

```bash
# Compare a local file with a remote artifact
python -m techfacts.cli.diff artifacts local-build.json https://vendor.example.com/artifacts/v1.0.0.json

# Compare two remote artifacts
python -m techfacts.cli.diff artifacts \
  https://vendor.example.com/artifacts/v1.0.0.json \
  https://vendor.example.com/artifacts/v1.1.0.json
```

### With Authentication

```bash
# Bearer token
python -m techfacts.cli.diff artifacts \
  https://api.vendor.example.com/artifacts/baseline.json \
  https://api.vendor.example.com/artifacts/updated.json \
  --auth-token "${REGISTRY_TOKEN}"

# API key (X-API-Key header)
python -m techfacts.cli.diff artifacts \
  https://registry.example.com/v1.json \
  https://registry.example.com/v2.json \
  --api-key "${REGISTRY_API_KEY}"
```

The CLI reads credentials from its options only. It does not read credentials from environment variables, so pass the variable with `--auth-token "${VAR}"` as shown.

---

## Authentication Methods

### 1. Bearer Token

**Option:** `--auth-token`

**Header:** `Authorization: Bearer <token>`

If the token does not start with `Bearer `, the client adds the prefix:

```bash
# Both send the same header
--auth-token "Bearer abc123"
--auth-token "abc123"
```

With one `--auth-token`, the client sends the same header to every URL in the command.

### 2. API Key

**Option:** `--api-key`

**Header:** `X-API-Key: <key>`

```bash
python -m techfacts.cli.diff artifacts \
  https://registry.example.com/v1.json \
  https://registry.example.com/v2.json \
  --api-key "${REGISTRY_API_KEY}"
```

### 3. Custom Headers (Python API)

`download_artifact` accepts a `headers` dictionary:

```python
from techfacts.registry import RemoteRegistryClient

client = RemoteRegistryClient()

artifact = client.download_artifact(
    url="https://api.vendor.example.com/artifacts/v1.json",
    headers={
        "Authorization": "Bearer xyz789",
        "X-Custom-Header": "custom-value",
    },
)
```

### 4. Mutual TLS (mTLS)

Not supported. Download the file with `curl` and use the local copy:

```bash
curl \
  --cert client-cert.pem \
  --key client-key.pem \
  --cacert ca-cert.pem \
  https://secure.vendor.example.com/artifacts/v1.json \
  -o artifact.json

python -m techfacts.cli.diff artifacts artifact.json local-build.json
```

---

## Caching Behavior

### Cache Location

**Directory:** `~/.techfacts/cache/`. The CLI has no option to change it. The Python class accepts `cache_dir`.

**File name:** SHA-256 hash of the URL, plus `.json` (64 hexadecimal characters).

```
~/.techfacts/cache/
├── c3c1c598ca62e0bf7a25126e39ced24b132208448a50e1a2951b4633dc2bf57d.json
└── e9600259df7bdde40630927e92c6c6401f27d4db10e52792414e4881a6851a51.json
```

### Cache Lifecycle

**Duration:** No expiry. A cached file stays until you remove it or pass `--force-refresh`.

**Implication:** Publish an updated artifact at a new URL (for example `/v1.0.1.json`). If you replace the file at the same URL, clients keep reading the cached copy.

**Corrupt cache:** If a cache file does not parse as JSON or fails model validation, the client ignores it and downloads again.

### Cache Operations

#### Force Refresh

```bash
python -m techfacts.cli.diff artifacts \
  https://vendor.example.com/v1.json \
  https://vendor.example.com/v2.json \
  --force-refresh
```

#### Clear the Cache

```bash
# Clear everything
rm -rf ~/.techfacts/cache/

# Find the cache file for one URL
python3 -c "
import hashlib
url = 'https://vendor.example.com/v1.json'
print(hashlib.sha256(url.encode()).hexdigest())
"
```

#### Python API

```python
from techfacts.registry import RemoteRegistryClient

client = RemoteRegistryClient()

# Remove the cache entry for one URL (returns 1 if it existed, else 0)
client.clear_cache(url="https://vendor.example.com/v1.json")

# Remove all cache entries (returns the number removed)
client.clear_cache()

# Cache statistics
info = client.get_cache_info()
print(info["cache_dir"])
print(info["total_files"])
print(info["total_size_bytes"])
print(info["total_size_mb"])
```

---

## Security Considerations

### HTTPS vs HTTP

**HTTPS** encrypts the transfer and authenticates the server through its certificate. Use HTTPS.

**HTTP** sends the artifact and any credentials in plaintext. The client allows it and prints a warning. It does not prompt and has no override variable:

```
remote.py:100: UserWarning: Using insecure HTTP connection: http://127.0.0.1:18931/v1.json. Consider using HTTPS.
```

### Signatures

The client validates the artifact structure only. A download over HTTPS proves the server's identity, not the vendor's. Save the file and run `tf-verify` with the vendor's public key to check `meta.signatures`:

```bash
curl -o vendor-artifact.json https://vendor.example.com/artifacts/v1.0.0.json
tf-verify vendor-artifact.json --public-key vendor-public.pem
```

### Certificate Validation

Python's default SSL context validates certificates against the system trust store.

For a private CA, point OpenSSL at your bundle:

```bash
export SSL_CERT_FILE=/path/to/custom-ca-bundle.crt
python -m techfacts.cli.diff artifacts \
  https://private-registry.example.com/v1.json \
  https://private-registry.example.com/v2.json
```

The CLI and `RemoteRegistryClient` have no option to disable certificate validation.

### Credential Storage

Avoid passing a literal secret on the command line. It lands in shell history and the process list. Read it from a CI secret or a secrets manager:

```bash
python -m techfacts.cli.diff artifacts \
  https://vendor.example.com/v1.json \
  https://vendor.example.com/v2.json \
  --auth-token "$(aws secretsmanager get-secret-value --secret-id techfacts/token --query SecretString --output text)"
```

### Network Security

`urllib` reads the standard proxy variables:

```bash
export HTTPS_PROXY=http://proxy.corp.example.com:8080
python -m techfacts.cli.diff artifacts https://vendor.example.com/v1.json local.json
```

Allow outbound HTTPS (port 443) to the registry hosts:

```bash
curl -I https://vendor.example.com/artifacts/v1.json
```

---

## Integration Examples

### GitHub Actions

```yaml
name: Supply Chain Validation

on:
  schedule:
    - cron: '0 0 * * *'  # Daily at midnight

jobs:
  validate-supply-chain:
    runs-on: ubuntu-latest
    steps:
      - name: Install TechFacts
        run: pip install techfacts

      - name: Compare production against vendor baseline
        run: |
          python -m techfacts.cli.diff artifacts \
            https://vendor.example.com/artifacts/baseline-v1.0.0.json \
            software_artifacts/production.json \
            --api-key "${{ secrets.VENDOR_API_KEY }}" \
            --format json \
            --output drift-report.json
        continue-on-error: true

      - name: Check for drift
        run: |
          RISK=$(jq -r '.risk_level' drift-report.json)
          if [ "$RISK" == "CRITICAL" ] || [ "$RISK" == "HIGH" ]; then
            echo "::error::Supply chain drift detected (Risk: $RISK)"
            exit 1
          fi

      - name: Upload drift report
        uses: actions/upload-artifact@v4
        with:
          name: supply-chain-drift-report
          path: drift-report.json
```

### GitLab CI

```yaml
supply-chain-monitor:
  stage: validate
  image: python:3.12
  script:
    - pip install techfacts
    - |
      python -m techfacts.cli.diff artifacts \
        https://vendor.example.com/artifacts/v${BASELINE_VERSION}.json \
        https://vendor.example.com/artifacts/v${LATEST_VERSION}.json \
        --auth-token "${VENDOR_ACCESS_TOKEN}" \
        --format html \
        --output supply-chain-report.html
  artifacts:
    paths:
      - supply-chain-report.html
    expire_in: 90 days
  only:
    - schedules
```

### Python Script

```python
#!/usr/bin/env python3
"""Compare a production artifact against a vendor-hosted baseline."""
import sys

from techfacts.analysis.sbom_diff import SBOMDiff
from techfacts.registry import load_artifact


def main() -> int:
    production = load_artifact("production-artifact.json")
    vendor_baseline = load_artifact(
        "https://vendor.example.com/artifacts/baseline-v1.0.0.json",
        auth_token="xyz789",
    )

    report = SBOMDiff().compare_artifacts(vendor_baseline, production)

    print(f"Risk level: {report.risk_level.value}")
    print(f"Components added: {report.summary.added_count}")
    print(f"Components removed: {report.summary.removed_count}")

    return 1 if report.risk_level.value in ("HIGH", "CRITICAL") else 0


if __name__ == "__main__":
    sys.exit(main())
```

`compare_artifacts(baseline, updated)` takes the baseline first.

### Docker Container

```dockerfile
FROM python:3.12-slim

RUN pip install techfacts

# The client caches under ~/.techfacts/cache (the root user's home here)
VOLUME /root/.techfacts/cache

ENTRYPOINT ["python", "-m", "techfacts.cli.diff", "artifacts"]
CMD ["--help"]
```

**Usage:**

```bash
docker build -t techfacts-diff .

docker run \
  -v "$(pwd)/cache:/root/.techfacts/cache" \
  techfacts-diff \
    https://vendor.example.com/v1.json \
    https://vendor.example.com/v2.json \
    --api-key "${REGISTRY_API_KEY}"
```

---

## Troubleshooting

### Issue: download failure after retries

**Symptom (from a run against a missing path, 404):**
```
Unexpected error: HTTP Error 404: Failed to download artifact from
http://127.0.0.1:18931/nope.json: HTTP 404
```

For a 5xx response or a network error, the client retries up to 3 times (waits of 1 and 2 seconds) and then reports `Failed to download artifact from <url> after 3 attempts: <reason>`. A 4xx response fails on the first attempt.

**Solutions:**

1. Check network connectivity:
   ```bash
   curl -I https://vendor.example.com/v1.json
   ```
2. Verify DNS resolution:
   ```bash
   nslookup vendor.example.com
   ```
3. Raise the timeout (Python API only; the CLI uses 30 seconds):
   ```python
   from techfacts.registry import RemoteRegistryClient

   client = RemoteRegistryClient(timeout=60)
   artifact = client.download_artifact("https://vendor.example.com/v1.json")
   ```
4. Use a proxy:
   ```bash
   export HTTPS_PROXY=http://proxy.corp.example.com:8080
   ```

### Issue: HTTP 401 or 403

The registry rejected the credentials. The client does not retry a 4xx response.

1. Test the credentials with `curl`:
   ```bash
   curl -H "X-API-Key: ${REGISTRY_API_KEY}" https://api.vendor.example.com/artifacts/v1.json
   ```
2. Check that you used the right option: `--auth-token` for a Bearer token, `--api-key` for an API key.
3. Request a fresh token from the vendor if it expired.

### Issue: SSL certificate verification failed

1. Add the CA certificate to the system trust store:
   ```bash
   # macOS
   sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca-cert.pem

   # Linux
   sudo cp ca-cert.pem /usr/local/share/ca-certificates/
   sudo update-ca-certificates
   ```
2. Or set a custom CA bundle:
   ```bash
   export SSL_CERT_FILE=/path/to/ca-bundle.crt
   ```
3. Inspect the certificate chain:
   ```bash
   openssl s_client -connect private-registry.example.com:443 -showcerts
   ```

### Issue: invalid JSON response

**Symptom (from a run against a file that holds `not json`):**
```
Invalid JSON in artifact file: Invalid JSON response from
http://127.0.0.1:18931/bad.json: line 1 column 1 (char 0)
```

1. Check that the URL returns JSON:
   ```bash
   curl https://vendor.example.com/artifacts/v1.json | jq .
   ```
2. Check for an HTML error page: `curl -I` should show `Content-Type: application/json`.
3. The client does not retry invalid JSON. Fix the URL or the hosted file.

### Issue: stale artifact

The client returns the cached copy of a URL with no expiry check. Run with `--force-refresh` or delete the cache file.

---

## Additional Resources

- **Artifact Diff Guide:** [sbom-diff-validation.md](./sbom-diff-validation.md)
- **Multi-Signature Workflow:** [multi-signature-workflow.md](./multi-signature-workflow.md)
- **CLI Guide:** [../CLI_GUIDE.md](../CLI_GUIDE.md)
- **Source:** `src/techfacts/registry/remote.py`
