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

- **HTTP and HTTPS:** HTTPS is the intended scheme. HTTP works without credentials and prints a warning. The client refuses to send a credential over HTTP.
- **Authentication:** Bearer token (`TECHFACTS_REGISTRY_TOKEN`) and API key (`TECHFACTS_REGISTRY_API_KEY`, sent as `X-API-Key`). The CLI also accepts `--auth-token` and `--api-key`.
- **Redirects:** The client stops at a redirect from HTTPS to HTTP and drops credential headers on a redirect to another origin.
- **Caching:** One file per HTTPS URL under `~/.techfacts/cache/`, readable by your account only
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
2. **URL validation:** The client rejects a URL with no scheme, no host, or a scheme other than `http` and `https`. For `http`, it refuses a request that carries a credential and issues a `UserWarning` for any other.
3. **Cache check:** For an `https` URL, the client looks for `~/.techfacts/cache/<sha256-of-url>.json`. A valid cache hit returns without any network request.
4. **Authentication:** The client adds `Authorization` (Bearer token) and `X-API-Key` headers when you provide them.
5. **Download:** A `urllib.request` opener with a 30-second timeout and up to 3 attempts. Its redirect handler refuses a redirect from HTTPS to another scheme. On a redirect that changes the scheme, host or port, it removes `Authorization`, `X-API-Key`, `Cookie` and `Proxy-Authorization`.
6. **Validation:** The client parses the JSON and builds a `TechFactsArtifact`.
7. **Cache write:** For an `https` URL, the client saves the raw JSON with mode 0600 after validation succeeds. It does not cache a plain-HTTP download.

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
# Bearer token, read without echo so it stays out of shell history
read -rs TECHFACTS_REGISTRY_TOKEN && export TECHFACTS_REGISTRY_TOKEN
python -m techfacts.cli.diff artifacts \
  https://api.vendor.example.com/artifacts/baseline.json \
  https://api.vendor.example.com/artifacts/updated.json

# API key (X-API-Key header), copied from a CI secret
export TECHFACTS_REGISTRY_API_KEY="${REGISTRY_API_KEY}"
python -m techfacts.cli.diff artifacts \
  https://registry.example.com/v1.json \
  https://registry.example.com/v2.json
```

The CLI reads `TECHFACTS_REGISTRY_TOKEN` and `TECHFACTS_REGISTRY_API_KEY`. `--auth-token` and `--api-key` override the variables. Other local users can read a command line from the process list, so the CLI warns when you use either option:

```
Warning: other local users can read --api-key from the process list. Set TECHFACTS_REGISTRY_API_KEY instead.
```

With a credential, both URLs must use HTTPS and share one origin. See [Security Considerations](#security-considerations).

---

## Authentication Methods

### 1. Bearer Token

**Environment variable:** `TECHFACTS_REGISTRY_TOKEN` (option: `--auth-token`)

**Header:** `Authorization: Bearer <token>`

If the token does not start with `Bearer `, the client adds the prefix:

```bash
# Both send the same header
export TECHFACTS_REGISTRY_TOKEN="Bearer abc123"
export TECHFACTS_REGISTRY_TOKEN="abc123"
```

The CLI sends the token to every URL in the command, so it refuses two URLs on different origins.

### 2. API Key

**Environment variable:** `TECHFACTS_REGISTRY_API_KEY` (option: `--api-key`)

**Header:** `X-API-Key: <key>`

```bash
export TECHFACTS_REGISTRY_API_KEY="${REGISTRY_API_KEY}"
python -m techfacts.cli.diff artifacts \
  https://registry.example.com/v1.json \
  https://registry.example.com/v2.json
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

The client treats `Authorization`, `X-API-Key`, `Cookie` and `Proxy-Authorization` in `headers` as credentials: it refuses them over HTTP and drops them on a redirect to another origin.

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

**Permissions:** A download may have needed a credential, so the client creates the directory with mode 0700 and writes each file with mode 0600. A directory an earlier release created keeps its mode. Run `chmod 700 ~/.techfacts/cache` to tighten it.

**Scope:** HTTPS downloads only. A plain-HTTP response could have been changed in transit, so the client neither caches it nor reads a cached copy.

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

**HTTP** sends the artifact in plaintext, and anyone on the network path can read or change it. The client refuses to send a credential over HTTP, before it connects:

```
Error: Refusing to send registry credentials over plain HTTP to http://127.0.0.1:18931/v1.json. Use an HTTPS URL.
```

Without a credential, the client allows HTTP, prints a warning, and skips the cache. It does not prompt and has no override variable:

```
UserWarning: Using insecure HTTP connection: http://127.0.0.1:18931/v1.json. Consider using HTTPS.
```

### Redirects

The client follows redirects with two limits:

- A redirect from HTTPS to another scheme stops the download with an error.
- A redirect to another origin (a different scheme, host or port) arrives without `Authorization`, `X-API-Key`, `Cookie` and `Proxy-Authorization`. A registry that sends downloads to a CDN must give the CDN a URL that works without them, such as a pre-signed URL.

### Credential Scope

The CLI sends one token or key to every URL in the command. With a credential set, it refuses two URLs on different origins before it downloads anything:

```
Error: Refusing to send registry credentials to two origins (https://reg-a.example.com, https://reg-b.example.com). Download one artifact on its own and pass the local file.
```

Download the second artifact with its own credential, for example with `curl`, and pass the local file.

### Secrets in URLs

A pre-signed URL carries its secret in the query string. The diff report names a remote artifact by the last segment of the URL path, such as `v1.json`. Terminal lines and error messages drop user info and the fragment and replace the query with `?<redacted>`:

```
Downloading baseline: http://127.0.0.1:9/v1.json?<redacted>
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

Set `TECHFACTS_REGISTRY_TOKEN` or `TECHFACTS_REGISTRY_API_KEY` from a CI secret or a secrets manager. A secret on the command line lands in shell history and the process list:

```bash
export TECHFACTS_REGISTRY_TOKEN="$(aws secretsmanager get-secret-value --secret-id techfacts/token --query SecretString --output text)"
python -m techfacts.cli.diff artifacts \
  https://vendor.example.com/v1.json \
  https://vendor.example.com/v2.json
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
        env:
          TECHFACTS_REGISTRY_API_KEY: ${{ secrets.VENDOR_API_KEY }}
        run: |
          python -m techfacts.cli.diff artifacts \
            https://vendor.example.com/artifacts/baseline-v1.0.0.json \
            software_artifacts/production.json \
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
    - export TECHFACTS_REGISTRY_TOKEN="${VENDOR_ACCESS_TOKEN}"
    - |
      python -m techfacts.cli.diff artifacts \
        https://vendor.example.com/artifacts/v${BASELINE_VERSION}.json \
        https://vendor.example.com/artifacts/v${LATEST_VERSION}.json \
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
import os
import sys

from techfacts.analysis.sbom_diff import SBOMDiff
from techfacts.registry import load_artifact


def main() -> int:
    production = load_artifact("production-artifact.json")
    vendor_baseline = load_artifact(
        "https://vendor.example.com/artifacts/baseline-v1.0.0.json",
        auth_token=os.environ["TECHFACTS_REGISTRY_TOKEN"],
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

# -e with no value copies the variable from your shell
docker run \
  -e TECHFACTS_REGISTRY_API_KEY \
  -v "$(pwd)/cache:/root/.techfacts/cache" \
  techfacts-diff \
    https://vendor.example.com/v1.json \
    https://vendor.example.com/v2.json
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
   curl -H "X-API-Key: ${TECHFACTS_REGISTRY_API_KEY}" https://api.vendor.example.com/artifacts/v1.json
   ```
2. Check that you set the right variable: `TECHFACTS_REGISTRY_TOKEN` for a Bearer token, `TECHFACTS_REGISTRY_API_KEY` for an API key.
3. Check whether the registry redirects to another host. That host receives no credential (see [Redirects](#redirects)).
4. Request a fresh token from the vendor if it expired.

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
