# TechFacts Vendor Template (Minimal)

> Minimum viable template: covers all required fields.
> Replace TODO values with your product data, then run:
> tf-generate --input this-file.md --all-baselines --no-sign

---

## Product Identity

- **Vendor:** TODO: Your company name
- **Product Name:** TODO: Product name and model
- **Version:** TODO: Version (e.g., 2.1.0)

## Governance

- **SDLC Attestation:** TODO: Yes or No

## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Type |
|---|---|---|---|---|---|
| inbound | 443 | TCP | TODO: Source IP, CIDR or hostname | TODO: What this port does (e.g., HTTPS management UI) | WEB_SERVICE |
| outbound | 123 | UDP | pool.ntp.org | NTP time synchronization | TIME_SYNC |

## Security

- **Default Credentials:** TODO: Yes or No
- **MFA Supported:** TODO: Yes or No
- **Session Timeout (min):** TODO: e.g., 30

## Lifecycle

- **EOL Date:** TODO: YYYY-MM-DD
- **SBOM:** TODO: ./bom/product-sbom.json

## Compliance

- **Incident Notification Hours:** TODO: e.g., 72
