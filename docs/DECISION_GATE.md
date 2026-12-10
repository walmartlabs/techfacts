# TechFacts Decision Gate

The Decision Gate extracts 15 key questions from a TechFacts artifact
into a compact JSON file for internal security review automation.

## Usage

```bash
tf-generate --input template.md --all-baselines --export-decision-gate decision-gate.json
```

`--export-decision-gate PATH` writes the JSON to `PATH` in the same run that writes the artifact. The gate covers one component: `tf-generate` stops with an error for an artifact with more than one. The file has 16 keys: `product` and one key for each question.

## The 15 Questions

The "Gate key" column names the key in the exported JSON. The "Artifact field" column names where `tf-generate` reads the value. A value of `null` means the vendor did not declare the answer. `critical_cve_count` is `null` when the vendor supplied no VEX: `tf-generate` counts CVEs from the VEX only, so it cannot tell zero from unknown without one.

| # | Question | Gate key | Artifact field | Type | Example |
|---|---|---|---|---|---|
| 1 | Does it phone home? | `outbound_connections` | outbound `network_requirements` (`remote_endpoint`, `port_range`, `protocol`) | array | `[{"endpoint": "api.example.com", "port": "443", "protocol": "TCP"}]` |
| 2 | Default credentials? | `default_credentials` | `default_credentials_exist` | bool or null | `false` |
| 3 | Update mechanism? | `update_mechanism` | `update_mechanism` | string or null | `"automatic_update"` |
| 4 | Critical CVE count | `critical_cve_count` | `vulnerability_summary.critical_count`, which only a VEX fills | number or null | `0` |
| 5 | Encrypted at rest? | `encrypted_at_rest` | an `at_rest` entry in `encryption_capabilities` that is enabled by default | bool | `true` |
| 6 | Encrypted in transit? | `encrypted_in_transit` | `tls_enforced` | bool or null | `true` |
| 7 | Auth methods | `auth_methods` | `authentication_methods` | array | `["ldap", "x509_certificate"]` |
| 8 | MFA supported? | `mfa_supported` | `mfa_supported` | bool or null | `true` |
| 9 | EOL date | `eol_date` | `eol_date` | string or null | `"2030-12-31"` |
| 10 | Cloud dependencies? | `cloud_dependencies` | `requires_cloud_connectivity` | bool or null | `false` |
| 11 | Inbound port count | `inbound_port_count` | inbound `network_requirements` | number | `3` |
| 12 | Secure boot? | `secure_boot` | `secure_boot_enabled` | bool or null | `true` |
| 13 | Certifications | `certifications` | `vendor_governance.certifications` | array | `["ISO 27001", "SOC 2"]` |
| 14 | Incident SLA (hours) | `incident_sla_hours` | `incident_notification_hours` | number or null | `72` |
| 15 | Deviations | `deviations` | `components[].deviations` | array | see below |

Field names follow [SCHEMA.md](SCHEMA.md). `default_credentials_exist`, `tls_enforced`, `mfa_supported` and `secure_boot_enabled` live in the security profile, `update_mechanism` and `eol_date` in the lifecycle profile, `requires_cloud_connectivity` in the cloud profile, and `incident_notification_hours` in the compliance profile.

### Deviations

The `deviations` array lists every control of the component that did not pass: results with status FAIL, MANUAL or ERROR, and failed controls the vendor disclosed in the template. Passed controls do not appear. Each entry has `control_id`, `status`, `risk_level`, `requirement` and `justification`:

```json
{
  "control_id": "TF_VEX_VALIDATION_V1-TF-VEX-004",
  "status": "NON_COMPLIANT",
  "risk_level": "UNASSESSED",
  "requirement": "VEX document must be updated within the last 180 days. ...",
  "justification": "Auto-generated: Review required"
}
```

`status` is `NON_COMPLIANT` (the check ran and the control failed), `PARTIAL` (the vendor states partial compliance) or `UNVERIFIED` (the control needs manual verification or its check raised an error). `risk_level` is `INFO`, `ACCEPTED_LOW`, `ACCEPTED_MEDIUM`, `CRITICAL` or `UNASSESSED`. `UNASSESSED` means nobody rated the risk. With `--no-interactive`, every deviation has risk level `UNASSESSED` and the justification `Auto-generated: Review required`.

## Integration Examples

### Python

```python
import json

with open("decision-gate.json") as f:
    gate = json.load(f)

if gate["default_credentials"] is not False:
    raise Exception("BLOCKED: default credentials present or not declared")

if gate["critical_cve_count"] is None:
    raise Exception("BLOCKED: no VEX supplied, so critical CVEs were not counted")

if gate["critical_cve_count"] > 0:
    raise Exception(f"BLOCKED: {gate['critical_cve_count']} critical CVEs")
```

### jq

```bash
# List the hosts the device contacts
jq '.outbound_connections' decision-gate.json

# Exit non-zero unless the vendor declared no default credentials
jq -e '.default_credentials == false' decision-gate.json

# Exit non-zero unless a VEX reports zero critical CVEs
jq -e '.critical_cve_count == 0' decision-gate.json
```
