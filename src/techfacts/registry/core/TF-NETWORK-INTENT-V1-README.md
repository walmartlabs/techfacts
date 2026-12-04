# TF_NETWORK_INTENT_V1 Baseline Reference

**Baseline ID**: `TF_NETWORK_INTENT_V1`  
**Version**: 1.0.0  
**Controls**: 9  
**Definition**: [`tf-network-intent-v1.json`](./tf-network-intent-v1.json)

---

## Overview

The TechFacts Network Transparency Standard requires a vendor to declare every network connection the product makes or accepts. It follows a "Silence is Deny" rule: a connection that the artifact does not declare is not authorized.

The baseline reads the declared network requirements from the vendor template: `security_profiles.connectivity.network_requirements`. In a Markdown template these come from the Network Rules table. Each entry carries these fields:

| Field | Meaning |
| :--- | :--- |
| `direction` | `inbound` or `outbound` |
| `port_range` | A port, a range such as `8000-8100`, or `any` |
| `protocol` | `TCP`, `UDP` or `ICMP` |
| `remote_endpoint` | Remote IP, CIDR, hostname, or `*` for any |
| `purpose` | Why the connection exists |
| `frequency` | `CONTINUOUS`, `ON_DEMAND`, `PERIODIC` or `STARTUP_ONLY` |
| `behavior_type` | Category such as `WEB_SERVICE`, `DATABASE` or `TIME_SYNC` |
| `authentication_method` | How the connection authenticates |
| `encryption_method` | For example `TLS 1.3` or `none` |
| `data_classification` | Sensitivity of the data on the connection |
| `max_connections` | Expected concurrent connections |

The field reference is [docs/SCHEMA.md](../../../../docs/SCHEMA.md) (`NetworkRequirement`).

### Control catalog

| Control | Title | Severity | Type |
| :--- | :--- | :--- | :--- |
| `TF-NET-001` | Explicit Ingress Declaration | CRITICAL | Enforced |
| `TF-NET-002` | No 'Any' Source for Management | HIGH | Enforced |
| `TF-NET-003` | No Wildcard Egress Destinations | CRITICAL | Enforced |
| `TF-NET-004` | Documented Business Purpose | MEDIUM | Enforced |
| `TF-NET-005` | Protocol Validity Check | INFO | Informational |
| `TF-NET-006` | Continuous Management Port Exposure | MEDIUM | Enforced |
| `TF-NET-007` | Behavior Type Validation | LOW | Informational |
| `TF-NET-008` | Data Classification Encryption Match | HIGH | Enforced |
| `TF-NET-009` | Connection Limit Reasonability | MEDIUM | Heuristic (MANUAL result becomes a deviation) |

A control result is PASS, FAIL, MANUAL (a human must confirm), INFO, ERROR (the checker raised) or DISCLOSED (the vendor acknowledged a FAIL). The artifact records FAIL, MANUAL, ERROR and DISCLOSED results as deviations.

---

## Controls

### TF-NET-001: Explicit Ingress Declaration
**Severity**: CRITICAL  
**Category**: CONNECTIVITY

**Requirement**: Every listening port (TCP/UDP) must appear in `network_requirements` with `direction: inbound`.

**Data source**: The checker takes the listening ports from the first source it finds: SBOM-derived port metadata, the SBOM `exposed_ports`, or (for an intent-only template with neither) the inbound rules in the template itself. It compares them with the declared inbound rules.
- PASS: every discovered port is declared.
- FAIL: one or more discovered ports are not declared.
- MANUAL: no port data is available, or ports were discovered and the template declares no inbound rules.

The check matches single port numbers. List each inbound port on its own row, because a range such as `8000-8100` does not declare the ports inside it.

**Remediation**: Add each port to the Network Rules table, or disable the service.

---

### TF-NET-002: No 'Any' Source for Management
**Severity**: HIGH  
**Category**: CONNECTIVITY  
**References**: NIST SC-7

**Requirement**: The management ports 22, 80, 443, 3389 and 5900 must not accept a remote endpoint of `0.0.0.0/0`, `::/0`, `*` or `any`. Scope them to a subnet, a VPN range or a management interface.

**Result**:
- FAIL: a management port declares an any-source endpoint.
- MANUAL: an inbound management port has `authentication_method: none`, or has an any-source endpoint with no declared authentication method, or no inbound rules are declared at all.
- PASS: management ports are scoped, or none are declared.

**Example** (Network Rules table):
```markdown
| Direction | Port | Protocol | Endpoint | Purpose | Type | Auth | Encryption |
|---|---|---|---|---|---|---|---|
| inbound | 22 | TCP | 10.8.0.0/24 | SSH administration from the VPN subnet | REMOTE_MANAGEMENT | certificate | SSH |
```

---

### TF-NET-003: No Wildcard Egress Destinations
**Severity**: CRITICAL  
**Category**: CONNECTIVITY

**Requirement**: Outbound rules cannot use `*`, `0.0.0.0/0`, `::/0`, `any` or `internet` as the destination. Declare specific hostnames or IP ranges.

**Result**:
- FAIL: one or more outbound rules use a wildcard destination.
- MANUAL: no outbound rules are declared.
- PASS: every outbound rule names a specific destination.

---

### TF-NET-004: Documented Business Purpose
**Severity**: MEDIUM  
**Category**: CONNECTIVITY

**Requirement**: Every declared rule needs a `purpose` that says why the connection exists. A purpose shorter than 5 characters (after trimming whitespace) counts as missing, so write a sentence that names the service and its function.

**Result**:
- FAIL: one or more rules have a missing, empty or shorter-than-5-character purpose.
- MANUAL: no network rules are declared.
- PASS: every rule has a purpose.

Good purposes name the service and the function: "HTTPS API for the mobile app", "NTP time sync for audit log accuracy". Purposes such as "Required" or "Port 80" repeat the port or explain nothing.

---

### TF-NET-005: Protocol Validity Check
**Severity**: INFO (`informational_only`)  
**Category**: CONNECTIVITY

**Purpose**: Flag an inbound rule whose purpose names a protocol that does not match the port. The check covers single ports from a built-in list of 28 standard ports and skips ranges and `any`. It flags a purpose that:
- contains "http" on a port other than 80, 443, 8080 or 8443 (for example, "HTTP admin page" on port 22);
- contains "mqtt" on a port other than 1883 or 8883;
- contains "ssh" on a port other than 22.

The result is INFO and never a failure.

---

### TF-NET-006: Continuous Management Port Exposure
**Severity**: MEDIUM  
**Category**: CONNECTIVITY  
**References**: NIST AC-17

**Requirement**: An inbound management port (22, 80, 443, 3389, 5900) with `frequency: CONTINUOUS` must justify 24/7 availability in its `purpose`, or use `ON_DEMAND` or `PERIODIC`.

**Result**:
- MANUAL: a continuous management port has no justification.
- PASS: no continuous management ports, or each has a justification.

---

### TF-NET-007: Behavior Type Validation
**Severity**: LOW (`informational_only`)  
**Category**: CONNECTIVITY

**Purpose**: Check that `behavior_type` fits the port and protocol (for example port 502 as `INDUSTRIAL_PROTOCOL`, not `WEB_SERVICE`). The result is INFO and never a failure.

---

### TF-NET-008: Data Classification Encryption Match
**Severity**: HIGH  
**Category**: CONNECTIVITY  
**References**: NIST SC-8, NIST SC-13

**Requirement**: A connection that carries `confidential` or `restricted` data must use strong encryption: TLS 1.3, TLS 1.2, IPsec, AES-256 or AES-128-GCM.

**Result**:
- FAIL: a confidential or restricted connection has no encryption or a weak method, or an internal connection has `encryption_method: none`.
- INFO: no rule declares a `data_classification`.
- PASS: every classified rule has suitable encryption.

---

### TF-NET-009: Connection Limit Reasonability
**Severity**: MEDIUM (`informational_only`)  
**Category**: CONNECTIVITY

**Purpose**: Check that `max_connections` is plausible for the port on inbound rules. A rule draws a warning when its limit exceeds 3 times the typical value the checker holds for that port (for example 50 for SSH, 10000 for HTTPS), or when the port is 22, 3389 or 5900 and the limit exceeds 500. Ranges, `any` and ports without a typical value are not checked.

**Result**: INFO when no inbound rule declares `max_connections`; MANUAL when a limit looks unreasonable; PASS otherwise. The artifact records a MANUAL result as a deviation, so a flagged limit needs a justification even though the `informational_only` flag is set in the baseline JSON.

---

## Example template section

```markdown
## Network Rules

| Direction | Port | Protocol | Endpoint | Purpose | Type | Auth | Encryption | Classification | Freq |
|---|---|---|---|---|---|---|---|---|---|
| inbound | 443 | TCP | 192.168.1.0/24 | HTTPS management console for the plant network | WEB_SERVICE | certificate | TLS 1.3 | internal | ON_DEMAND |
| outbound | 443 | TCP | updates.vendor.example | Firmware update check | SOFTWARE_UPDATE | certificate | TLS 1.3 | public | PERIODIC |
| outbound | 123 | UDP | pool.ntp.org | NTP time synchronization | TIME_SYNC | none | none | public | CONTINUOUS |
```

`techfacts-template.md` lists the accepted values for each column.

---

## Usage

Run the baseline with the other seven:

```bash
tf-generate --input techfacts-template.md --all-baselines --no-interactive --no-sign
```

Run it alone:

```bash
tf-generate --input techfacts-template.md --baseline TF_NETWORK_INTENT_V1 --no-interactive --no-sign
```

Check the template before you generate, then check the artifact:

```bash
tf-validate-template techfacts-template.md
tf-validate techfacts-artifact.json --no-strict
```

`tf-validate` takes one artifact file. It checks the schema, the format version, the signatures (with `--public-key`) and the baseline references.

To feed a firewall workflow, export the declared network rules as JSON:

```bash
tf-generate --input techfacts-template.md --all-baselines --no-interactive --no-sign \
  --export-network-rules network-rules.json
```

---

## Related baselines

- `TF_NETWORK_INFRASTRUCTURE_V1`: Layer 3/4 requirements (IP assignment, DHCP options, MTU and QoS, multicast, DNS)
- `TF_CORE_V1`: software update, disclosure policy and BOM publication
- `TF_IEC62443_SL_V1`: IEC 62443-4-2 Security Level Capability scoring

---

**Questions?** https://github.com/walmartlabs/techfacts/issues  
**Documentation**: https://github.com/walmartlabs/techfacts/tree/main/docs
