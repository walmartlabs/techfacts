# TechFacts Control Audit

This document maps the 50 controls in the 8 active TechFacts baselines
against common security review questions, and lists what the controls
do not cover.

Baseline files: `src/techfacts/registry/core/*.json`. List them with
`tf-baselines list`, and show one with `tf-baselines show <baseline_id>`.

## Methodology

1. Inventory all 50 controls across 8 baselines
2. Map each control to the security review question it answers
3. Map the 15 Decision Gate questions to controls
4. List the regulations each control cites in its `refs` field
5. List review questions that no control checks

Sources for review questions:
- TechFacts Decision Gate (15 questions extracted from artifacts, see [DECISION_GATE.md](DECISION_GATE.md))
- SIG Lite / CAIQ v4 questionnaire categories
- Common procurement security checklists

## Control Inventory

| Baseline | Version | Controls |
|---|---|---|
| TF_CORE_V1 | 3.0.0 | 5 |
| TF_CRYPTO_ASSURANCE_V1 | 1.0.0 | 5 |
| TF_VEX_VALIDATION_V1 | 1.0.0 | 4 |
| TF_NETWORK_INTENT_V1 | 1.0.0 | 9 |
| TF_NETWORK_INFRASTRUCTURE_V1 | 1.0.0 | 5 |
| TF_IEC62443_SL_V1 | 1.0.0 | 10 |
| TF_IDENTITY_ACCESS_V1 | 1.0.0 | 6 |
| TF_LIFECYCLE_V1 | 1.0.0 | 6 |
| **Total** | | **50** |

### TF_CORE_V1: Core Baseline (5 controls)

| ID | Title | Review Question Answered |
|---|---|---|
| TF-CORE-007 | Software Update Mechanism | Is the update mechanism signed and secure? |
| TF-CORE-009 | Vulnerability Disclosure Policy | Does the vendor have a responsible disclosure policy? |
| TF-CORE-013 | SBOM Generation & Publication | Does the vendor provide a machine-readable SBOM? |
| TF-CORE-014 | VEX Publication for Known Vulnerabilities | Are known vulnerabilities tracked with exploitability status? |
| TF-CORE-015 | Cryptographic Asset Transparency (CBOM) | Are cryptographic assets documented in a CBOM? |

### TF_CRYPTO_ASSURANCE_V1: Cryptographic Assurance (5 controls)

| ID | Title | Review Question Answered |
|---|---|---|
| TF-CRYPTO-001 | No Weak or Deprecated Ciphers | Are deprecated ciphers (DES, 3DES, RC4, MD5, SHA1, RSA-1024, NULL ciphers) absent? |
| TF-CRYPTO-002 | Minimum Key Sizes | Do keys meet RSA-2048 / AES-128 / ECC-256 / SHA-256 minimums? |
| TF-CRYPTO-003 | Certificate Expiration Monitoring | Are all certificates valid (not expiring within 90 days)? |
| TF-CRYPTO-004 | Quantum-Safe Cryptography Awareness | Are quantum-vulnerable algorithms identified? (INFO severity) |
| TF-CRYPTO-005 | Secure Key Storage | Are keys stored in HSM, TPM, Secure Enclave or KMS, not the filesystem? |

### TF_VEX_VALIDATION_V1: Vulnerability Validation (4 controls)

| ID | Title | Review Question Answered |
|---|---|---|
| TF-VEX-001 | No Known Exploited Vulnerabilities (KEV) | Are CISA KEV entries absent? |
| TF-VEX-002 | No Critical Unpatched Vulnerabilities | Are CVSS >= 9.0 vulnerabilities patched? |
| TF-VEX-003 | Timely Vulnerability Response | Are investigations completed within 90 days? |
| TF-VEX-004 | VEX Document Freshness | Is the VEX document less than 180 days old? |

### TF_NETWORK_INTENT_V1: Network Transparency (9 controls)

| ID | Title | Review Question Answered |
|---|---|---|
| TF-NET-001 | Explicit Ingress Declaration | Are all listening ports documented? |
| TF-NET-002 | No 'Any' Source for Management | Are management ports restricted (no 0.0.0.0/0)? |
| TF-NET-003 | No Wildcard Egress Destinations | Are outbound destinations explicitly declared? |
| TF-NET-004 | Documented Business Purpose | Does each firewall rule have a stated purpose? |
| TF-NET-005 | Protocol Validity Check | Do protocol declarations match IANA assignments? |
| TF-NET-006 | Continuous Management Port Exposure | Are 24/7 management ports justified? |
| TF-NET-007 | Behavior Type Validation | Do port/protocol pairs match expected behavior types? |
| TF-NET-008 | Data Classification Encryption Match | Is confidential data encrypted in transit? |
| TF-NET-009 | Connection Limit Reasonability | Are max connection limits reasonable? |

### TF_NETWORK_INFRASTRUCTURE_V1: Infrastructure (5 controls)

| ID | Title | Review Question Answered |
|---|---|---|
| TF-INFRA-001 | IP Assignment Method Declaration | Is the IP assignment method declared? |
| TF-INFRA-002 | DHCP Options Requirements Declaration | Are non-standard DHCP requirements documented? |
| TF-INFRA-003 | MTU and QoS Requirements Declaration | Are jumbo frame or QoS requirements declared? |
| TF-INFRA-004 | Multicast Usage Declaration | Is multicast / mDNS / SSDP usage declared? |
| TF-INFRA-005 | DNS Requirements Declaration | Are DNS dependencies documented? |

### TF_IDENTITY_ACCESS_V1: Identity and Access (6 controls)

| ID | Title | Review Question Answered |
|---|---|---|
| TF-IAM-001 | Default Credential Declaration | Did the vendor state whether default credentials exist? |
| TF-IAM-002 | MFA Declaration | Did the vendor state whether MFA is supported? |
| TF-IAM-003 | Authentication Method Presence | Does the vendor list at least one authentication method? |
| TF-IAM-004 | Session Timeout Configured | Is the session timeout 30 minutes or less? |
| TF-IAM-005 | Incident Notification SLA | Is the incident notification window 72 hours or less? |
| TF-IAM-006 | Secure Boot Declaration | For IoT devices and appliances, did the vendor state whether secure boot is enabled? |

### TF_LIFECYCLE_V1: Lifecycle and Operational Security (6 controls)

| ID | Title | Review Question Answered |
|---|---|---|
| TF-LIFE-001 | EOL Date Minimum | Is the end-of-life date at least 18 months after the day the check runs? |
| TF-LIFE-002 | Backup Encryption Declaration | Did the vendor state whether backups are encrypted? |
| TF-LIFE-003 | Log Retention Minimum | Is log retention at least 30 days? |
| TF-LIFE-004 | Cloud Dependency Declaration | Did the vendor state whether the product needs cloud connectivity? |
| TF-LIFE-005 | Supplier Transparency | Does the vendor name at least one supplier? |
| TF-LIFE-006 | Encryption At Rest Declaration | Does the vendor declare at least one encryption capability? |

### TF_IEC62443_SL_V1: IEC 62443-4-2 Security Level Capability (10 controls)

| ID | Title | IEC 62443-4-2 Requirement |
|---|---|---|
| TF-SL-FR1-CR1.1 | Human User Identification and Authentication | CR 1.1 |
| TF-SL-FR1-CR1.2 | Software Process and Device Identification | CR 1.2 |
| TF-SL-FR2-CR2.1 | Authorization Enforcement | CR 2.1 |
| TF-SL-FR3-CR3.1 | Communication Integrity | CR 3.1 |
| TF-SL-FR3-CR3.2 | System Integrity During Operation | CR 3.2 |
| TF-SL-FR4-CR4.1 | Information Confidentiality | CR 4.1 |
| TF-SL-FR5-CR5.1 | Network Segmentation | CR 5.1 |
| TF-SL-FR6-CR6.1 | Audit Log Accessibility and Timely Response | CR 6.1 |
| TF-SL-FR6-CR6.2 | Vulnerability Disclosure and Patch Management | CR 6.2 |
| TF-SL-FR7-CR7.1 | Resource Availability and Denial of Service Protection | CR 7.1 |

These controls score the achieved security level (SL 1 to SL 4) for each foundational requirement. The artifact records the result in `iec62443_sl_capability`.

## Decision Gate Coverage

The Decision Gate extracts 15 questions from an artifact. This table maps each question to the control that checks the underlying field.

| # | Decision Gate Question | Control | What the control checks |
|---|---|---|---|
| 1 | Does it phone home? | TF-NET-003 | Outbound destinations are explicit, with no wildcard |
| 2 | Default credentials? | TF-IAM-001 | `default_credentials_exist` is declared |
| 3 | Update mechanism? | TF-CORE-007 | A signed update mechanism is declared |
| 4 | Critical CVE count | TF-VEX-002 | No unpatched CVSS >= 9.0 vulnerabilities |
| 5 | Encrypted at rest? | TF-LIFE-006 | At least one encryption capability is declared |
| 6 | Encrypted in transit? | TF-NET-008 | Confidential data uses TLS 1.2+ or IPsec |
| 7 | Auth methods | TF-IAM-003 | At least one authentication method is declared |
| 8 | MFA supported? | TF-IAM-002 | `mfa_supported` is declared |
| 9 | EOL date | TF-LIFE-001 | EOL date is at least 18 months out |
| 10 | Cloud dependencies? | TF-LIFE-004 | `requires_cloud_connectivity` is declared |
| 11 | Inbound port count | TF-NET-001 | Every listening port is declared |
| 12 | Secure boot? | TF-IAM-006 | `secure_boot_enabled` is declared (IoT and appliance) |
| 13 | Certifications | None | No control checks `vendor_governance.certifications` |
| 14 | Incident SLA (hours) | TF-IAM-005 | Notification window is 72 hours or less |
| 15 | Deviations | Not applicable | The list holds every control that did not pass |

## Remaining Gaps

No control in the 8 baselines checks these:

| Gap | Detail |
|---|---|
| Data residency | No control validates data sovereignty or storage location |
| Certifications | The Decision Gate reports `vendor_governance.certifications`, and no control verifies them |
| AI transparency | `AITransparencyProfile` holds vendor-supplied data, and no baseline validates it |
| Accuracy of declarations | The declaration controls (TF-IAM-001, 002, 003, 006 and TF-LIFE-002, 004, 006) check that the vendor answered. They do not verify the answer. |
| Supplier depth | TF-LIFE-005 checks for one named supplier, not a full supplier chain |
| Encryption quality at rest | TF-LIFE-006 checks that a capability is declared, not its algorithm or key handling |

## Regulatory Cross-Check

Each control lists the standards it cites in its `refs` field. This table
groups controls by the regulation they cite. It shows what the baselines
reference, and is not a statement of legal compliance.

| Regulation | Controls that cite it |
|---|---|
| EU Cyber Resilience Act (CRA) | TF-CORE-007, TF-CORE-013 (Annex I), TF-IAM-001, TF-IAM-006, TF-LIFE-001, TF-LIFE-002, TF-LIFE-005 (Annex I), TF-LIFE-006 |
| NIS2 Directive | TF-CORE-009, TF-CORE-013, TF-IAM-001, TF-IAM-002, TF-IAM-003, TF-IAM-005 (Art.23), TF-LIFE-001, TF-LIFE-004, TF-LIFE-005, TF-LIFE-006, TF-VEX-002, TF-VEX-004 |
| GDPR | TF-IAM-005 (Art.33) |
| Executive Order 14028 | TF-CORE-013 |
| IEC 62443-4-2 | TF-CRYPTO-001, TF-CRYPTO-002, TF-CRYPTO-003, TF-CRYPTO-005, and the 10 TF-SL controls |
| EU AI Act | None. `AITransparencyProfile` stores the data and no control checks it. |
