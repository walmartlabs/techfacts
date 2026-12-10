# Artifact Diff Guide

> **Feature:** Compare two TechFacts artifacts to review changes between releases (OTA update validation)

---

## Table of Contents

1. [Overview](#overview)
2. [Invocation](#invocation)
3. [What the Diff Compares](#what-the-diff-compares)
4. [Command Reference](#command-reference)
5. [Understanding Risk Levels](#understanding-risk-levels)
6. [Component Versioning](#component-versioning)
7. [Remote URL Support](#remote-url-support)
8. [Output Formats](#output-formats)
9. [CI/CD Integration](#cicd-integration)
10. [Troubleshooting](#troubleshooting)

---

## Overview

The diff command compares a baseline artifact with an updated artifact and reports:

- Components added, removed, or changed in type
- CVEs that appear or disappear in each component's vulnerability summary
- A risk level (LOW, MEDIUM, HIGH, CRITICAL) with a one-line rationale
- Recommendations for the deployment decision

Output goes to the console, a JSON file, or an HTML file. The exit code reflects the risk level.

The diff does not verify signatures. Run `tf-verify` on each artifact before you compare them.

---

## Invocation

`pyproject.toml` defines no `tf-diff` entry point. Run the module:

```bash
python -m techfacts.cli.diff artifacts BASELINE_FILE UPDATED_FILE [OPTIONS]
```

`artifacts` is the only subcommand. The examples below use this form.

---

## What the Diff Compares

The diff reads two parts of each artifact:

| Compared | Artifact field | Matching rule |
|---|---|---|
| Components | `components[]` | By `name`. A name in only one artifact counts as added or removed. A shared name counts as updated only when `type` differs. |
| Vulnerabilities | `observability.vulnerability_summary` of each component (`detailed_vulnerabilities`, or `sample_cves` when there are no details) | By CVE ID, component name and severity |

`components[]` holds the logical layers of the product (operating system, application, firmware). It does not hold the packages from the SBOM. To compare package-level changes, diff the SBOM files with an SBOM tool.

The CVE key includes the component name and the severity. When you rename a component, every CVE under it shows as one removal and one addition. A CVE whose severity changes between the two artifacts also shows as one removal and one addition.

---

## Command Reference

### `python -m techfacts.cli.diff artifacts`

#### Arguments

| Argument | Description | Required |
|----------|-------------|----------|
| `BASELINE_FILE` | Path or URL to the baseline artifact | Yes |
| `UPDATED_FILE` | Path or URL to the updated artifact | Yes |

#### Options

| Option | Short | Description | Default |
|--------|-------|-------------|---------|
| `--format` | `-f` | Output format: `console`, `json`, `html` | `console` |
| `--output` | `-o` | Output file path for JSON or HTML | none |
| `--verbose` | `-v` | List added, removed, and updated components in the console report | off |
| `--auth-token` | | Bearer token for remote URLs. Set `TECHFACTS_REGISTRY_TOKEN` instead. | none |
| `--api-key` | | API key for remote URLs (sent as `X-API-Key`). Set `TECHFACTS_REGISTRY_API_KEY` instead. | none |
| `--force-refresh` | | Skip the cache for remote URLs | off |

The command reads both credentials from the environment variables. Other local users can read a command line from the process list, so the command prints a warning when a credential comes from `--auth-token` or `--api-key`. With a credential, both URLs must use HTTPS and share one origin. The [Remote Registry Guide](remote-registry-guide.md#security-considerations) explains the rules.

Output rules, from the command source:

- The console report prints when `--format` is `console` or when you give no `--output`.
- A JSON report writes when `--format json` or when `--output` ends in `.json`. Without `--output`, the file is `diff-report.json` in the current directory.
- An HTML report writes when `--format html` or when `--output` ends in `.html`. Without `--output`, the file is `diff-report.html`.

#### Examples

```bash
# Console output (default)
python -m techfacts.cli.diff artifacts baseline.json updated.json

# JSON export for automation
python -m techfacts.cli.diff artifacts baseline.json updated.json \
  --format json --output diff-report.json

# HTML report for stakeholders
python -m techfacts.cli.diff artifacts baseline.json updated.json \
  --format html --output report.html

# Mixed local and remote comparison, token read without echo
read -rs TECHFACTS_REGISTRY_TOKEN && export TECHFACTS_REGISTRY_TOKEN
python -m techfacts.cli.diff artifacts baseline.json https://vendor.example.com/latest.json
```

#### Exit Codes

| Exit Code | Meaning |
|-----------|---------|
| `0` | Risk level LOW or MEDIUM |
| `1` | Risk level HIGH, or an error (file not found, invalid JSON, download failure) |
| `2` | Risk level CRITICAL |

An exit code of 1 does not tell you whether the risk was HIGH or the command failed. Read `risk_level` from the JSON report to tell them apart.

---

## Sample Output

This output comes from a run on two generated artifacts. The updated artifact adds one component (`Telemetry Agent 1.2.0`) whose vulnerability summary lists 6 CVEs.

```
Loading baseline: art.json
Loading updated: art-v2.json
Analyzing differences...

╭─────────────── Risk Assessment ───────────────╮
│ HIGH RISK                                     │
│ ⚠️ 50% of components changed (high churn risk) │
╰───────────────────────────────────────────────╯
                      Diff Summary
┏━━━━━━━━━━━━━━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━┳━━━━━━━━┓
┃ Metric                  ┃ Baseline ┃ Updated ┃ Change ┃
┡━━━━━━━━━━━━━━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━╇━━━━━━━━┩
│ Total Components        │        1 │       2 │     +1 │
│ Added Components        │        - │       1 │     +1 │
│ Removed Components      │        0 │       - │      0 │
│ Updated Components      │        - │       0 │      0 │
│ Unchanged Components    │        1 │       1 │      0 │
│ Vulnerabilities (New)   │        - │       6 │     +6 │
│ Vulnerabilities (Fixed) │        0 │       - │      0 │
└─────────────────────────┴──────────┴─────────┴────────┘
```

---

## Understanding Risk Levels

The engine checks these rules in order and returns the first match (`SBOMDiff._assess_risk`):

| Order | Condition | Risk level |
|---|---|---|
| 1 | New vulnerability marked KEV | CRITICAL |
| 2 | New vulnerability with severity `CRITICAL` or `HIGH` (uppercase) | HIGH |
| 3 | Churn above 20% | HIGH |
| 4 | New CVEs outnumber fixed CVEs | MEDIUM |
| 5 | Churn above 10% | MEDIUM |
| 6 | Any CVE fixed | LOW |
| 7 | Anything else | LOW |

Churn is `(added + removed + updated) / components in either artifact`. A component in both artifacts counts once, so the count is the updated artifact's `components[]` entries plus the removed ones. Adding a component to an artifact with one component gives 50% churn, and replacing the only component gives 100%.

Two behaviors to know:

- **KEV is never set.** The artifact records no KEV status, so every vulnerability diff carries `is_kev: false`. Rule 1 does not fire and exit code 2 does not occur with current artifacts.
- **Severity matching is case-sensitive.** Rule 2 compares uppercase `CRITICAL` and `HIGH`. A vulnerability summary that stores lowercase severities (`high`, `critical`) does not trigger rule 2. In the sample run, 3 of the 6 new CVEs are `high` or `critical` (the console report also lists them in a vulnerability table, not shown above), and the rationale reports churn instead.

---

## Component Versioning

`components[]` entries have no `version` field. The diff extracts a version from the component `name` with these patterns, in order:

1. `\d+\.\d+\.\d+` (for example `1.2.3`)
2. `\d+\.\d+` (for example `22.04`)
3. A trailing whole number (for example `PostgreSQL 15`)

Examples:

```
"PostgreSQL 15"           → "15"
"Ubuntu 22.04 LTS"        → "22.04"
"Telemetry Agent 1.2.0"   → "1.2.0"
```

Because the name is the match key, a version bump inside the name (`PostgreSQL 14` to `PostgreSQL 15`) appears as one removal plus one addition. The diff does not group them as a version change.

---

## Remote URL Support

Either argument can be an `http://` or `https://` URL. See the [Remote Registry Guide](remote-registry-guide.md) for authentication, caching, and retry behavior.

---

## Output Formats

### Console (default)

Rich-formatted tables in the terminal. Use `--verbose` to list component changes.

### JSON

`DiffReport` serialized with these top-level keys (from a test run, with the lists cut):

```json
{
  "baseline_artifact": "art.json",
  "updated_artifact": "art-v2.json",
  "baseline_version": "5.4.2 (Ubuntu 22.04 LTS)",
  "updated_version": "5.5.0",
  "comparison_timestamp": "2026-12-03T04:04:26.042822+00:00",
  "summary": {
    "total_components_baseline": 1,
    "total_components_updated": 2,
    "added_count": 1,
    "removed_count": 0,
    "updated_count": 0,
    "unchanged_count": 1,
    "new_vulnerabilities": 6,
    "fixed_vulnerabilities": 0,
    "new_kev_vulnerabilities": 0
  },
  "added_components": [],
  "removed_components": [],
  "updated_components": [],
  "vulnerability_changes": [],
  "risk_level": "HIGH",
  "risk_rationale": "⚠️ 50% of components changed (high churn risk)",
  "recommendations": []
}
```

The component and vulnerability lists are empty here for brevity. `risk_level` and `risk_rationale` sit at the top level, not inside `summary`.

### HTML

A single HTML file with a risk banner, summary counts, component table, vulnerability table, and recommendations. The report escapes every value that comes from the compared artifacts, so a component name that contains markup renders as text.

---

## CI/CD Integration

### GitHub Actions Example

```yaml
name: Artifact Diff

on:
  pull_request:
    paths:
      - 'software_artifacts/**'

jobs:
  artifact-diff:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout code
        uses: actions/checkout@v4

      - name: Install TechFacts CLI
        run: pip install techfacts

      - name: Run diff
        run: |
          python -m techfacts.cli.diff artifacts \
            software_artifacts/baseline.json \
            software_artifacts/candidate.json \
            --format json \
            --output diff-report.json
        continue-on-error: true

      - name: Check risk level
        run: |
          RISK=$(jq -r '.risk_level' diff-report.json)
          echo "Risk Level: $RISK"
          if [ "$RISK" == "CRITICAL" ]; then
            echo "::error::CRITICAL risk detected"
            exit 1
          elif [ "$RISK" == "HIGH" ]; then
            echo "::warning::HIGH risk detected - manual review required"
          fi

      - name: Upload diff report
        uses: actions/upload-artifact@v4
        with:
          name: artifact-diff-report
          path: diff-report.json
```

### Shell Script Example

```bash
#!/bin/bash
python -m techfacts.cli.diff artifacts baseline.json candidate.json \
  --format json --output diff.json
EXIT_CODE=$?

RISK=$(jq -r '.risk_level' diff.json 2>/dev/null)
echo "Risk level: ${RISK:-unknown} (exit code $EXIT_CODE)"

if [ "$EXIT_CODE" -ge 1 ]; then
  exit 1
fi
```

If the command fails before it writes `diff.json`, the `jq` call prints nothing and the script reports `unknown`.

---

## Troubleshooting

### Issue: diff exits with 1 and prints "Error"

Exit code 1 covers a HIGH risk result and every error. Read the printed message. The command prints one of:

- `Error: Baseline file not found: <path>`
- `Error: Updated file not found: <path>`
- `Invalid JSON in artifact file: ...`
- `Unexpected error: ...` (schema validation failure or download failure)

### Issue: schema validation error

The command parses each artifact with the `TechFactsArtifact` model. Run `tf-validate artifact.json` on each file to see the failing field.

### Issue: version not extracted

A component name with no number (`Telemetry Agent`) yields no version. The report prints `None` for the version. The change still appears as an addition or removal.

### Issue: a HIGH or CRITICAL CVE did not raise the risk level

The severity check compares uppercase `HIGH` and `CRITICAL`. See [Understanding Risk Levels](#understanding-risk-levels).

---

## Additional Resources

- **Schema Documentation:** [SCHEMA.md](../SCHEMA.md)
- **CLI Guide:** [CLI_GUIDE.md](../CLI_GUIDE.md)
- **Multi-Signature Workflow:** [multi-signature-workflow.md](./multi-signature-workflow.md)
- **Remote Registry Guide:** [remote-registry-guide.md](./remote-registry-guide.md)
- **Command help:** `python -m techfacts.cli.diff artifacts --help`
