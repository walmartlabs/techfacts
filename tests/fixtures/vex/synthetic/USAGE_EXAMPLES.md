# Synthetic VEX Usage Examples

These VEX files were generated to test TechFacts deviation collection and risk assessment.

## Test Scenarios

### 1. Mostly Not Affected (Good Vendor Posture)
```bash
tf-generate \
  --sbom tests/fixtures/sboms/cyclonedx/juice-shop-v11.json \
  --vex tests/fixtures/vex/synthetic/juice-shop-v11-mostly_not_affected.json \
  --input tests/fixtures/vendor-templates/web-server-template.json \
  -b TF_CORE_V1 -b TF_NETWORK_INTENT_V1 \
  --export-label juice-shop-label.html
```
**Expected Result:** Few deviations, high assurance level, compliance badges pass.

### 2. Critical Findings (High Risk)
```bash
tf-generate \
  --sbom tests/fixtures/sboms/cyclonedx/laravel-7.12.json \
  --vex tests/fixtures/vex/synthetic/laravel-7.12-critical_findings.json \
  --input tests/fixtures/vendor-templates/iot-gateway-template.json \
  -b TF_CORE_V1
```
**Expected Result:** Multiple FAIL deviations, low assurance level, risk badges warn.

### 3. Under Investigation (Transparency)
```bash
tf-generate \
  --sbom tests/fixtures/sboms/cyclonedx/saas-microservices.json \
  --vex tests/fixtures/vex/synthetic/saas-microservices-under_investigation.json \
  --input tests/fixtures/vendor-templates/cloud-service-template.json
```
**Expected Result:** MANUAL deviations, medium assurance, requires vendor follow-up.

### 4. Mostly Fixed (Proactive Vendor)
```bash
tf-generate \
  --sbom tests/fixtures/sboms/cyclonedx/juice-shop-v11.json \
  --vex tests/fixtures/vex/synthetic/juice-shop-v11-mostly_fixed.json \
  --input tests/fixtures/vendor-templates/web-server-template.json
```
**Expected Result:** High assurance, "Patched" status visible in HTML label.

## Validation Workflow

1. **Generate Artifact:**
   ```bash
   tf-generate --sbom <sbom> --vex <vex> --input <template> -o artifact.json
   ```

2. **Inspect Deviations:**
   ```bash
   jq '.deviations' artifact.json
   ```

3. **Check Assurance Level:**
   ```bash
   jq '.meta.assurance_level' artifact.json
   ```

4. **View HTML Label:**
   ```bash
   open artifact-label.html
   ```

## Expected Deviation Counts

| Scenario               | PASS | FAIL | MANUAL | Assurance Level |
|-----------------------|------|------|--------|-----------------|
| mostly_not_affected   | 8    | 1    | 2      | HIGH            |
| critical_findings     | 3    | 6    | 0      | LOW             |
| under_investigation   | 4    | 0    | 7      | MEDIUM          |
| mostly_fixed          | 9    | 1    | 1      | HIGH            |

