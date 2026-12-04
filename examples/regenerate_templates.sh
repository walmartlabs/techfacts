#!/bin/bash -eu
# Regenerate all TechFacts example artifacts, labels, and JSON templates.
#
# Prerequisites:
#   - techfacts installed for $PYTHON (default venv-techfacts/bin/python)
#   - Run from project root: ./examples/regenerate_templates.sh
#
# What this does:
#   1. Parses each .md template → .json template (via md_parser)
#   2. Runs tf-generate with --all-baselines for each vendor
#   3. Produces artifacts (.json) and labels (.html)
#
# Signing: set SIGNING_KEY to a PEM private key to sign each artifact. The
# committed artifacts were signed with a throwaway key whose private half
# was deleted; its public half is examples/keys/demo-vendor-public.pem. If
# you regenerate with your own key, tf-verify against that key's public half.
# Without SIGNING_KEY the artifacts are unsigned.

set -o pipefail
cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-venv-techfacts/bin/python}"
if [ -n "${SIGNING_KEY:-}" ]; then
  SIGN_ARGS=(--sign --key-file "$SIGNING_KEY")
else
  SIGN_ARGS=(--no-sign)
fi
GENERATE="$PYTHON -m techfacts.cli.generate"

echo "=== Generating JSON templates from Markdown ==="

for md in examples/templates/gold-standard-full-coverage.md \
          examples/templates/ot-moxa-iot-gateway-intent-only.md \
          examples/templates/ot-siemens-s7-1500-plc-intent-only.md \
          examples/templates/ot-rockwell-factorytalk-hmi-intent-only.md; do
    json="${md%.md}.json"
    echo "  $md -> $json"
    $PYTHON -c "
import json, sys
from pathlib import Path
from techfacts.cli.md_parser import parse_markdown_template
result = parse_markdown_template(Path('$md'))
Path('$json').write_text(json.dumps(result, indent=2, ensure_ascii=False) + '\n')
"
done

echo ""
echo "=== Generating TechFacts Artifacts ==="

# Gold Standard: Acme EdgeGuard X9
echo ""
echo "--- Acme EdgeGuard X9 (Gold Standard) ---"
$GENERATE \
  --input examples/templates/gold-standard-full-coverage.md \
  -B examples/bom/acme-edgeguard-x9-sbom.json \
  -B examples/bom/acme-edgeguard-x9-cbom.json \
  -B examples/bom/acme-edgeguard-x9-vex.json \
  -B examples/bom/acme-edgeguard-x9-hbom.json \
  -B examples/bom/acme-edgeguard-x9-mbom.json \
  -B examples/bom/acme-edgeguard-x9-obom.json \
  -B examples/bom/acme-edgeguard-x9-saasbom.json \
  --all-baselines \
  --output examples/artifacts/gold-standard-techfacts.json \
  --export-label examples/labels/gold-standard-label.html \
  --no-interactive "${SIGN_ARGS[@]}"

# Moxa ThingsPro Gateway
echo ""
echo "--- Moxa ThingsPro Gateway ---"
$GENERATE \
  --input examples/templates/ot-moxa-iot-gateway-intent-only.md \
  -B examples/bom/moxa-thingspro-gateway-sbom.json \
  -B examples/bom/moxa-thingspro-gateway-cbom.json \
  -B examples/bom/moxa-thingspro-gateway-vex.json \
  -B examples/bom/moxa-thingspro-gateway-hbom.json \
  -B examples/bom/moxa-thingspro-gateway-mbom.json \
  -B examples/bom/moxa-thingspro-gateway-obom.json \
  -B examples/bom/moxa-thingspro-gateway-saasbom.json \
  --all-baselines \
  --output examples/artifacts/moxa-gateway-techfacts.json \
  --export-label examples/labels/moxa-gateway-label.html \
  --no-interactive "${SIGN_ARGS[@]}"

# Siemens S7-1500 PLC
echo ""
echo "--- Siemens S7-1500 PLC ---"
$GENERATE \
  --input examples/templates/ot-siemens-s7-1500-plc-intent-only.md \
  -B examples/bom/siemens-s7-1500-sbom.json \
  -B examples/bom/siemens-s7-1500-cbom.json \
  -B examples/bom/siemens-s7-1500-vex.json \
  -B examples/bom/siemens-s7-1500-hbom.json \
  -B examples/bom/siemens-s7-1500-mbom.json \
  -B examples/bom/siemens-s7-1500-obom.json \
  -B examples/bom/siemens-s7-1500-saasbom.json \
  --all-baselines \
  --output examples/artifacts/siemens-plc-techfacts.json \
  --export-label examples/labels/siemens-plc-label.html \
  --no-interactive "${SIGN_ARGS[@]}"

# Rockwell FactoryTalk View SE
echo ""
echo "--- Rockwell FactoryTalk View SE ---"
$GENERATE \
  --input examples/templates/ot-rockwell-factorytalk-hmi-intent-only.md \
  -B examples/bom/rockwell-factorytalk-view-se-sbom.json \
  -B examples/bom/rockwell-factorytalk-view-se-cbom.json \
  -B examples/bom/rockwell-factorytalk-view-se-vex.json \
  -B examples/bom/rockwell-factorytalk-view-se-hbom.json \
  -B examples/bom/rockwell-factorytalk-view-se-mbom.json \
  -B examples/bom/rockwell-factorytalk-view-se-obom.json \
  -B examples/bom/rockwell-factorytalk-view-se-saasbom.json \
  --all-baselines \
  --output examples/artifacts/rockwell-hmi-techfacts.json \
  --export-label examples/labels/rockwell-hmi-label.html \
  --no-interactive "${SIGN_ARGS[@]}"

echo ""
echo "=== Done. Generated 4 artifacts + 4 labels + 4 JSON templates ==="
