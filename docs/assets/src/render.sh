#!/usr/bin/env bash
# Render the PNG images in docs/assets from the HTML sources in this directory.
#
# Needs Google Chrome or Chromium (set CHROME to its path) and network access,
# because the pages load the docs site's web fonts. The label images come from
# examples/labels/gold-standard-label.html, so regenerate that label first if
# the label layout changed.
#
#   docs/assets/src/render.sh

set -euo pipefail
cd "$(dirname "$0")"

CHROME="${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}"
PROFILE="$(mktemp -d)"
trap 'rm -r "$PROFILE"' EXIT

# shot OUTPUT WIDTH HEIGHT SCALE PAGE [CHROME_FLAG...]
shot() {
  "$CHROME" --headless=new --disable-gpu --hide-scrollbars --no-first-run \
    --no-default-browser-check --disable-extensions --allow-file-access-from-files \
    "${@:6}" \
    --user-data-dir="$PROFILE" --virtual-time-budget=15000 \
    --window-size="$2,$3" --force-device-scale-factor="$4" \
    --screenshot="$PWD/../$1" "file://$PWD/$5" 2>/dev/null
  echo "wrote docs/assets/$1"
}

shot banner-light.png 1280 280 2 "banner.html?theme=light"
shot banner-dark.png 1280 280 2 "banner.html?theme=dark"
shot label-preview.png 806 740 2 label-preview.html
shot flow.png 1040 340 2 "flow.html?theme=light"
shot flow-dark.png 1040 340 2 "flow.html?theme=dark"
shot social-preview.png 1280 640 1 social-preview.html
# Link previews and phones skip the SVG favicon; give them PNG icons
shot favicon-32.png 32 32 1 "icon.html?size=32" --default-background-color=00000000
shot apple-touch-icon.png 180 180 1 "icon.html?size=180&bg=white"
