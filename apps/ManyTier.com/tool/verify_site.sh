#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
site_dir="${1:-$script_dir/../site}"

required_files=(
  index.html
  404.html
  showcase.json
  assets/brand/fonts/manrope/OFL.txt
  assets/brand/fonts/manrope/PROVENANCE.json
  assets/brand/fonts/manrope/manrope-var.woff2
  assets/brand/fonts/jetbrains-mono/OFL.txt
  assets/brand/fonts/jetbrains-mono/PROVENANCE.json
  assets/brand/fonts/jetbrains-mono/jetbrains-mono-var.woff2
  assets/brand/fonts/jetbrains-mono/jetbrains-mono-var-italic.woff2
  assets/brand/fonts/latinmodern/GUST-FONT-LICENSE.txt
  assets/brand/fonts/latinmodern/NOTICE-LatinModern-fonts.txt
)
for shot in desktop desktop-2 web phone phone-2; do
  required_files+=("assets/shots/$shot-light.png" "assets/shots/$shot-dark.png")
done
for relative_path in "${required_files[@]}"; do
  test -s "$site_dir/$relative_path" || {
    echo "missing site artifact: $site_dir/$relative_path" >&2
    exit 1
  }
done

python3 "$script_dir/verify_font_notices.py" "$site_dir/assets/brand/fonts" manrope jetbrains-mono
python3 "$script_dir/showcase.py" "$site_dir" --check
