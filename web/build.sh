#!/usr/bin/env bash
# Build the WebAssembly version into web/dist (serve that directory over HTTP).
#
#   rustup target add wasm32-unknown-unknown
#   cargo install wasm-bindgen-cli --version <same as wasm-bindgen in Cargo.lock>
#   web/build.sh
#   python3 -m http.server -d web/dist 8000   # → http://localhost:8000/
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=web/dist
FONT_URL=https://raw.githubusercontent.com/google/fonts/main/ofl/bizudgothic

cargo build --profile web -p yy-network --target wasm32-unknown-unknown
mkdir -p "$OUT/fonts"
wasm-bindgen --target web --no-typescript --out-dir "$OUT" \
  target/wasm32-unknown-unknown/web/yy-network.wasm
if command -v wasm-opt >/dev/null; then
  wasm-opt -Oz -o "$OUT/yy-network_bg.wasm" "$OUT/yy-network_bg.wasm"
fi
cp web/index.html "$OUT/"
cp -r web/icons "$OUT/"
# GPL-3.0: the licence text goes with every copy
cp LICENSE "$OUT/LICENSE.txt"
# Japanese UI font (BIZ UDGothic, SIL Open Font License 1.1)
if [ ! -s "$OUT/fonts/BIZUDGothic-Regular.ttf" ]; then
  curl -sSfL -o "$OUT/fonts/BIZUDGothic-Regular.ttf" "$FONT_URL/BIZUDGothic-Regular.ttf"
  curl -sSfL -o "$OUT/fonts/OFL.txt" "$FONT_URL/OFL.txt"
fi
echo "built $OUT ($(du -sh "$OUT" | cut -f1))"
