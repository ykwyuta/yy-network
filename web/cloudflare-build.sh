#!/usr/bin/env bash
# Cloudflare（Workers Builds）用のビルド。wrangler.toml の [build] から、`wrangler deploy` の直前に呼ばれる。
#
# Cloudflare のビルド環境に無いもの（Rust・wasm-bindgen・clang）を入れてから web/build.sh を実行し、
# web/dist を作る。すでに入っている環境ではそのままビルドするだけ。
set -euo pipefail
cd "$(dirname "$0")/.."

export PATH="$HOME/.cargo/bin:$PATH"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# 1) Rust
if ! command -v cargo >/dev/null 2>&1; then
  echo "== Rust をインストールします =="
  # sh.rustup.rs が配布しているのと同じ公式の rustup-init を直接取得する
  curl --proto '=https' --tlsv1.2 -sSfL -o "$tmp/rustup-init" \
    https://static.rust-lang.org/rustup/dist/x86_64-unknown-linux-gnu/rustup-init
  chmod +x "$tmp/rustup-init"
  "$tmp/rustup-init" -y --profile minimal --default-toolchain stable --no-modify-path
fi
rustup target add wasm32-unknown-unknown

# 2) wasm-bindgen（Cargo.lock と同じ版でないと動かない）
WB_VERSION=$(grep -A1 '^name = "wasm-bindgen"' Cargo.lock | grep version | cut -d'"' -f2)
if ! command -v wasm-bindgen >/dev/null 2>&1 || [ "$(wasm-bindgen --version | cut -d' ' -f2)" != "$WB_VERSION" ]; then
  echo "== wasm-bindgen $WB_VERSION をインストールします =="
  url="https://github.com/wasm-bindgen/wasm-bindgen/releases/download/$WB_VERSION/wasm-bindgen-$WB_VERSION-x86_64-unknown-linux-musl.tar.gz"
  # ビルド済みのバイナリを使う（速い）。取れなければソースからビルドする
  if curl -sSfL "$url" -o "$tmp/wb.tgz" && tar -xzf "$tmp/wb.tgz" -C "$tmp"; then
    mkdir -p "$HOME/.cargo/bin"
    install -m 755 "$tmp"/wasm-bindgen-*/wasm-bindgen "$HOME/.cargo/bin/wasm-bindgen"
  else
    cargo install wasm-bindgen-cli --version "$WB_VERSION" --locked
  fi
fi

# 3) clang（TLS の ring が C のコードを WebAssembly にコンパイルする。gcc では作れない）
if [ -z "${CC_wasm32_unknown_unknown:-}" ] && ! command -v clang >/dev/null 2>&1; then
  echo "== clang (wasi-sdk) を用意します =="
  curl -sSfL -o "$tmp/wasi-sdk.tgz" \
    https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/wasi-sdk-35.0-x86_64-linux.tar.gz
  echo "92848e3c1e3ba924d88489232ab916af7e7ff143ae9dd5f0e437ee0ba4e88d72  $tmp/wasi-sdk.tgz" | sha256sum -c -
  mkdir "$tmp/wasi-sdk"
  tar -xzf "$tmp/wasi-sdk.tgz" -C "$tmp/wasi-sdk" --strip-components=1
  export CC_wasm32_unknown_unknown="$tmp/wasi-sdk/bin/clang"
  export AR_wasm32_unknown_unknown="$tmp/wasi-sdk/bin/llvm-ar"
fi

# 4) ビルド（web/dist を作る）
bash web/build.sh
