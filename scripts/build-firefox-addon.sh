#!/usr/bin/env bash
# Build the Firefox add-on: verifier → WebAssembly (AWS-LC via the WASI SDK), then zip as .xpi.
# Needs: Rust + target wasm32-wasip1, WASI SDK (WASI_SDK=/path, https://github.com/WebAssembly/wasi-sdk).
set -euo pipefail
cd "$(dirname "$0")/.."
: "${WASI_SDK:?set WASI_SDK to an extracted wasi-sdk directory}"
export CC_wasm32_wasip1="$WASI_SDK/bin/clang" AR_wasm32_wasip1="$WASI_SDK/bin/llvm-ar" \
       CFLAGS_wasm32_wasip1="--sysroot=$WASI_SDK/share/wasi-sysroot"
cargo build --release --target wasm32-wasip1 -p keywitness-verify --lib
"$WASI_SDK/bin/llvm-strip" -o browser/firefox/keywitness_verify.wasm target/wasm32-wasip1/release/keywitness_verify.wasm
cp lab/trust-public.json browser/firefox/trust.json
mkdir -p dist && rm -f dist/keywitness-firefox.xpi
python3 - <<'PY'
import pathlib, zipfile
src = pathlib.Path("browser/firefox")
with zipfile.ZipFile("dist/keywitness-firefox.xpi", "w", zipfile.ZIP_DEFLATED) as z:
    for f in sorted(src.rglob("*")):
        if f.is_file():
            z.write(f, f.relative_to(src).as_posix())
PY
ls -l dist/keywitness-firefox.xpi
