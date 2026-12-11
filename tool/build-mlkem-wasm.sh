#!/usr/bin/env bash
# Copyright 2026 The webcrypto.dart authors.
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

cd "$(dirname "$0")/.."
boringssl=third_party/boringssl/src
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

"${EMXX:-em++}" -x c++ -std=c++17 -Oz -g0 -DNDEBUG -DOPENSSL_NO_ASM \
  -ffunction-sections -fdata-sections -fno-exceptions -fno-rtti \
  -I"$boringssl/include" -I"$boringssl" \
  tool/mlkem_wasm/mlkem_wasm.cc \
  "$boringssl/crypto/mlkem/mlkem.cc" \
  "$boringssl/crypto/fipsmodule/mlkem/mlkem.cc.inc" \
  "$boringssl/crypto/fipsmodule/keccak/keccak.cc.inc" \
  "$boringssl/crypto/bytestring/cbb.cc" \
  "$boringssl/crypto/bytestring/cbs.cc" \
  "$boringssl/crypto/mem.cc" \
  --no-entry -sSTANDALONE_WASM=1 -sALLOW_MEMORY_GROWTH=0 \
  -sSTACK_SIZE=65536 -sINITIAL_MEMORY=131072 \
  -sEXPORTED_FUNCTIONS='["_malloc","_free","_mlkem_keygen","_mlkem_validate_public_key","_mlkem_encap","_mlkem_decap","_emscripten_stack_get_base","_emscripten_stack_get_end"]' \
  -o "$tmp/mlkem.wasm"

# Verify there is no host dependency (in particular, no WASI entropy import).
node - "$tmp/mlkem.wasm" <<'JS'
const assert = require('node:assert/strict');
const bytes = require('node:fs').readFileSync(process.argv[2]);
const module_ = new WebAssembly.Module(bytes);
assert.deepEqual(WebAssembly.Module.imports(module_), []);
const exports_ = new WebAssembly.Instance(module_).exports;
exports_._initialize();
const low = exports_.emscripten_stack_get_end();
const high = exports_.emscripten_stack_get_base();
assert.ok(low >= 0 && high - low === 65536);
assert.ok(high <= exports_.memory.buffer.byteLength);
console.log(`ML-KEM-1024 wasm: ${bytes.length} bytes`);
JS

python3 - "$tmp/mlkem.wasm" > lib/src/impl_js/impl_js.mlkem_wasm.g.dart <<'PY'
import base64
import pathlib
import sys
import textwrap

wasm = base64.b64encode(pathlib.Path(sys.argv[1]).read_bytes()).decode('ascii')
print('''// Copyright 2026 The webcrypto.dart authors.
// SPDX-License-Identifier: Apache-2.0

// GENERATED CODE - DO NOT MODIFY BY HAND.
// To regenerate: tool/build-mlkem-wasm.sh

part of 'impl_js.dart';

const _mlKemWasm =''')
print('\n'.join(f"    '{line}'" for line in textwrap.wrap(wasm, 72)) + ';')
PY
