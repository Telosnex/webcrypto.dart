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
  tool/mlkem_wasm/mldsa_wasm.cc \
  "$boringssl/crypto/mldsa/mldsa.cc" \
  "$boringssl/crypto/fipsmodule/mldsa/mldsa.cc.inc" \
  "$boringssl/crypto/mlkem/mlkem.cc" \
  "$boringssl/crypto/fipsmodule/mlkem/mlkem.cc.inc" \
  "$boringssl/crypto/fipsmodule/keccak/keccak.cc.inc" \
  "$boringssl/crypto/bytestring/cbb.cc" \
  "$boringssl/crypto/bytestring/cbs.cc" \
  "$boringssl/crypto/mem.cc" \
  --no-entry -sSTANDALONE_WASM=1 -sALLOW_MEMORY_GROWTH=0 \
  -Wl,--stack-first -sSTACK_SIZE=65536 -sINITIAL_MEMORY=262144 \
  -sEXPORTED_FUNCTIONS='["_malloc","_free","_mlkem_keygen","_mlkem_validate_public_key","_mlkem_encap","_mlkem_decap","_mldsa_state_bytes","_mldsa_validate_public_key","_mldsa_begin","_mldsa_update","_mldsa_finish","_emscripten_stack_get_base","_emscripten_stack_get_end"]' \
  -o "$tmp/mlkem.wasm"

# Verify there is no host dependency (in particular, no WASI entropy import).
node - "$tmp/mlkem.wasm" <<'JS'
const assert = require('node:assert/strict');
const {readFileSync} = require('node:fs');
const {createHash} = require('node:crypto');
const bytes = readFileSync(process.argv[2]);
const module_ = new WebAssembly.Module(bytes);
assert.deepEqual(WebAssembly.Module.imports(module_), []);
const exports_ = new WebAssembly.Instance(module_).exports;
exports_._initialize();
const low = exports_.emscripten_stack_get_end();
const high = exports_.emscripten_stack_get_base();
assert.equal(low, 0);
assert.equal(high, 65536);
assert.equal(exports_.memory.buffer.byteLength, 262144);

// Measure peak written stack depth for the exact optimized binary, without
// retaining a profiling export. The marker is overwritten by C stack writes.
const memory = new Uint8Array(exports_.memory.buffer);
const probe = (name, run) => {
  memory.fill(0xa5, low, high);
  run();
  const firstWrite = memory.subarray(low, high).findIndex((byte) => byte !== 0xa5);
  const depth = firstWrite === -1 ? 0 : high - low - firstWrite;
  assert.ok(depth <= (high - low) / 2, `${name}: stack safety margin too small`);
  console.log(`${name}: ${depth} stack bytes touched`);
  memory.fill(0, low, high);
};
const ptr = exports_.malloc(64 + 1568 + 32 + 1568 + 32);
assert.ok(ptr >= high);
const pk = ptr + 64;
const entropy = pk + 1568;
const ct = entropy + 32;
const ss = ct + 1568;
probe('ML-KEM-1024 keygen', () => exports_.mlkem_keygen(ptr, pk));
probe('ML-KEM-1024 parse', () => assert.equal(exports_.mlkem_validate_public_key(pk), 1));
probe('ML-KEM-1024 encap', () => assert.equal(exports_.mlkem_encap(pk, entropy, ct, ss), 1));
const shared = memory.slice(ss, ss + 32);
probe('ML-KEM-1024 decap', () => assert.equal(exports_.mlkem_decap(ptr, ct, ss), 1));
assert.deepEqual(memory.slice(ss, ss + 32), shared);
memory[ct] ^= 1;
probe('ML-KEM-1024 implicit rejection', () => assert.equal(exports_.mlkem_decap(ptr, ct, ss), 1));
assert.notDeepEqual(memory.slice(ss, ss + 32), shared);
exports_.free(ptr);

// Exercise the actual verify path (including BoringSSL's heap allocations)
// in the final module using the positive ACVP Dart fixtures. Their provenance
// is recorded in the fixture file. Extract only the base64 record literals;
// this keeps the verifier independent of the Dart SDK and the network.
const fixtures = readFileSync('test/mldsa_vectors.dart', 'utf8');
const fixture = (caseId) => {
  const record = fixtures.match(new RegExp(`\\bcaseId: ${caseId},([\\s\\S]*?)^  \\),`, 'm'));
  assert.ok(record, `Missing NIST ACVP case ${caseId}`);
  assert.match(record[1], /\bvalid: true,/);
  return (field) => {
    const match = record[1].match(new RegExp(`\\b${field}:((?:\\s*'[A-Za-z0-9+/=]*')+),`));
    assert.ok(match, `Missing ${field} in NIST ACVP case ${caseId}`);
    return Buffer.from(match[1].replace(/[\s']/g, ''), 'base64');
  };
};
const stateBytes = exports_.mldsa_state_bytes();
assert.ok(stateBytes > 0 && stateBytes <= 9 * 1024);
for (const [set, caseId, keyBytes, sigBytes] of [[65, 32, 1952, 3309], [87, 63, 2592, 4627]]) {
  const field = fixture(caseId);
  const [pk, ctx, msg, sig] = ['rawKey', 'context', 'message', 'signature'].map(field);
  assert.equal(pk.length, keyBytes);
  assert.equal(sig.length, sigBytes);
  assert.ok(ctx.length <= 255);
  // Use the browser's largest workspace, including room for 16 KiB chunks,
  // to check the heap can still host BoringSSL's verification scratch.
  const state = exports_.malloc(stateBytes + 16 * 1024);
  assert.ok(state >= high);
  const input = state + stateBytes;
  const context = input + keyBytes;
  memory.set(pk, input);
  assert.equal(exports_.mldsa_validate_public_key(set, input, keyBytes + 1), 0);
  probe(`ML-DSA-${set} parse`, () => {
    assert.equal(exports_.mldsa_validate_public_key(set, input, keyBytes), 1);
  });
  for (const valid of [true, false]) {
    memory.set(pk, input);
    memory.set(ctx, context);
    probe(`ML-DSA-${set} begin`, () => {
      assert.equal(exports_.mldsa_begin(set, state, input, keyBytes, context, ctx.length), 1);
    });
    probe(`ML-DSA-${set} update`, () => {
      for (let i = 0; i < msg.length; i += 1024) {
        const chunk = msg.subarray(i, i + 1024);
        memory.set(chunk, input);
        exports_.mldsa_update(set, state, input, chunk.length);
      }
    });
    memory.set(sig, input);
    if (!valid) memory[input] ^= 1;
    probe(`ML-DSA-${set} ${valid ? 'verify' : 'reject'}`, () => {
      assert.equal(exports_.mldsa_finish(set, state, input, sigBytes), valid ? 1 : 0);
    });
  }
  exports_.free(state);
}
console.log(`Post-quantum wasm: ${bytes.length} bytes, SHA-256 ${createHash('sha256').update(bytes).digest('hex')}`);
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

const mlKemWasmBase64 =''')
print('\n'.join(f"    '{line}'" for line in textwrap.wrap(wasm, 72)) + ';')
PY
