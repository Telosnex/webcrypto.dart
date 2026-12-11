// Copyright 2026 The webcrypto.dart authors.
// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';

import 'package:crypto/crypto.dart';
import 'package:test/test.dart';
import 'package:webcrypto/src/impl_js/impl_js.mlkem_wasm.g.dart';
import 'package:webcrypto/src/impl_js/mlkem_wasm_sha256.dart';

void main() {
  test('the embedded ML-KEM module matches its SHA-256 pin', () {
    final wasm = base64Decode(mlKemWasmBase64);
    expect(sha256.convert(wasm).toString(), mlKemWasmSha256);
  });
}
