// Copyright 2026 The webcrypto.dart authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

import 'mldsa_vectors.dart';

typedef _Verify =
    Future<bool> Function(
      List<int> signature,
      List<int> data, {
      List<int> context,
    });

typedef _Import = Future<_Verify> Function(List<int> keyData);

final _maxContext = Uint8List.fromList(List<int>.generate(255, (i) => i));

void main() {
  _parameterSet(
    bits: 65,
    keySize: 1952,
    oidLastByte: 18,
    acvp: acvp65,
    openssl: openssl65,
    opensslContext: const [],
    importRawKey: (bytes) async =>
        (await MlDsa65PublicKey.importRawKey(bytes)).verifyBytes,
    importSpkiKey: (bytes) async =>
        (await MlDsa65PublicKey.importSpkiKey(bytes)).verifyBytes,
    importOtherSpkiKey: (bytes) async =>
        (await MlDsa87PublicKey.importSpkiKey(bytes)).verifyBytes,
  );
  _parameterSet(
    bits: 87,
    keySize: 2592,
    oidLastByte: 19,
    acvp: acvp87,
    openssl: openssl87,
    opensslContext: _maxContext,
    importRawKey: (bytes) async =>
        (await MlDsa87PublicKey.importRawKey(bytes)).verifyBytes,
    importSpkiKey: (bytes) async =>
        (await MlDsa87PublicKey.importSpkiKey(bytes)).verifyBytes,
    importOtherSpkiKey: (bytes) async =>
        (await MlDsa65PublicKey.importSpkiKey(bytes)).verifyBytes,
  );

  test(
    'ML-DSA-87 verifies an OpenSSL message spanning multiple WASM chunks',
    () async {
      final key = await MlDsa87PublicKey.importSpkiKey(
        base64Decode(openssl87Long.spki),
      );
      final signature = base64Decode(openssl87Long.signature);
      // Three 16 KiB chunks and a partial chunk. Include the high position bits
      // so repeating a chunk would not yield the same message.
      final message = Uint8List.fromList(
        List<int>.generate(
          3 * 16 * 1024 + 73,
          (i) => (37 * i + 11 * (i >> 8) + 19 * (i >> 14)) & 0xff,
        ),
      );
      expect(
        await key.verifyBytes(signature, message, context: _maxContext),
        isTrue,
      );
      message[message.length - 1] ^= 1;
      expect(
        await key.verifyBytes(signature, message, context: _maxContext),
        isFalse,
      );
    },
  );
}

void _parameterSet({
  required int bits,
  required int keySize,
  required int oidLastByte,
  required List<AcvpSigVerCase> acvp,
  required OpenSslSigVerCase openssl,
  required List<int> opensslContext,
  required _Import importRawKey,
  required _Import importSpkiKey,
  required _Import importOtherSpkiKey,
}) {
  group('ML-DSA-$bits', () {
    for (final tc in acvp) {
      test('ACVP sigVer tgId ${tc.groupId}, tcId ${tc.caseId}', () async {
        final verify = await importRawKey(base64Decode(tc.rawKey));
        expect(
          await verify(
            base64Decode(tc.signature),
            base64Decode(tc.message),
            context: base64Decode(tc.context),
          ),
          tc.valid,
        );
      });
    }

    test('accepts the OpenSSL signature and SPKI', () async {
      final verify = await importSpkiKey(base64Decode(openssl.spki));
      final signature = base64Decode(openssl.signature);
      final message = utf8.encode(opensslMessage);
      expect(await verify(signature, message, context: opensslContext), isTrue);
      // The default context must equal the explicit empty context.
      expect(await verify(signature, message), opensslContext.isEmpty);
    });

    test('imports a raw byte view without retaining caller storage', () async {
      // RFC 9881: the BIT STRING payload is the raw public key. Take a view
      // with a nonzero offset into this known DER fixture.
      final spki = base64Decode(openssl.spki);
      final raw = Uint8List.sublistView(spki, spki.length - keySize);
      final verify = await importRawKey(raw);
      raw.fillRange(0, raw.length, 0);
      expect(
        await verify(
          base64Decode(openssl.signature),
          utf8.encode(opensslMessage),
          context: opensslContext,
        ),
        isTrue,
      );
    });

    test('rejects modified messages, contexts, and signatures', () async {
      final verify = await importSpkiKey(base64Decode(openssl.spki));
      final signature = base64Decode(openssl.signature);
      final message = utf8.encode(opensslMessage);
      final badSignature = Uint8List.fromList(signature)..[0] ^= 1;
      final badMessage = Uint8List.fromList(message)..[0] ^= 1;
      final badContext = opensslContext.isEmpty
          ? [0]
          : (Uint8List.fromList(opensslContext)..[0] ^= 1);
      expect(
        await verify(badSignature, message, context: opensslContext),
        isFalse,
      );
      expect(
        await verify(signature, badMessage, context: opensslContext),
        isFalse,
      );
      expect(await verify(signature, message, context: badContext), isFalse);
    });

    test('rejects invalid input lengths and non-byte values', () async {
      final verify = await importSpkiKey(base64Decode(openssl.spki));
      final signature = base64Decode(openssl.signature);
      final message = utf8.encode(opensslMessage);
      for (final malformed in <List<int>>[
        [],
        signature.sublist(0, signature.length - 1),
        [...signature, 0],
        // Must not accept by reducing non-byte values modulo 256.
        [...signature]..[0] += 256,
      ]) {
        expect(
          await verify(malformed, message, context: opensslContext),
          isFalse,
        );
      }
      expect(
        await verify(signature, message, context: Uint8List(256)),
        isFalse,
      );
      expect(await verify(signature, message, context: [-1]), isFalse);
      expect(
        await verify(
          signature,
          [...message]..[0] += 256,
          context: opensslContext,
        ),
        isFalse,
      );
    });

    test('rejects truncated and trailing raw key data', () async {
      final raw = base64Decode(acvp.first.rawKey);
      for (final malformed in <List<int>>[
        [],
        raw.sublist(0, raw.length - 1),
        [...raw, 0],
        [...raw]..[0] += 256,
      ]) {
        await expectLater(importRawKey(malformed), throwsFormatException);
      }
    });

    test('requires an exact, canonical ML-DSA SPKI', () async {
      final valid = base64Decode(openssl.spki);
      final raw = valid.sublist(valid.length - keySize);
      final oid = [
        0x06,
        0x09,
        0x60,
        0x86,
        0x48,
        0x01,
        0x65,
        0x03,
        0x04,
        0x03,
        oidLastByte,
      ];
      final alg = _der(0x30, oid);
      final key = _der(0x03, [0, ...raw]);
      final contents = [...alg, ...key];
      await expectLater(importOtherSpkiKey(valid), throwsFormatException);
      for (final (name, malformed) in <(String, List<int>)>[
        ('empty', []),
        ('raw key instead of DER', raw),
        ('truncated', valid.sublist(0, valid.length - 1)),
        ('trailing byte outside SEQUENCE', [...valid, 0]),
        ('trailing element inside SEQUENCE', _der(0x30, [...contents, 5, 0])),
        ('non-minimal length', [0x30, 0x83, 0, ...valid.sublist(2)]),
        (
          'NULL algorithm parameters',
          _der(0x30, [
            ..._der(0x30, [...oid, 5, 0]),
            ...key,
          ]),
        ),
        (
          'wrong OID',
          _der(0x30, [
            ..._der(0x30, [...oid]..[oid.length - 1] = 17),
            ...key,
          ]),
        ),
        (
          'nonzero unused bit count',
          _der(0x30, [
            ...alg,
            ..._der(0x03, [
              1,
              ...raw.sublist(0, raw.length - 1),
              raw.last & 0xfe,
            ]),
          ]),
        ),
        (
          'trailing byte inside BIT STRING',
          _der(0x30, [
            ...alg,
            ..._der(0x03, [0, ...raw, 0]),
          ]),
        ),
        ('non-byte input', [...valid]..[0] += 256),
      ]) {
        await expectLater(
          importSpkiKey(malformed),
          throwsFormatException,
          reason: name,
        );
      }
    });
  });
}

List<int> _der(int tag, List<int> contents) => [
  tag,
  if (contents.length < 128)
    contents.length
  else ...[
    // Our test inputs' long-form lengths all fit exactly two bytes.
    0x82,
    contents.length >> 8,
    contents.length & 0xff,
  ],
  ...contents,
];
