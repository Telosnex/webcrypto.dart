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

import 'dart:collection';
import 'dart:convert';
import 'dart:typed_data';

import 'package:test/test.dart';
import 'package:webcrypto/webcrypto.dart';

import 'mlkem1024_vectors.dart';

void main() {
  test('matches NIST ACVP ML-KEM-1024 key generation', () async {
    final privateKey = await MlKem1024PrivateKey.fromSeed(
      base64Decode(acvpSeed),
    );
    addTearDown(privateKey.dispose);
    expect(await privateKey.exportPublicKey(), base64Decode(acvpPublicKey));
  });

  test('matches the ML-KEM-1024 known-answer decapsulation', () async {
    final privateKey = await MlKem1024PrivateKey.fromSeed(
      base64Decode(knownDecapSeed),
    );
    addTearDown(privateKey.dispose);
    expect(
      await privateKey.decapsulate(base64Decode(knownDecapCiphertext)),
      base64Decode(knownDecapSharedSecret),
    );
  });

  test('round trips and randomizes each encapsulation', () async {
    final privateKey = await MlKem1024PrivateKey.generateKey();
    addTearDown(privateKey.dispose);
    final encoded = await privateKey.exportPublicKey();
    expect(encoded, hasLength(1568));
    final publicKey = await MlKem1024PublicKey.importPublicKey(encoded);
    final a = await publicKey.encapsulate();
    final b = await publicKey.encapsulate();
    expect(a.ciphertext, hasLength(1568));
    expect(a.sharedSecret, hasLength(32));
    expect(a.ciphertext, isNot(b.ciphertext));
    expect(a.sharedSecret, isNot(b.sharedSecret));
    expect(await privateKey.decapsulate(a.ciphertext), a.sharedSecret);
    expect(await privateKey.decapsulate(b.ciphertext), b.sharedSecret);
  });

  test('rejects wrong lengths', () async {
    for (final length in [0, 63, 65]) {
      await expectLater(
        MlKem1024PrivateKey.fromSeed(Uint8List(length)),
        throwsFormatException,
      );
    }
    final privateKey = await MlKem1024PrivateKey.fromSeed(Uint8List(64));
    addTearDown(privateKey.dispose);
    for (final length in [0, 1567, 1569]) {
      await expectLater(
        MlKem1024PublicKey.importPublicKey(Uint8List(length)),
        throwsFormatException,
      );
      await expectLater(
        privateKey.decapsulate(Uint8List(length)),
        throwsFormatException,
      );
    }
  });

  test(
    'rejects a correctly sized encapsulation key with a bad modulus',
    () async {
      final ek = base64Decode(acvpPublicKey);
      // The first 12-bit coefficient is encoded little-endian. Set it to
      // exactly q = 3329 (0xD01); canonical coefficients must be less than q.
      ek[0] = 0x01;
      ek[1] = (ek[1] & 0xf0) | 0x0d;
      await expectLater(
        MlKem1024PublicKey.importPublicKey(ek),
        throwsFormatException,
      );
    },
  );

  test(
    'matches the implicit-rejection KAT for a bit-flipped ciphertext',
    () async {
      final privateKey = await MlKem1024PrivateKey.fromSeed(
        base64Decode(knownDecapSeed),
      );
      addTearDown(privateKey.dispose);
      final tampered = base64Decode(knownDecapCiphertext);
      tampered[0] ^= 1;
      expect(
        await privateKey.decapsulate(tampered),
        base64Decode(bitFlippedDecapSharedSecret),
      );
    },
  );

  test(
    'matches the implicit-rejection KAT for an all-zero ciphertext',
    () async {
      final privateKey = await MlKem1024PrivateKey.fromSeed(
        base64Decode(acvpSeed),
      );
      addTearDown(privateKey.dispose);
      expect(
        await privateKey.decapsulate(Uint8List(1568)),
        base64Decode(zeroCiphertextDecapSharedSecret),
      );
    },
  );

  test(
    'disposing a private key is idempotent and prevents further use',
    () async {
      final privateKey = await MlKem1024PrivateKey.fromSeed(Uint8List(64));
      privateKey.dispose();
      privateKey.dispose();
      await expectLater(privateKey.exportPublicKey(), throwsStateError);
      await expectLater(
        privateKey.decapsulate(Uint8List(1568)),
        throwsStateError,
      );
    },
  );

  test(
    'rejects ciphertext when its List disposes the key during copy',
    () async {
      final privateKey = await MlKem1024PrivateKey.fromSeed(Uint8List(64));
      addTearDown(privateKey.dispose);
      final ciphertext = _DisposingCiphertext(privateKey);
      await expectLater(privateKey.decapsulate(ciphertext), throwsStateError);
      expect(ciphertext.read, isTrue);
    },
  );
}

final class _DisposingCiphertext extends ListBase<int> {
  final MlKem1024PrivateKey _key;
  bool read = false;

  _DisposingCiphertext(this._key);

  @override
  int get length => 1568;

  @override
  set length(int value) => throw UnsupportedError('read-only');

  @override
  int operator [](int index) {
    read = true;
    _key.dispose();
    return 0;
  }

  @override
  void operator []=(int index, int value) =>
      throw UnsupportedError('read-only');
}
