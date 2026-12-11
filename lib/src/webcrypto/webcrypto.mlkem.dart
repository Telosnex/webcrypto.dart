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

part of 'webcrypto.dart';

/// ML-KEM-1024 decapsulation key (FIPS 203).
///
/// This is not part of the Web Cryptography API. Native platforms use
/// BoringSSL. The web uses the same BoringSSL ML-KEM code compiled to
/// WebAssembly.
///
/// The key is derived from a 64-byte seed. Use [generateKey] for a new
/// random key, or [fromSeed] to reproduce a key (for example, in tests).
final class MlKem1024PrivateKey {
  final MlKem1024PrivateKeyImpl _impl;

  MlKem1024PrivateKey._(this._impl);

  /// Derives a key pair from a 64-byte FIPS 203 seed `d || z`.
  ///
  /// Throws [FormatException] if [seed] is not 64 bytes.
  static Future<MlKem1024PrivateKey> fromSeed(List<int> seed) async {
    final impl = await webCryptImpl.mlKem1024PrivateKey.fromSeed(seed);
    return MlKem1024PrivateKey._(impl);
  }

  /// Generates a new key pair from 64 random bytes.
  static Future<MlKem1024PrivateKey> generateKey() async {
    final seed = Uint8List(MlKem1024Lengths.seed);
    fillRandomBytes(seed);
    try {
      return await fromSeed(seed);
    } finally {
      seed.fillRange(0, seed.length, 0);
    }
  }

  /// The encoded encapsulation key, 1568 bytes.
  Future<Uint8List> exportPublicKey() => _impl.exportPublicKey();

  /// Returns the 32-byte shared secret for [ciphertext].
  ///
  /// A ciphertext of the wrong length throws [FormatException]. A wrong
  /// ciphertext of the right length gives a pseudorandom secret (FIPS 203
  /// implicit rejection), so callers must authenticate what they derive.
  Future<Uint8List> decapsulate(List<int> ciphertext) =>
      _impl.decapsulate(ciphertext);

  /// Zeroes and releases the secret key material now, instead of waiting
  /// for garbage collection. Idempotent. Later calls to [exportPublicKey]
  /// and [decapsulate] throw [StateError].
  void dispose() => _impl.dispose();
}

/// ML-KEM-1024 encapsulation key (FIPS 203).
final class MlKem1024PublicKey {
  final MlKem1024PublicKeyImpl _impl;

  MlKem1024PublicKey._(this._impl);

  /// Parses a 1568-byte encoded encapsulation key.
  ///
  /// Throws [FormatException] when the length is wrong or the key fails the
  /// FIPS 203 modulus check.
  static Future<MlKem1024PublicKey> importPublicKey(List<int> keyData) async {
    final impl = await webCryptImpl.mlKem1024PublicKey.importPublicKey(
      keyData,
    );
    return MlKem1024PublicKey._(impl);
  }

  /// Encapsulates a new shared secret to this key.
  Future<MlKem1024Encapsulation> encapsulate() async {
    final r = await _impl.encapsulate();
    return MlKem1024Encapsulation._(r.ciphertext, r.sharedSecret);
  }
}

/// The result of [MlKem1024PublicKey.encapsulate].
final class MlKem1024Encapsulation {
  /// 1568 bytes. Send this to the holder of the private key.
  final Uint8List ciphertext;

  /// 32 bytes. Keep this secret.
  final Uint8List sharedSecret;

  MlKem1024Encapsulation._(this.ciphertext, this.sharedSecret);
}
