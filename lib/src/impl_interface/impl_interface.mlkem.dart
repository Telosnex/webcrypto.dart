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

part of 'impl_interface.dart';

/// Byte lengths of ML-KEM-1024 (FIPS 203) values.
abstract final class MlKem1024Lengths {
  static const int seed = 64;
  static const int publicKey = 1568;
  static const int ciphertext = 1568;
  static const int sharedSecret = 32;
}

abstract interface class StaticMlKem1024PrivateKeyImpl {
  /// Derives the key pair from a 64-byte FIPS 203 seed `d || z`.
  Future<MlKem1024PrivateKeyImpl> fromSeed(List<int> seed);
}

abstract interface class MlKem1024PrivateKeyImpl {
  /// The encoded encapsulation key, [MlKem1024Lengths.publicKey] bytes.
  Future<Uint8List> exportPublicKey();

  /// Returns the 32-byte shared secret. FIPS 203 implicit rejection: a
  /// well-sized but wrong ciphertext yields a pseudorandom secret, not an
  /// error. A ciphertext of the wrong length throws [FormatException].
  Future<Uint8List> decapsulate(List<int> ciphertext);

  /// Zeroes and releases all secret material held by this key: native
  /// private-key memory, a retained seed, or any copy in a WASM heap.
  /// Idempotent. After dispose, [exportPublicKey] and [decapsulate] throw
  /// [StateError].
  void dispose();
}

abstract interface class StaticMlKem1024PublicKeyImpl {
  /// Parses an encoded encapsulation key. Throws [FormatException] when the
  /// length is wrong or the FIPS 203 modulus check fails.
  Future<MlKem1024PublicKeyImpl> importPublicKey(List<int> keyData);
}

abstract interface class MlKem1024PublicKeyImpl {
  /// Encapsulates with fresh randomness from the platform CSPRNG.
  Future<MlKem1024EncapsulationImpl> encapsulate();
}

final class MlKem1024EncapsulationImpl {
  final Uint8List ciphertext;
  final Uint8List sharedSecret;
  MlKem1024EncapsulationImpl(this.ciphertext, this.sharedSecret);
}
