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

enum MlDsaParameterSet {
  mlDsa65(publicKeyLength: 1952, signatureLength: 3309),
  mlDsa87(publicKeyLength: 2592, signatureLength: 4627);

  final int publicKeyLength;
  final int signatureLength;

  const MlDsaParameterSet({
    required this.publicKeyLength,
    required this.signatureLength,
  });
}

abstract interface class StaticMlDsaPublicKeyImpl {
  /// Parses the complete FIPS 204 public key or throws [FormatException].
  Future<MlDsaPublicKeyImpl> importRawKey(
    MlDsaParameterSet parameterSet,
    Uint8List keyData,
  );
}

abstract interface class MlDsaPublicKeyImpl {
  /// Verifies a pure ML-DSA signature against the message and context.
  Future<bool> verifyBytes(
    Uint8List signature,
    Uint8List data,
    Uint8List context,
  );
}
