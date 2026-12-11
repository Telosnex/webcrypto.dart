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

/// Pure ML-DSA-65 verification key (FIPS 204).
///
/// BoringSSL performs verification natively and via WebAssembly in browsers.
final class MlDsa65PublicKey {
  final MlDsaPublicKeyImpl _impl;

  MlDsa65PublicKey._(this._impl);

  /// Imports a 1952-byte FIPS 204 public key. Throws [FormatException] if
  /// [keyData] is not a valid encoded public key.
  static Future<MlDsa65PublicKey> importRawKey(List<int> keyData) async =>
      MlDsa65PublicKey._(
        await _importMlDsaRawKey(MlDsaParameterSet.mlDsa65, keyData),
      );

  /// Imports a DER SubjectPublicKeyInfo with the RFC 9881 id-ml-dsa-65 OID.
  /// Throws [FormatException] if [keyData] is not a valid encoding.
  static Future<MlDsa65PublicKey> importSpkiKey(List<int> keyData) async =>
      importRawKey(_mlDsaSpkiKeyBytes(MlDsaParameterSet.mlDsa65, keyData));

  /// Verifies a 3309-byte pure ML-DSA-65 [signature] over [data].
  ///
  /// Pass the same [context] used by the signer (defaults to empty). Returns
  /// false for invalid signatures, contexts longer than 255 bytes, or values
  /// outside the byte range. Pass the original message, not a digest.
  Future<bool> verifyBytes(
    List<int> signature,
    List<int> data, {
    List<int> context = const [],
  }) => _verifyMlDsaBytes(
    MlDsaParameterSet.mlDsa65,
    _impl,
    signature,
    data,
    context,
  );
}

/// Pure ML-DSA-87 verification key (FIPS 204).
///
/// BoringSSL performs verification natively and via WebAssembly in browsers.
final class MlDsa87PublicKey {
  final MlDsaPublicKeyImpl _impl;

  MlDsa87PublicKey._(this._impl);

  /// Imports a 2592-byte FIPS 204 public key. Throws [FormatException] if
  /// [keyData] is not a valid encoded public key.
  static Future<MlDsa87PublicKey> importRawKey(List<int> keyData) async =>
      MlDsa87PublicKey._(
        await _importMlDsaRawKey(MlDsaParameterSet.mlDsa87, keyData),
      );

  /// Imports a DER SubjectPublicKeyInfo with the RFC 9881 id-ml-dsa-87 OID.
  /// Throws [FormatException] if [keyData] is not a valid encoding.
  static Future<MlDsa87PublicKey> importSpkiKey(List<int> keyData) async =>
      importRawKey(_mlDsaSpkiKeyBytes(MlDsaParameterSet.mlDsa87, keyData));

  /// Verifies a 4627-byte pure ML-DSA-87 [signature] over [data].
  ///
  /// Pass the same [context] used by the signer (defaults to empty). Returns
  /// false for invalid signatures, contexts longer than 255 bytes, or values
  /// outside the byte range. Pass the original message, not a digest.
  Future<bool> verifyBytes(
    List<int> signature,
    List<int> data, {
    List<int> context = const [],
  }) => _verifyMlDsaBytes(
    MlDsaParameterSet.mlDsa87,
    _impl,
    signature,
    data,
    context,
  );
}

Future<MlDsaPublicKeyImpl> _importMlDsaRawKey(
  MlDsaParameterSet parameterSet,
  List<int> keyData,
) async {
  if (keyData.length != parameterSet.publicKeyLength) {
    throw FormatException(
      'ML-DSA public key must be ${parameterSet.publicKeyLength} bytes',
    );
  }
  final bytes = _mlDsaAsBytes(keyData);
  if (bytes == null) {
    throw const FormatException('ML-DSA public key contains non-byte values');
  }
  return webCryptImpl.mlDsaPublicKey.importRawKey(parameterSet, bytes);
}

Uint8List _mlDsaSpkiKeyBytes(
  MlDsaParameterSet parameterSet,
  List<int> keyData,
) {
  // DER is unique here: the SEQUENCE has a fixed length, the AlgorithmIdentifier
  // has no parameters, and the BIT STRING has zero unused bits and a fixed
  // number of key bytes (RFC 9881, §5). Match the exact header and total length.
  final keyLength = parameterSet.publicKeyLength;
  final bitStringLength = keyLength + 1; // The unused-bits count.
  final sequenceLength = 13 + 4 + bitStringLength;
  final oidSuffix = switch (parameterSet) {
    MlDsaParameterSet.mlDsa65 => 0x12,
    MlDsaParameterSet.mlDsa87 => 0x13,
  };
  final prefix = <int>[
    0x30, 0x82, sequenceLength >> 8, sequenceLength & 0xff,
    0x30, 0x0b, // AlgorithmIdentifier.
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, oidSuffix,
    0x03, 0x82, bitStringLength >> 8, bitStringLength & 0xff, 0x00,
  ];
  if (keyData.length != prefix.length + keyLength) {
    throw const FormatException('Invalid ML-DSA SubjectPublicKeyInfo length');
  }
  final bytes = _mlDsaAsBytes(keyData);
  if (bytes == null) {
    throw const FormatException(
      'ML-DSA SubjectPublicKeyInfo contains non-byte values',
    );
  }
  for (var i = 0; i < prefix.length; i++) {
    if (bytes[i] != prefix[i]) {
      throw const FormatException('Invalid ML-DSA SubjectPublicKeyInfo header');
    }
  }
  return Uint8List.sublistView(bytes, prefix.length);
}

Future<bool> _verifyMlDsaBytes(
  MlDsaParameterSet parameterSet,
  MlDsaPublicKeyImpl impl,
  List<int> signature,
  List<int> data,
  List<int> context,
) async {
  if (signature.length != parameterSet.signatureLength ||
      context.length > 255) {
    return false;
  }
  final sig = _mlDsaAsBytes(signature);
  final ctx = _mlDsaAsBytes(context);
  if (sig == null || ctx == null) return false;
  final msg = _mlDsaAsBytes(data);
  if (msg == null) return false;
  return impl.verifyBytes(sig, msg, ctx);
}

final _mlDsaEmptyBytes = Uint8List(0);

// Check ordinary lists before narrowing each value; e.g. 256 is not a byte.
Uint8List? _mlDsaAsBytes(List<int> input) {
  if (input is Uint8List) return input;
  final length = input.length;
  if (length == 0) return _mlDsaEmptyBytes;
  final bytes = Uint8List(length);
  for (var i = 0; i < length; i++) {
    final value = input[i];
    if (value < 0 || value > 255) return null;
    bytes[i] = value;
  }
  return bytes;
}
