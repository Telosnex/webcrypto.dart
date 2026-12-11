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

part of 'impl_ffi.dart';

final _mlDsaKeyFinalizer = ffi.NativeFinalizer(
  ffi.Native.addressOf<
    ffi.NativeFunction<ffi.Void Function(ffi.Pointer<ffi.Void>)>
  >(ssl.OPENSSL_free),
);

final class _StaticMlDsaPublicKeyImpl implements StaticMlDsaPublicKeyImpl {
  const _StaticMlDsaPublicKeyImpl();

  @override
  Future<MlDsaPublicKeyImpl> importRawKey(
    MlDsaParameterSet parameterSet,
    Uint8List keyData,
  ) async {
    return _Scope.sync((scope) {
      final cbs = scope.createCBS(keyData);
      final size = switch (parameterSet) {
        MlDsaParameterSet.mlDsa65 => ffi.sizeOf<MLDSA65_public_key>(),
        MlDsaParameterSet.mlDsa87 => ffi.sizeOf<MLDSA87_public_key>(),
      };
      final key = scope.allocate<ffi.Void>(size);
      final parsed = switch (parameterSet) {
        MlDsaParameterSet.mlDsa65 => ssl.MLDSA65_parse_public_key(
          key.cast(),
          cbs,
        ),
        MlDsaParameterSet.mlDsa87 => ssl.MLDSA87_parse_public_key(
          key.cast(),
          cbs,
        ),
      };
      _checkDataIsOne(parsed, message: 'Invalid ML-DSA public key');
      if (cbs.ref.len != 0) {
        throw const FormatException('Trailing data in ML-DSA public key');
      }
      final result = _MlDsaPublicKeyImpl(parameterSet, key, size);
      scope.move(key);
      return result;
    });
  }
}

final class _MlDsaPublicKeyImpl implements MlDsaPublicKeyImpl, ffi.Finalizable {
  final MlDsaParameterSet _parameterSet;
  final ffi.Pointer<ffi.Void> _key;

  _MlDsaPublicKeyImpl(this._parameterSet, this._key, int size) {
    _mlDsaKeyFinalizer.attach(this, _key, externalSize: size);
  }

  @override
  Future<bool> verifyBytes(
    Uint8List signature,
    Uint8List data,
    Uint8List context,
  ) async {
    return _Scope.sync((scope) {
      final sig = scope.dataAsPointer<ffi.Uint8>(signature);
      final msg = scope.dataAsPointer<ffi.Uint8>(data);
      final ctx = scope.dataAsPointer<ffi.Uint8>(context);
      final verified = switch (_parameterSet) {
        MlDsaParameterSet.mlDsa65 => ssl.MLDSA65_verify(
          _key.cast(),
          sig,
          signature.length,
          msg,
          data.length,
          ctx,
          context.length,
        ),
        MlDsaParameterSet.mlDsa87 => ssl.MLDSA87_verify(
          _key.cast(),
          sig,
          signature.length,
          msg,
          data.length,
          ctx,
          context.length,
        ),
      };
      return verified == 1;
    });
  }
}
