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

void _checkMlKemLength(List<int> data, int length, String description) {
  if (data.length != length) {
    throw FormatException('ML-KEM-1024 $description must be $length bytes');
  }
}

extension on _Scope {
  ffi.Pointer<ffi.Uint8> mlKemSecretBuffer(int size) {
    final buffer = allocate<ffi.Uint8>(size);
    defer(() => ssl.OPENSSL_cleanse(buffer.cast(), size));
    return buffer;
  }
}

// BoringSSL's OPENSSL_free cleanses the entire allocation before freeing it,
// including when invoked by the native finalizer as a backstop to dispose().
final _mlKemKeyFinalizer = ffi.NativeFinalizer(
  ffi.Native.addressOf<
    ffi.NativeFunction<ffi.Void Function(ffi.Pointer<ffi.Void>)>
  >(ssl.OPENSSL_free),
);

final class _StaticMlKem1024PrivateKeyImpl
    implements StaticMlKem1024PrivateKeyImpl {
  const _StaticMlKem1024PrivateKeyImpl();

  @override
  Future<MlKem1024PrivateKeyImpl> fromSeed(List<int> seed) async {
    _checkMlKemLength(seed, MlKem1024Lengths.seed, 'seed');
    return _Scope.sync((scope) {
      final key = scope<MLKEM1024_private_key>();
      final seedCopy = scope.mlKemSecretBuffer(MlKem1024Lengths.seed);
      seedCopy.asTypedList(MlKem1024Lengths.seed).setAll(0, seed);
      _checkDataIsOne(
        ssl.MLKEM1024_private_key_from_seed(
          key,
          seedCopy,
          MlKem1024Lengths.seed,
        ),
        message: 'Invalid ML-KEM-1024 seed',
      );
      final result = _MlKem1024PrivateKeyImpl(key);
      scope.move(key);
      return result;
    });
  }
}

final class _MlKem1024PrivateKeyImpl
    implements MlKem1024PrivateKeyImpl, ffi.Finalizable {
  ffi.Pointer<MLKEM1024_private_key> _key;

  _MlKem1024PrivateKeyImpl(this._key) {
    _mlKemKeyFinalizer.attach(
      this,
      _key.cast(),
      detach: this,
      externalSize: ffi.sizeOf<MLKEM1024_private_key>(),
    );
  }

  void _checkUsable() {
    if (_key == ffi.nullptr) {
      throw StateError('ML-KEM-1024 private key has been disposed');
    }
  }

  @override
  void dispose() {
    final key = _key;
    if (key == ffi.nullptr) return;
    _key = ffi.nullptr;
    _mlKemKeyFinalizer.detach(this);
    ssl.OPENSSL_cleanse(key.cast(), ffi.sizeOf<MLKEM1024_private_key>());
    _sslAlloc.free(key);
  }

  @override
  Future<Uint8List> exportPublicKey() async {
    _checkUsable();
    return _Scope.sync((scope) {
      final publicKey = scope<MLKEM1024_public_key>();
      ssl.MLKEM1024_public_from_private(publicKey, _key);
      final cbb = scope.createCBB(MlKem1024Lengths.publicKey);
      _checkOpIsOne(ssl.MLKEM1024_marshal_public_key(cbb, publicKey));
      return cbb.copy();
    });
  }

  @override
  Future<Uint8List> decapsulate(List<int> ciphertext) async {
    _checkUsable();
    _checkMlKemLength(ciphertext, MlKem1024Lengths.ciphertext, 'ciphertext');
    return _Scope.sync((scope) {
      final ciphertextCopy = scope<ffi.Uint8>(MlKem1024Lengths.ciphertext);
      ciphertextCopy
          .asTypedList(MlKem1024Lengths.ciphertext)
          .setAll(0, ciphertext);
      // A custom List implementation could call dispose() during the copy.
      _checkUsable();
      final secret = scope.mlKemSecretBuffer(MlKem1024Lengths.sharedSecret);
      _checkDataIsOne(
        ssl.MLKEM1024_decap(
          secret,
          ciphertextCopy,
          MlKem1024Lengths.ciphertext,
          _key,
        ),
        message: 'Invalid ML-KEM-1024 ciphertext length',
      );
      return secret.copy(MlKem1024Lengths.sharedSecret);
    });
  }
}

final class _StaticMlKem1024PublicKeyImpl
    implements StaticMlKem1024PublicKeyImpl {
  const _StaticMlKem1024PublicKeyImpl();

  @override
  Future<MlKem1024PublicKeyImpl> importPublicKey(List<int> keyData) async {
    _checkMlKemLength(keyData, MlKem1024Lengths.publicKey, 'public key');
    return _Scope.sync((scope) {
      final key = scope<MLKEM1024_public_key>();
      final keyCopy = scope<ffi.Uint8>(MlKem1024Lengths.publicKey);
      keyCopy.asTypedList(MlKem1024Lengths.publicKey).setAll(0, keyData);
      final cbs = scope<CBS>();
      cbs.ref.data = keyCopy;
      cbs.ref.len = MlKem1024Lengths.publicKey;
      _checkDataIsOne(
        ssl.MLKEM1024_parse_public_key(key, cbs),
        message: 'Invalid ML-KEM-1024 public key',
      );
      if (cbs.ref.len != 0) {
        throw FormatException('Trailing data in ML-KEM-1024 public key');
      }
      final result = _MlKem1024PublicKeyImpl(key);
      scope.move(key);
      return result;
    });
  }
}

final class _MlKem1024PublicKeyImpl
    implements MlKem1024PublicKeyImpl, ffi.Finalizable {
  final ffi.Pointer<MLKEM1024_public_key> _key;

  _MlKem1024PublicKeyImpl(this._key) {
    _mlKemKeyFinalizer.attach(
      this,
      _key.cast(),
      externalSize: ffi.sizeOf<MLKEM1024_public_key>(),
    );
  }

  @override
  Future<MlKem1024EncapsulationImpl> encapsulate() async {
    return _Scope.sync((scope) {
      final ciphertext = scope<ffi.Uint8>(MlKem1024Lengths.ciphertext);
      final secret = scope.mlKemSecretBuffer(MlKem1024Lengths.sharedSecret);
      ssl.MLKEM1024_encap(ciphertext, secret, _key);
      return MlKem1024EncapsulationImpl(
        ciphertext.copy(MlKem1024Lengths.ciphertext),
        secret.copy(MlKem1024Lengths.sharedSecret),
      );
    });
  }
}
