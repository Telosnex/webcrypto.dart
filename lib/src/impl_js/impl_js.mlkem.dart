// Copyright 2026 The webcrypto.dart authors.
// SPDX-License-Identifier: Apache-2.0

part of 'impl_js.dart';

@JS('WebAssembly.instantiate')
external JSPromise<_WasmInstantiation> _instantiateWasm(JSUint8Array bytes);

extension type _WasmInstantiation(JSObject _) implements JSObject {
  external _WasmInstance get instance;
}

extension type _WasmInstance(JSObject _) implements JSObject {
  external _MlKemExports get exports;
}

extension type _WasmMemory(JSObject _) implements JSObject {
  external JSArrayBuffer get buffer;
}

extension type _WasmBuffer(JSArrayBuffer _) implements JSArrayBuffer {
  external int get byteLength;
}

extension type _MlKemExports(JSObject _) implements JSObject {
  external _WasmMemory get memory;
  @JS('_initialize')
  external void initialize();
  @JS('emscripten_stack_get_end')
  external int stackEnd();
  @JS('emscripten_stack_get_base')
  external int stackBase();
  external int malloc(int length);
  external void free(int pointer);
  @JS('mlkem_keygen')
  external void keygen(int seed, int publicKey);
  @JS('mlkem_validate_public_key')
  external int validatePublicKey(int publicKey);
  @JS('mlkem_encap')
  external int encap(int publicKey, int entropy, int ciphertext, int secret);
  @JS('mlkem_decap')
  external int decap(int seed, int ciphertext, int secret);
}

extension type _WasmByteView(JSUint8Array _) implements JSUint8Array {
  external void fill(int value);
}

const _encapEntropyLength = 32;

final class _MlKemWasm {
  static final Future<_MlKemWasm> instance = _initialize();

  static Future<_MlKemWasm> _initialize() async {
    final bytes = base64.decode(mlKemWasmBase64);
    if (sha256.convert(bytes).toString() != mlKemWasmSha256) {
      throw StateError('Embedded ML-KEM WASM failed its SHA-256 check');
    }
    final result = await _instantiateWasm(bytes.toJS).toDart;
    final exports = result.instance.exports;
    exports.initialize();
    return _MlKemWasm(exports);
  }

  final _MlKemExports _exports;
  final JSArrayBuffer _originalMemory;
  final int _stackEnd;
  final int _stackLength;

  _MlKemWasm(this._exports)
    : _originalMemory = _exports.memory.buffer,
      _stackEnd = _exports.stackEnd(),
      _stackLength = _exports.stackBase() - _exports.stackEnd();

  void _checkMemory(JSArrayBuffer memory) {
    const expectedBytes = 128 * 1024;
    if (!memory.strictEquals(_originalMemory).toDart ||
        _WasmBuffer(memory).byteLength != expectedBytes) {
      throw StateError('ML-KEM WASM memory changed');
    }
  }

  JSUint8Array _view(int start, int length) {
    final memory = _exports.memory.buffer;
    _checkMemory(memory);
    return JSUint8Array(memory, start, length);
  }

  /// The module has fixed linear memory and no host imports. Keep the whole
  /// operation synchronous, so there can be no concurrent use of the stack.
  T _withWorkspace<T>(int length, T Function(int) run) {
    _checkMemory(_exports.memory.buffer);
    var workspace = 0;
    try {
      workspace = _exports.malloc(length);
      if (workspace == 0) {
        throw StateError('Could not allocate ML-KEM workspace');
      }
      return run(workspace);
    } finally {
      try {
        if (workspace != 0) {
          // Resolve the current buffer even if it was unexpectedly replaced.
          // Memory growth preserves the workspace contents at the same offset.
          _WasmByteView(
            JSUint8Array(_exports.memory.buffer, workspace, length),
          ).fill(0);
          _exports.free(workspace);
        }
      } finally {
        // Includes the full private key struct and BoringSSL/Keccak scratch,
        // even when an operation failed. No C frames are active at this point.
        final memory = _exports.memory.buffer;
        _WasmByteView(JSUint8Array(memory, _stackEnd, _stackLength)).fill(0);
        _checkMemory(memory);
      }
    }
  }

  void _write(int start, Uint8List data) {
    final view = _view(start, data.length).toDart;
    // Avoid Uint8List.toJS and setRange: both can make extra, unwiped copies
    // of Dart-origin buffers when compiled with dart2wasm.
    for (var i = 0; i < data.length; i++) {
      view[i] = data[i];
    }
  }

  Uint8List _read(int start, int length) =>
      Uint8List.fromList(_view(start, length).toDart);

  Uint8List keygen(Uint8List seed) =>
      _withWorkspace(MlKem1024Lengths.seed + MlKem1024Lengths.publicKey, (ptr) {
        final publicKey = ptr + MlKem1024Lengths.seed;
        _write(ptr, seed);
        _exports.keygen(ptr, publicKey);
        return _read(publicKey, MlKem1024Lengths.publicKey);
      });

  bool validatePublicKey(Uint8List publicKey) =>
      _withWorkspace(MlKem1024Lengths.publicKey, (ptr) {
        _write(ptr, publicKey);
        return _exports.validatePublicKey(ptr) == 1;
      });

  MlKem1024EncapsulationImpl encapsulate(Uint8List publicKey) => _withWorkspace(
    MlKem1024Lengths.publicKey +
        _encapEntropyLength +
        MlKem1024Lengths.ciphertext +
        MlKem1024Lengths.sharedSecret,
    (ptr) {
      final entropy = ptr + MlKem1024Lengths.publicKey;
      final ciphertext = entropy + _encapEntropyLength;
      final secret = ciphertext + MlKem1024Lengths.ciphertext;
      _write(ptr, publicKey);
      // Write CSPRNG output directly into the workspace so no separate
      // entropy buffer (on either Dart compiler) survives the operation.
      subtle.window.crypto.getRandomValues(_view(entropy, _encapEntropyLength));
      _checkMemory(_exports.memory.buffer);
      if (_exports.encap(ptr, entropy, ciphertext, secret) != 1) {
        throw StateError('ML-KEM encapsulation failed');
      }
      return MlKem1024EncapsulationImpl(
        _read(ciphertext, MlKem1024Lengths.ciphertext),
        _read(secret, MlKem1024Lengths.sharedSecret),
      );
    },
  );

  Uint8List decapsulate(Uint8List seed, Uint8List ciphertext) => _withWorkspace(
    MlKem1024Lengths.seed +
        MlKem1024Lengths.ciphertext +
        MlKem1024Lengths.sharedSecret,
    (ptr) {
      final ct = ptr + MlKem1024Lengths.seed;
      final secret = ct + MlKem1024Lengths.ciphertext;
      _write(ptr, seed);
      _write(ct, ciphertext);
      if (_exports.decap(ptr, ct, secret) != 1) {
        throw StateError('ML-KEM decapsulation failed');
      }
      return _read(secret, MlKem1024Lengths.sharedSecret);
    },
  );
}

final class _StaticMlKem1024PrivateKeyImpl
    implements StaticMlKem1024PrivateKeyImpl {
  const _StaticMlKem1024PrivateKeyImpl();

  @override
  Future<MlKem1024PrivateKeyImpl> fromSeed(List<int> seed) async {
    if (seed.length != MlKem1024Lengths.seed) {
      throw FormatException('ML-KEM-1024 seed must be 64 bytes');
    }
    final copy = Uint8List.fromList(seed);
    try {
      if (copy.length != MlKem1024Lengths.seed) {
        throw FormatException('ML-KEM-1024 seed must be 64 bytes');
      }
      final wasm = await _MlKemWasm.instance;
      return _MlKem1024PrivateKeyImpl(wasm, copy, wasm.keygen(copy));
    } catch (_) {
      copy.fillRange(0, copy.length, 0);
      rethrow;
    }
  }
}

final class _MlKem1024PrivateKeyImpl implements MlKem1024PrivateKeyImpl {
  final _MlKemWasm _wasm;
  final Uint8List _publicKey;
  Uint8List? _seed;

  _MlKem1024PrivateKeyImpl(this._wasm, this._seed, this._publicKey);

  @override
  Future<Uint8List> exportPublicKey() async {
    if (_seed == null) {
      throw StateError('ML-KEM private key has been disposed');
    }
    return Uint8List.fromList(_publicKey);
  }

  @override
  Future<Uint8List> decapsulate(List<int> ciphertext) async {
    if (_seed == null) {
      throw StateError('ML-KEM private key has been disposed');
    }
    if (ciphertext.length != MlKem1024Lengths.ciphertext) {
      throw FormatException('ML-KEM-1024 ciphertext must be 1568 bytes');
    }
    final copy = Uint8List.fromList(ciphertext);
    // Iteration over a caller-provided List may reenter and dispose this key.
    final seed = _seed;
    if (seed == null) {
      throw StateError('ML-KEM private key has been disposed');
    }
    if (copy.length != MlKem1024Lengths.ciphertext) {
      throw FormatException('ML-KEM-1024 ciphertext must be 1568 bytes');
    }
    return _wasm.decapsulate(seed, copy);
  }

  @override
  void dispose() {
    final seed = _seed;
    if (seed != null) {
      seed.fillRange(0, seed.length, 0);
      _seed = null;
    }
  }
}

final class _StaticMlKem1024PublicKeyImpl
    implements StaticMlKem1024PublicKeyImpl {
  const _StaticMlKem1024PublicKeyImpl();

  @override
  Future<MlKem1024PublicKeyImpl> importPublicKey(List<int> keyData) async {
    if (keyData.length != MlKem1024Lengths.publicKey) {
      throw FormatException('ML-KEM-1024 public key must be 1568 bytes');
    }
    final encoded = Uint8List.fromList(keyData);
    if (encoded.length != MlKem1024Lengths.publicKey) {
      throw FormatException('ML-KEM-1024 public key must be 1568 bytes');
    }
    final wasm = await _MlKemWasm.instance;
    if (!wasm.validatePublicKey(encoded)) {
      throw FormatException('Invalid ML-KEM-1024 public key');
    }
    return _MlKem1024PublicKeyImpl(wasm, encoded);
  }
}

final class _MlKem1024PublicKeyImpl implements MlKem1024PublicKeyImpl {
  final _MlKemWasm _wasm;
  final Uint8List _encoded;

  _MlKem1024PublicKeyImpl(this._wasm, this._encoded);

  @override
  Future<MlKem1024EncapsulationImpl> encapsulate() async =>
      _wasm.encapsulate(_encoded);
}
