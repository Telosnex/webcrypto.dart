// Copyright 2026 The webcrypto.dart authors.
// SPDX-License-Identifier: Apache-2.0

part of 'impl_js.dart';

extension on MlDsaParameterSet {
  int get _wasmId => switch (this) {
    MlDsaParameterSet.mlDsa65 => 65,
    MlDsaParameterSet.mlDsa87 => 87,
  };
}

extension on _PqWasm {
  // Keep linear memory bounded independent of the message length. Each chunk
  // is absorbed into pure ML-DSA's internal SHAKE256 state in C.
  static const _messageChunkLength = 16 * 1024;

  bool _validateMlDsaPublicKey(MlDsaParameterSet parameterSet, Uint8List key) =>
      _withWorkspace(key.length, (ptr) {
        _write(ptr, key);
        return _exports.mlDsaValidatePublicKey(
              parameterSet._wasmId,
              ptr,
              key.length,
            ) ==
            1;
      });

  bool _verifyMlDsa(
    MlDsaParameterSet parameterSet,
    Uint8List key,
    Uint8List signature,
    Uint8List message,
    Uint8List context,
  ) {
    final stateLength = _mlDsaStateLength;
    final chunkLength = message.length < _messageChunkLength
        ? message.length
        : _messageChunkLength;
    // Use one I/O buffer for the key and context, message chunks, and finally
    // the signature. The parsed key and SHAKE256 state live at the start of the
    // workspace (malloc-aligned) until finish.
    var bufferLength = key.length + context.length;
    if (bufferLength < signature.length) bufferLength = signature.length;
    if (bufferLength < chunkLength) bufferLength = chunkLength;
    return _withWorkspace(stateLength + bufferLength, (state) {
      final input = state + stateLength;
      final contextPtr = input + key.length;
      final id = parameterSet._wasmId;
      _write(input, key);
      _write(contextPtr, context);
      if (_exports.mlDsaBegin(
            id,
            state,
            input,
            key.length,
            contextPtr,
            context.length,
          ) !=
          1) {
        return false;
      }
      for (var offset = 0; offset < message.length; offset += chunkLength) {
        final remaining = message.length - offset;
        final length = remaining < chunkLength ? remaining : chunkLength;
        final view = _view(input, length).toDart;
        for (var i = 0; i < length; i++) {
          view[i] = message[offset + i];
        }
        _exports.mlDsaUpdate(id, state, input, length);
      }
      _write(input, signature);
      return _exports.mlDsaFinish(id, state, input, signature.length) == 1;
    });
  }
}

final class _StaticMlDsaPublicKeyImpl implements StaticMlDsaPublicKeyImpl {
  const _StaticMlDsaPublicKeyImpl();

  @override
  Future<MlDsaPublicKeyImpl> importRawKey(
    MlDsaParameterSet parameterSet,
    Uint8List keyData,
  ) async {
    final encoded = Uint8List.fromList(keyData);
    final wasm = await _PqWasm.instance;
    if (!wasm._validateMlDsaPublicKey(parameterSet, encoded)) {
      throw const FormatException('Invalid ML-DSA public key');
    }
    return _MlDsaPublicKeyImpl(wasm, parameterSet, encoded);
  }
}

final class _MlDsaPublicKeyImpl implements MlDsaPublicKeyImpl {
  final _PqWasm _wasm;
  final MlDsaParameterSet _parameterSet;
  final Uint8List _encoded;

  _MlDsaPublicKeyImpl(this._wasm, this._parameterSet, this._encoded);

  @override
  Future<bool> verifyBytes(
    Uint8List signature,
    Uint8List data,
    Uint8List context,
  ) async =>
      _wasm._verifyMlDsa(_parameterSet, _encoded, signature, data, context);
}
