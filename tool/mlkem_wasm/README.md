# Browser ML-KEM-1024 module

The browser backend embeds a standalone wasm32 build of the fork's vendored
BoringSSL ML-KEM-1024 and Keccak implementations. It works with Dart compiled
by either `dart2js` or `dart2wasm`; it does not need JS glue or a Flutter asset.
A site's Content Security Policy must permit WebAssembly compilation (for
example, with `script-src 'wasm-unsafe-eval'` and the site's existing script
sources) even if the application itself uses `dart2js`.

## Regenerate

From the repository root, run:

```sh
tool/build-mlkem-wasm.sh
```

Use Emscripten, Node.js (for the binary's import/stack checks) and Python 3
(for deterministic base64/Dart generation). The checked-in binary was built
using Homebrew `emscripten` **6.0.10_1** on macOS arm64 (`em++` reports
`6.0.10-git`, Clang `24.0.0git`, LLD `24.0.0`, Binaryen `wasm-opt` 132).
Set `EMXX` to select a specific `em++`. Changing compiler versions may change
binary bytes. After reviewing a changed binary, update the separate SHA-256
pin in `lib/src/impl_js/mlkem_wasm_sha256.dart`. The loader checks this pin
before instantiation. The script uses the BoringSSL sources in the checkout
and does not download them. The unencoded module is 24,012 bytes.

The source lives under `tool/`, outside the native-artifact source key. Keep
the generated Dart part and the source/build script in sync when updating
BoringSSL. Test with:

```sh
dart test -p chrome,firefox -c dart2js,dart2wasm test/mlkem1024_test.dart
dart test -p safari test/mlkem1024_test.dart  # if Safari automation is enabled
```

## Memory and entropy

The C++ shim uses BoringSSL's external-seed and external-entropy entry points.
There is no RNG in the module and it must have no host imports. The browser
fills the 32-byte encapsulation entropy directly in a linear-memory view via
`crypto.getRandomValues`. A decapsulation reconstructs the private key from
the seed instead of keeping an expanded key in the module.

A single lazy module instance has 128 KiB of fixed, unshared linear memory.
The 64 KiB C stack is placed first, at addresses `[0, 65536)`, to make an
underflow go out of bounds rather than write into preceding static data. The
build script checks this layout and reports stack high-water marks for the
exact optimized binary. A zero-seeded round trip and one-bit ciphertext
mutation touched at most 27,136 stack bytes (decapsulation, both branches);
this measures writes, not uninitialized stack reservation.
Each synchronous operation allocates one I/O workspace. The Dart bridge wipes
it before freeing it, and wipes the entire dormant C stack (including the
expanded private key and BoringSSL/Keccak scratch) after each operation. The
vendored algorithm's active paths use stack scratch and fixed-size `CBB`
buffers, not additional heap allocations containing secrets. Keep that
invariant if the vendored code changes. On the Dart side, explicitly dispose
private keys to zero their retained seeds. This does not erase copies owned by
the caller or guarantee erasure from browser/JIT internals.
