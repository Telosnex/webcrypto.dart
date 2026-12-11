# Browser ML-KEM and ML-DSA module

The browser backend embeds a standalone wasm32 build of the fork's vendored
BoringSSL ML-KEM-1024, ML-DSA-65/87 verification, and shared Keccak code. It
works with Dart compiled by either `dart2js` or `dart2wasm`; it does not need
JS glue or a Flutter asset. A site's Content Security Policy must permit
WebAssembly compilation (for example, with `script-src 'wasm-unsafe-eval'`
and the site's existing script sources) even if the application uses `dart2js`.
The script and files retain their historical `mlkem_wasm` names.

## Regenerate

From the repository root, run:

```sh
tool/build-mlkem-wasm.sh
```

Use Emscripten, Node.js (for the binary's import/stack checks) and Python 3
(for deterministic base64/Dart generation). The checked-in binary was built
twice with identical output using Homebrew `emscripten` **6.0.10_1** on macOS
arm64 (`em++` reports `6.0.10-git`, Clang `24.0.0git`, LLD `24.0.0`, Binaryen
`wasm-opt` 132). Set `EMXX` to select a specific `em++`. Changing compiler
versions may change binary bytes. After reviewing a changed binary, update
the separate SHA-256 pin in `lib/src/impl_js/mlkem_wasm_sha256.dart`. The
loader checks this pin before instantiation. The script uses the BoringSSL
sources and ML-DSA ACVP fixtures in the checkout and does not download them.
The unencoded module is 33,075 bytes.

The source lives under `tool/`, outside the native-artifact source key. Keep
the generated Dart file and the source/build script in sync when updating
BoringSSL. Test with:

```sh
dart test -p chrome,firefox -c dart2js,dart2wasm test/mlkem1024_test.dart test/mldsa_test.dart
dart test -p safari test/mlkem1024_test.dart test/mldsa_test.dart  # with Safari automation enabled
```

## ML-DSA

The C++ shim exposes verification only. Both key import and verification
require the exact key size for the parameter set and use BoringSSL's parser
with a full-consumption check. The shim parses into a per-call workspace and
absorbs up to 16 KiB of message data at a time. Internally, BoringSSL's
`prehash`/`verify_message_representative` functions implement the same **pure
ML-DSA** verification as `MLDSA65_verify`/`MLDSA87_verify`, including the
public key hash and pure-mode context prefix of FIPS 204. They do not use
HashML-DSA, and the Dart API does not take an externally computed `mu`.

## Memory and entropy

A single lazy module instance has 256 KiB of fixed, unshared linear memory.
ML-DSA needs the larger memory for BoringSSL's heap-allocated verification
scratch space, plus the bounded I/O workspace; it does not allocate a linear
memory buffer the size of the signed message. The 64 KiB C stack is placed
first, at addresses `[0, 65536)`, to make an underflow go out of bounds rather
than write into preceding static data. The build script checks this layout
and verifies representative cases with the largest I/O workspace allocated.
The optimized binary's probes measured these peak written stack depths:

| Operation | ML-KEM-1024 | ML-DSA-65 | ML-DSA-87 |
| --- | ---: | ---: | ---: |
| Key generation | 18,032 | — | — |
| Parse public key | 11,760 | 8,592 | 8,592 |
| Encapsulation | 21,024 | — | — |
| Decapsulation (including implicit rejection) | 27,136 | — | — |
| Begin verify | — | 304 | 304 |
| Update verify | — | 0 | 48 |
| Finish verify (valid and invalid) | — | 3,488 | 3,760 |

The probes measure writes, not uninitialized stack reservation. Each whole
operation is synchronous and uses one I/O workspace. Afterward the Dart
bridge clears it before freeing it, and clears the dormant C stack. The
bridge checks the memory layout/identity and stops reusing a trapped instance.

The ML-KEM shim uses BoringSSL's external-seed and external-entropy entry
points. There is no RNG in the module and it must have no host imports. The
browser fills the 32-byte encapsulation entropy directly in a linear-memory
view via `crypto.getRandomValues`. A decapsulation reconstructs the private
key from the seed instead of keeping an expanded key in the module. The
vendored ML-KEM paths use stack scratch and fixed-size `CBB` buffers, not
additional heap allocations containing secrets. Keep that invariant if the
vendored code changes. On the Dart side, explicitly dispose private keys to
zero their retained seeds. This does not erase copies owned by the caller or
guarantee erasure from browser/JIT internals.
