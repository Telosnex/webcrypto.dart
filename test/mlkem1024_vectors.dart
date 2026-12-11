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

// These vectors use base64 to keep the fixture small and usable from tests on
// both the Dart VM and the browser, without loading any files at runtime.

// NIST ACVP-Server commit c719d09ba78c58c8a2083f0967c23fafb2e088bc:
// https://github.com/usnistgov/ACVP-Server/tree/c719d09ba78c58c8a2083f0967c23fafb2e088bc/gen-val/json-files/ML-KEM-keyGen-FIPS203
// ML-KEM-1024, tgId 3, tcId 51: d || z from prompt.json, ek from
// expectedResults.json. The expanded dk is not needed by the seed-only API.
const acvpSeed =
    'fIhx0xjCwGeIcQTH5RyG0Q+Rzh67/cHAVYRGjoeNERTvBjTlnHiTK3I6F/1AU6CLYc6qmr7z'
    'srFuDUur7jOioA==';
const acvpPublicKey =
    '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'
    '9BY=';

// ACVP decapsulation only supplies expanded private keys, not seeds. Use
// BoringSSL's FIPS 203 keygen and decap vectors (based on NIST round-3 KAT
// seeds), which supply both the seed and a known ciphertext/shared secret
// for the exact same expanded private key (vector 0).
// https://github.com/google/boringssl/tree/fd0ed4d0a1273570612a08a31bace08e4dd73c81/crypto/mlkem
// Files: mlkem1024_keygen_tests.txt and mlkem1024_decap_tests.txt.
const knownDecapSeed =
    'fJk1oLB2lKoMbRDk22sa3S/YGiXMsUgDLc1zmTZzfy2GJu151FEUCADgO1m5VvghDlVgZ0B9'
    'E9yQ+p6Lhyv7jw==';
const knownDecapCiphertext =
    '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'
    'ye4=';
const knownDecapSharedSecret = 'SJ3R6cK+SvNIK9s1uybOdg5uQU2m7L5ImYV0ioJfHNY=';

// Seed-based implicit-rejection KATs derived independently using
// kyber-py==1.2.0 (https://pypi.org/project/kyber-py/1.2.0/):
//   _, dk = ML_KEM_1024.key_derive(seed)
//   expected = ML_KEM_1024.decaps(dk, ciphertext)
// Cross-checked both outputs against Python hashlib.shake_256(seed[32:] +
// ciphertext).digest(32), i.e. J(z || c) from FIPS 203, Algorithm 18.
// The independent implementation also matched the valid KAT above.
// BoringSSL seed and ciphertext above, with ciphertext byte 0 XORed with 1:
const bitFlippedDecapSharedSecret =
    'u/mrWZb9lsvldMxfDUaSN7glM6sQ5zluCGs/dOTj50k=';
// The NIST ACVP key-generation seed above and a 1568-byte all-zero ciphertext:
const zeroCiphertextDecapSharedSecret =
    '7zD6mQexGsIdU55A8q84ggqtB+ic0lTCwF9wsWW6Uwg=';
