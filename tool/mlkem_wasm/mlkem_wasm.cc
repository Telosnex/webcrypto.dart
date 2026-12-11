// Copyright 2026 The webcrypto.dart authors.
// SPDX-License-Identifier: Apache-2.0

#include <stdint.h>

#include <openssl/bytestring.h>
#include <openssl/err.h>
#include <openssl/mlkem.h>

#include "crypto/fipsmodule/bcm_interface.h"

// Keep in lockstep with the fixed byte counts used in Dart.
static_assert(MLKEM_SEED_BYTES == 64);
static_assert(MLKEM1024_PUBLIC_KEY_BYTES == 1568);
static_assert(MLKEM1024_CIPHERTEXT_BYTES == 1568);
static_assert(MLKEM_SHARED_SECRET_BYTES == 32);
static_assert(BCM_MLKEM_ENCAP_ENTROPY == 32);

// The retained BoringSSL paths use fixed-size buffers and have no recoverable
// OpenSSL error stack. Unexpected internal errors (or a call to the BoringSSL
// RNG from this external-entropy-only module) must fail closed.
void ERR_put_error(int, int, int, const char *, unsigned) { __builtin_trap(); }

bssl::bcm_infallible bssl::BCM_rand_bytes(uint8_t *, size_t) {
  __builtin_trap();
}

static bool ParsePublicKey(MLKEM1024_public_key *out,
                           const uint8_t *encoded) {
  CBS cbs;
  CBS_init(&cbs, encoded, MLKEM1024_PUBLIC_KEY_BYTES);
  return MLKEM1024_parse_public_key(out, &cbs) && CBS_len(&cbs) == 0;
}

extern "C" {

// All inputs and outputs point into borrowed buffers in WASM linear memory.
// The JS-side caller wipes those buffers and the now-idle C stack, which
// contains the key structs and BoringSSL's internal scratch, after each call.
void mlkem_keygen(const uint8_t *seed, uint8_t *public_key) {
  // The BoringSSL key generator also marshals the canonical encapsulation key.
  MLKEM1024_private_key priv;
  bssl::BCM_mlkem1024_generate_key_external_seed(public_key, &priv, seed);
}

int mlkem_validate_public_key(const uint8_t *encoded) {
  MLKEM1024_public_key pub;
  return ParsePublicKey(&pub, encoded);
}

int mlkem_encap(const uint8_t *encoded, const uint8_t *entropy,
                uint8_t *ciphertext, uint8_t *secret) {
  MLKEM1024_public_key pub;
  if (!ParsePublicKey(&pub, encoded)) {
    return 0;
  }
  bssl::BCM_mlkem1024_encap_external_entropy(ciphertext, secret, &pub,
                                             entropy);
  return 1;
}

int mlkem_decap(const uint8_t *seed, const uint8_t *ciphertext,
                uint8_t *secret) {
  MLKEM1024_private_key priv;
  if (!MLKEM1024_private_key_from_seed(&priv, seed, MLKEM_SEED_BYTES)) {
    return 0;
  }
  return MLKEM1024_decap(secret, ciphertext, MLKEM1024_CIPHERTEXT_BYTES, &priv);
}

}  // extern "C"
