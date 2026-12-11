// Copyright 2026 The webcrypto.dart authors.
// SPDX-License-Identifier: Apache-2.0

#include <new>

#include <openssl/bytestring.h>
#include <openssl/mldsa.h>

// Keep in lockstep with the fixed byte counts used in Dart.
static_assert(MLDSA65_PUBLIC_KEY_BYTES == 1952);
static_assert(MLDSA87_PUBLIC_KEY_BYTES == 2592);
static_assert(MLDSA65_SIGNATURE_BYTES == 3309);
static_assert(MLDSA87_SIGNATURE_BYTES == 4627);

namespace {

struct State65 {
  MLDSA65_public_key pub;
  MLDSA65_prehash hash;
};
struct State87 {
  MLDSA87_public_key pub;
  MLDSA87_prehash hash;
};
union State {
  State65 s65;
  State87 s87;
};

static_assert(alignof(State) <= alignof(max_align_t));

template <typename Key>
bool ParsePublicKey(Key *out, const uint8_t *encoded, size_t length,
                    int (*parse)(Key *, CBS *)) {
  CBS cbs;
  CBS_init(&cbs, encoded, length);
  return parse(out, &cbs) && CBS_len(&cbs) == 0;
}

}  // namespace

extern "C" {

size_t mldsa_state_bytes() { return sizeof(State); }

int mldsa_validate_public_key(int parameter_set, const uint8_t *encoded,
                              size_t length) {
  if (parameter_set == 65 && length == MLDSA65_PUBLIC_KEY_BYTES) {
    MLDSA65_public_key pub;
    return ParsePublicKey(&pub, encoded, length, MLDSA65_parse_public_key);
  }
  if (parameter_set == 87 && length == MLDSA87_PUBLIC_KEY_BYTES) {
    MLDSA87_public_key pub;
    return ParsePublicKey(&pub, encoded, length, MLDSA87_parse_public_key);
  }
  return 0;
}

// BoringSSL's "prehash" functions compute the internal message representative
// of pure ML-DSA (FIPS 204 Algorithm 8, line 2), including the public key hash
// and pure-mode context prefix. They are not the HashML-DSA scheme. Splitting
// this into begin/update/finish keeps the message copy bounded in linear memory.
// All pointers refer to one borrowed workspace. No verification state survives
// the operation and the module exposes no signing wrapper.
int mldsa_begin(int parameter_set, void *workspace, const uint8_t *encoded,
                size_t length, const uint8_t *context, size_t context_len) {
  auto *state = new (workspace) State;
  if (parameter_set == 65 && length == MLDSA65_PUBLIC_KEY_BYTES) {
    auto *s = new (&state->s65) State65;
    return ParsePublicKey(&s->pub, encoded, length, MLDSA65_parse_public_key) &&
           MLDSA65_prehash_init(&s->hash, &s->pub, context, context_len);
  }
  if (parameter_set == 87 && length == MLDSA87_PUBLIC_KEY_BYTES) {
    auto *s = new (&state->s87) State87;
    return ParsePublicKey(&s->pub, encoded, length, MLDSA87_parse_public_key) &&
           MLDSA87_prehash_init(&s->hash, &s->pub, context, context_len);
  }
  return 0;
}

void mldsa_update(int parameter_set, State *state, const uint8_t *message,
                  size_t message_len) {
  if (parameter_set == 65) {
    MLDSA65_prehash_update(&state->s65.hash, message, message_len);
  } else if (parameter_set == 87) {
    MLDSA87_prehash_update(&state->s87.hash, message, message_len);
  }
}

int mldsa_finish(int parameter_set, State *state, const uint8_t *signature,
                 size_t signature_len) {
  uint8_t mu[MLDSA_MU_BYTES];
  if (parameter_set == 65) {
    MLDSA65_prehash_finalize(mu, &state->s65.hash);
    return MLDSA65_verify_message_representative(&state->s65.pub, signature,
                                                signature_len, mu);
  }
  if (parameter_set == 87) {
    MLDSA87_prehash_finalize(mu, &state->s87.hash);
    return MLDSA87_verify_message_representative(&state->s87.pub, signature,
                                                signature_len, mu);
  }
  return 0;
}

}  // extern "C"
