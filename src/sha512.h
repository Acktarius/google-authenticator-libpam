// SHA512 header file
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

#ifndef SHA512_H__
#define SHA512_H__

#include <stdint.h>

#define SHA512_BLOCKSIZE     128
#define SHA512_DIGEST_LENGTH 64

typedef struct {
  uint64_t state[8];
  uint64_t bitcount;
  uint8_t  data[SHA512_BLOCKSIZE];
  int      local;
} SHA512_INFO;

void sha512_init(SHA512_INFO *ctx) __attribute__((visibility("hidden")));
void sha512_update(SHA512_INFO *ctx, const uint8_t *buffer, int count)
  __attribute__((visibility("hidden")));
void sha512_final(SHA512_INFO *ctx, uint8_t digest[SHA512_DIGEST_LENGTH])
  __attribute__((visibility("hidden")));

#endif
