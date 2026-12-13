// SHA256 header file
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

#ifndef SHA256_H__
#define SHA256_H__

#include <stdint.h>

#define SHA256_BLOCKSIZE     64
#define SHA256_DIGEST_LENGTH 32

typedef struct {
  uint32_t state[8];
  uint64_t bitcount;
  uint8_t  data[SHA256_BLOCKSIZE];
  int      local;
} SHA256_INFO;

void sha256_init(SHA256_INFO *ctx) __attribute__((visibility("hidden")));
void sha256_update(SHA256_INFO *ctx, const uint8_t *buffer, int count)
  __attribute__((visibility("hidden")));
void sha256_final(SHA256_INFO *ctx, uint8_t digest[SHA256_DIGEST_LENGTH])
  __attribute__((visibility("hidden")));

#endif
