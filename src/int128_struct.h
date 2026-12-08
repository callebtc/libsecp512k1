#ifndef SECP512K1_INT128_STRUCT_H
#define SECP512K1_INT128_STRUCT_H

#include <stdint.h>
#include "util.h"

typedef struct {
  uint64_t lo;
  uint64_t hi;
} secp512k1_uint128;

typedef secp512k1_uint128 secp512k1_int128;

#endif
