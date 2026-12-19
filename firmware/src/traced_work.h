#ifndef TRACED_WORK_H
#define TRACED_WORK_H

/* The five real computations of TRACED (spec section 6.2) and the input
 * generator (splitmix64, decision 4b-d). The SAME definitions are in
 * pc/reference.py, used on the PC to check every board result. */

#include <stdint.h>
#include <stddef.h>

enum { WK_HASH = 1, WK_SORT = 2, WK_MATVEC = 3, WK_RANGE = 4, WK_SEQUENCE = 5 };

typedef struct { uint64_t s; } splitmix64;
void     sm64_seed(splitmix64 *g, uint64_t seed);
uint64_t sm64_next(splitmix64 *g);
static inline uint32_t sm64_next32(splitmix64 *g) { return (uint32_t)(sm64_next(g) >> 32); }

/* Largest size accepted by the static buffers (bytes of input). */
#define WK_MAX_INPUT_BYTES (256u * 1024u)

/* Generate the input of `kind` with `size` (bytes for HASH, elements for
 * SORT/RANGE, N for MATVEC, K for SEQUENCE) from `seed` into the internal
 * buffer. Returns 0, or -1 if the size does not fit. */
int    wk_generate(int kind, uint32_t size, uint64_t seed);

/* Run the computation on the generated input. Writes the result to `out`
 * and returns its length (32 for HASH/SORT/MATVEC, 12 for RANGE, 40 for
 * SEQUENCE), or -1. The input is not modified (SORT works on a copy). */
int    wk_compute(int kind, uint32_t size, uint8_t *out);

#endif
