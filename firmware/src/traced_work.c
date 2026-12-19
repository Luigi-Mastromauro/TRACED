/* TRACED real work (spec 6.2). Definitions shared with pc/reference.py:
 *
 * input generation (splitmix64 seeded with `seed`):
 *   HASH     size bytes: little-endian bytes of successive next64() values
 *   SORT     size values next32()
 *   MATVEC   N*N matrix values then N vector values, all next32(), row major
 *   RANGE    size values next32(), then a=next32(), b=next32(); lo=min, hi=max
 *   SEQUENCE x0 = next64(), K = size
 * results (all integers big-endian):
 *   HASH     SHA-256(block)
 *   SORT     SHA-256(sorted ascending array as u32)
 *   MATVEC   SHA-256(y as u32), y[r] = sum_c M[r][c]*v[c] mod 2^32
 *   RANGE    u32 count | u32 min | u32 max of values in [lo, hi] (0,0 if none)
 *   SEQUENCE u64 x_K | SHA-256(x_1..x_K as u64), x_{i+1} = a*x_i + c mod 2^64,
 *            a = 6364136223846793005, c = 1442695040888963407 (Knuth MMIX LCG)
 */

#include <stdlib.h>
#include <string.h>
#include "traced_work.h"
#include "sha256.h"

void sm64_seed(splitmix64 *g, uint64_t seed) { g->s = seed; }

uint64_t sm64_next(splitmix64 *g)
{
	uint64_t z;
	g->s += 0x9E3779B97F4A7C15ULL;
	z = g->s;
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
	return z ^ (z >> 31);
}

/* input and scratch buffers (static: no allocation on the hot path) */
static uint32_t in_u32[WK_MAX_INPUT_BYTES / 4];
static uint32_t scratch_u32[WK_MAX_INPUT_BYTES / 4];
static uint8_t *const in_bytes = (uint8_t *)in_u32;
static uint32_t range_lo, range_hi;
static uint64_t seq_x0;

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v;
}

static void put_be64(uint8_t *p, uint64_t v)
{
	put_be32(p, (uint32_t)(v >> 32));
	put_be32(p + 4, (uint32_t)v);
}

int wk_generate(int kind, uint32_t size, uint64_t seed)
{
	splitmix64 g;
	uint32_t i, n;

	sm64_seed(&g, seed);
	switch (kind) {
	case WK_HASH:
		if (size > WK_MAX_INPUT_BYTES) return -1;
		for (i = 0; i < size; i += 8) {
			uint64_t v = sm64_next(&g);
			uint32_t k;
			for (k = 0; k < 8 && i + k < size; k++) in_bytes[i + k] = (uint8_t)(v >> (8 * k));
		}
		return 0;
	case WK_SORT:
	case WK_RANGE:
		if (size == 0 || (uint64_t)size * 4 > WK_MAX_INPUT_BYTES) return -1;
		for (i = 0; i < size; i++) in_u32[i] = sm64_next32(&g);
		if (kind == WK_RANGE) {
			uint32_t a = sm64_next32(&g), b = sm64_next32(&g);
			range_lo = a < b ? a : b;
			range_hi = a < b ? b : a;
		}
		return 0;
	case WK_MATVEC:
		n = size;
		if (n == 0 || ((uint64_t)n * n + n) * 4 > WK_MAX_INPUT_BYTES) return -1;
		for (i = 0; i < n * n + n; i++) in_u32[i] = sm64_next32(&g);
		return 0;
	case WK_SEQUENCE:
		seq_x0 = sm64_next(&g);
		return 0;
	default:
		return -1;
	}
}

static int cmp_u32(const void *a, const void *b)
{
	uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
	return (x > y) - (x < y);
}

int wk_compute(int kind, uint32_t size, uint8_t *out)
{
	uint32_t i;

	switch (kind) {
	case WK_HASH:
		sha256(in_bytes, size, out);
		return 32;
	case WK_SORT: {
		sha256_ctx c;
		uint8_t b[4];
		memcpy(scratch_u32, in_u32, (size_t)size * 4);
		qsort(scratch_u32, size, 4, cmp_u32);
		sha256_init(&c);
		for (i = 0; i < size; i++) { put_be32(b, scratch_u32[i]); sha256_update(&c, b, 4); }
		sha256_final(&c, out);
		return 32;
	}
	case WK_MATVEC: {
		uint32_t n = size, r, col;
		const uint32_t *m = in_u32, *v = in_u32 + (size_t)n * n;
		sha256_ctx c;
		uint8_t b[4];
		sha256_init(&c);
		for (r = 0; r < n; r++) {
			uint32_t acc = 0;
			for (col = 0; col < n; col++) acc += m[(size_t)r * n + col] * v[col];
			put_be32(b, acc);
			sha256_update(&c, b, 4);
		}
		sha256_final(&c, out);
		return 32;
	}
	case WK_RANGE: {
		uint32_t cnt = 0, mn = 0, mx = 0;
		for (i = 0; i < size; i++) {
			uint32_t v = in_u32[i];
			if (v >= range_lo && v <= range_hi) {
				if (cnt == 0 || v < mn) mn = v;
				if (cnt == 0 || v > mx) mx = v;
				cnt++;
			}
		}
		put_be32(out, cnt); put_be32(out + 4, mn); put_be32(out + 8, mx);
		return 12;
	}
	case WK_SEQUENCE: {
		uint64_t x = seq_x0;
		sha256_ctx c;
		uint8_t b[8];
		sha256_init(&c);
		for (i = 0; i < size; i++) {
			x = 6364136223846793005ULL * x + 1442695040888963407ULL;
			put_be64(b, x);
			sha256_update(&c, b, 8);
		}
		put_be64(out, x);
		sha256_final(&c, out + 8);
		return 40;
	}
	default:
		return -1;
	}
}
