/* Host build of the firmware work code, for checking against reference.py. */
#include <stdio.h>
#include <stdlib.h>
#include "traced_work.h"
#include "sha256.h"
int main(int argc, char **argv) {
	if (argc == 2) { /* sha256 of argv[1] */
		uint8_t o[32]; int i; const char *s = argv[1]; size_t n = 0; while (s[n]) n++;
		sha256((const uint8_t *)s, n, o); for (i = 0; i < 32; i++) printf("%02x", o[i]); printf("\n"); return 0;
	}
	int kind = atoi(argv[1]); unsigned size = (unsigned)strtoul(argv[2], 0, 10);
	unsigned long long seed = strtoull(argv[3], 0, 10);
	uint8_t out[64]; int n, i;
	if (wk_generate(kind, size, seed)) { printf("ERR\n"); return 1; }
	n = wk_compute(kind, size, out);
	for (i = 0; i < n; i++) printf("%02x", out[i]); printf("\n"); return 0;
}
