/* See traced_keys.h. */
#include <string.h>
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include "sha256.h"
#include "traced_keys.h"

static int status = KEYS_NO_BLOB;
static int n_own, n_pub;
static uint16_t own_id[KEYS_MAX_OWN];
static uint8_t own_sk[KEYS_MAX_OWN][64];      /* Monocypher secret key: seed | public */
static uint16_t pub_id[KEYS_MAX_PUB];
static uint8_t pub_pk[KEYS_MAX_PUB][32];

static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

/* any failure: no own key and no table, nothing half-loaded */
static int fail(int st)
{
	volatile uint8_t *blob = (volatile uint8_t *)KEY_ADDR;
	unsigned i;
	for (i = 0; i < KEY_BLOB_MAX; i++) blob[i] = 0;   /* also on failure: no seed left in memory */
	n_own = 0; n_pub = 0;
	crypto_wipe(own_sk, sizeof own_sk);
	return status = st;
}

int keys_init(uint16_t dip)
{
	volatile uint8_t *blob = (volatile uint8_t *)KEY_ADDR;
	static uint8_t b[KEY_BLOB_MAX];   /* static: the main stack is 8 KB */
	uint8_t h[32], pk[32], seed[32];
	size_t len;
	int i, k;

	for (i = 0; i < 8; i++) b[i] = blob[i];
	if (memcmp(b, "TKEY", 4) != 0) return fail(KEYS_NO_BLOB);
	if (b[4] != 1) return fail(KEYS_BAD_FORMAT);
	n_own = b[5]; n_pub = rd16(b + 6);
	if (n_own < 1 || n_own > KEYS_MAX_OWN || n_pub < 1 || n_pub > KEYS_MAX_PUB) return fail(KEYS_BAD_FORMAT);
	len = 8 + (size_t)n_own * 34 + (size_t)n_pub * 34;
	if (len + 32 > KEY_BLOB_MAX) return fail(KEYS_BAD_FORMAT);
	for (i = 0; i < (int)(len + 32); i++) b[i] = blob[i];
	sha256(b, len, h);
	if (memcmp(h, b + len, 32) != 0) return fail(KEYS_BAD_HASH);

	for (i = 0; i < n_pub; i++) {
		pub_id[i] = rd16(b + 8 + n_own * 34 + i * 34);
		memcpy(pub_pk[i], b + 8 + n_own * 34 + i * 34 + 2, 32);
	}
	for (k = 0; k < n_own; k++) {
		const uint8_t *tab;
		own_id[k] = rd16(b + 8 + k * 34);
		memcpy(seed, b + 8 + k * 34 + 2, 32);
		crypto_ed25519_key_pair(own_sk[k], pk, seed);   /* wipes seed */
		tab = keys_pub(own_id[k]);
		if (!tab) { status = KEYS_OWN_NOT_IN_TABLE; goto out; }
		if (memcmp(tab, pk, 32) != 0) { status = KEYS_OWN_MISMATCH; goto out; }
		if (k == 0 && own_id[0] != dip) { status = KEYS_NOT_MY_ID; goto out; }
	}
	status = KEYS_OK;
out:
	/* the private seeds are no longer needed in the load region */
	for (i = 0; i < (int)KEY_BLOB_MAX; i++) blob[i] = 0;
	crypto_wipe(b, sizeof b);
	if (status != KEYS_OK) fail(status);
	return status;
}

int keys_status(void) { return status; }
int keys_n_own(void) { return n_own; }
int keys_n_pub(void) { return n_pub; }
uint16_t keys_own_id(int k) { return (k >= 0 && k < n_own) ? own_id[k] : 0; }

const uint8_t *keys_pub(uint16_t id)
{
	int i;
	for (i = 0; i < n_pub; i++) if (pub_id[i] == id) return pub_pk[i];
	return NULL;
}

void keys_sign(int k, const uint8_t *msg, size_t len, uint8_t sig[64])
{
	crypto_ed25519_sign(sig, own_sk[k], msg, len);
}

void keys_prf(int k, const uint8_t *in, size_t len, uint8_t out[32])
{
	hmac_sha256(own_sk[k], 32, in, len, out);   /* first 32 bytes of the Monocypher secret key = seed */
}

int keys_verify(uint16_t id, const uint8_t *msg, size_t len, const uint8_t sig[64])
{
	const uint8_t *pk = keys_pub(id);
	if (status != KEYS_OK || !pk) return -1;
	return crypto_ed25519_check(sig, pk, msg, len) == 0 ? 0 : -2;
}
