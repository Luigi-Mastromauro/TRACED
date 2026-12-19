/*
 * TRACED measurement service (step 4b). Runs on the board, driven by
 * pc/measure.py from the head node. Every timing is taken on the board with
 * the Cortex-A9 global timer (XTime_GetTime, COUNTS_PER_SECOND ticks/s);
 * every result is sent back so the PC can recompute and check it.
 *
 * Request  (UDP, big-endian): "TPM1" | cmd u8 | req_id u32 | body
 * Reply                     : "TPM1" | cmd u8 | req_id u32 | status u8 | body
 *
 *  INFO    -> counts_per_second u64 | cpu_hz u32 | sw u32 | sctlr u32 | rx_refills u32
 *             | cpu_div u32 | eth_speed u32 | last_set_eth_result i32 | phy_reg17 u32
 *             (counts_per_second and cpu_hz are the CURRENT values, see traced_hw.h)
 *  COMPUTE kind u8 | size u32 | seed u64 | reps u16
 *          -> reps u16 | gen_min u64 | first u64 | min u64 | max u64 | sum u64
 *             | rlen u8 | result
 *  CRYPTO  alg u8 | msglen u16 | seed u64 | reps u16
 *          -> ok u8 | reps u16 | first u64 | min u64 | max u64 | sum u64
 *             | olen u8 | out   (sign: signature 64 | public key 32; hmac: mac 32)
 *  ECHO    any bytes -> the same bytes
 *  5..9    board-to-board measurements, see traced_peer.c
 *
 * Measurement only: the Ed25519 keys are derived from the request seed, so
 * the PC can recompute and verify them. They are NOT protocol keys.
 */

#include <string.h>
#include "xparameters.h"
#include "xtime_l.h"
#include "lwip/udp.h"
#include "lwip/pbuf.h"
#include "lwip/ip.h"
#include "lwip/def.h"
#include "traced_net.h"
#include "traced_config.h"
#include "traced_measure.h"
#include "traced_work.h"
#include "sha256.h"
#include "monocypher.h"
#include "monocypher-ed25519.h"
#include "tweetnacl.h"
#include "traced_peer.h"
#include "traced_net.h"
#include "traced_hw.h"

extern u32_t sw;

enum { CMD_INFO = 1, CMD_COMPUTE = 2, CMD_CRYPTO = 3, CMD_ECHO = 4 };
enum { ALG_MONO_SIGN = 1, ALG_MONO_VERIFY = 2, ALG_TWEET_SIGN = 3, ALG_TWEET_VERIFY = 4, ALG_HMAC = 5 };
enum { ST_OK = 0, ST_BAD_REQUEST = 1, ST_BAD_SIZE = 2 };

#define MSG_MAX 1472            /* largest UDP payload in one standard Ethernet frame */
#define HDR_LEN 9               /* magic 4 + cmd 1 + req_id 4 */

static struct udp_pcb *pcb;
static uint8_t tx[MSG_MAX];
static uint8_t cmsg[MSG_MAX + 64], csm[MSG_MAX + 64], cm2[MSG_MAX + 64];

/* ---- big-endian helpers ---------------------------------------------- */
static uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint64_t rd64(const uint8_t *p) { return ((uint64_t)rd32(p) << 32) | rd32(p + 4); }
static uint8_t *wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = (uint8_t)v; return p + 2; }
static uint8_t *wr32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; return p + 4; }
static uint8_t *wr64(uint8_t *p, uint64_t v) { return wr32(wr32(p, (uint32_t)(v >> 32)), (uint32_t)v); }

static uint64_t now(void) { XTime t; XTime_GetTime(&t); return (uint64_t)t; }

typedef struct { uint64_t first, min, max, sum; } stats;
static void st_add(stats *s, uint64_t d, int i)
{
	if (i == 0) { s->first = s->min = s->max = d; s->sum = 0; }
	if (d < s->min) s->min = d;
	if (d > s->max) s->max = d;
	s->sum += d;
}
static uint8_t *wr_stats(uint8_t *p, const stats *s)
{
	return wr64(wr64(wr64(wr64(p, s->first), s->min), s->max), s->sum);
}

/* ---- TweetNaCl needs randombytes(): fed from a buffer we fill ------- */
static uint8_t tweet_rnd[32];
void randombytes(unsigned char *x, unsigned long long n)
{
	unsigned long long i;
	for (i = 0; i < n; i++) x[i] = tweet_rnd[i % 32];
}

/* key seed = first 32 bytes, message = next msglen bytes, from splitmix64(seed) */
static void make_key_and_msg(uint64_t seed, uint8_t key_seed[32], uint8_t *msg, uint32_t msglen)
{
	splitmix64 g;
	uint32_t i;
	sm64_seed(&g, seed);
	for (i = 0; i < 32; i += 8) { uint64_t v = sm64_next(&g); uint32_t k; for (k = 0; k < 8; k++) key_seed[i + k] = (uint8_t)(v >> (8 * k)); }
	for (i = 0; i < msglen; i += 8) { uint64_t v = sm64_next(&g); uint32_t k; for (k = 0; k < 8 && i + k < msglen; k++) msg[i + k] = (uint8_t)(v >> (8 * k)); }
}

static int do_crypto(const uint8_t *b, int blen, uint8_t *p, uint8_t **end)
{
	uint8_t alg, key_seed[32], seed_copy[32], sk[64], pk[32], sig[64], mac[32];
	uint32_t msglen, i, reps;
	uint64_t seed, t0;
	unsigned long long smlen, mlen2;
	stats s;
	int ok = 1;

	if (blen < 13) return ST_BAD_REQUEST;
	alg = b[0]; msglen = rd16(b + 1); seed = rd64(b + 3); reps = rd16(b + 11);
	if (msglen > MSG_MAX || reps == 0) return ST_BAD_SIZE;
	make_key_and_msg(seed, key_seed, cmsg, msglen);

	/* key pairs (outside timing) */
	memcpy(seed_copy, key_seed, 32);
	if (alg == ALG_MONO_SIGN || alg == ALG_MONO_VERIFY) {
		crypto_ed25519_key_pair(sk, pk, seed_copy);
		crypto_ed25519_sign(sig, sk, cmsg, msglen);
	} else if (alg == ALG_TWEET_SIGN || alg == ALG_TWEET_VERIFY) {
		memcpy(tweet_rnd, key_seed, 32);
		crypto_sign_keypair(pk, sk);
		crypto_sign(csm, &smlen, cmsg, msglen, sk);
		memcpy(sig, csm, 64);
	} else if (alg != ALG_HMAC) {
		return ST_BAD_REQUEST;
	}

	for (i = 0; i < reps; i++) {
		t0 = now();
		switch (alg) {
		case ALG_MONO_SIGN:   crypto_ed25519_sign(sig, sk, cmsg, msglen); break;
		case ALG_MONO_VERIFY: if (crypto_ed25519_check(sig, pk, cmsg, msglen) != 0) ok = 0; break;
		case ALG_TWEET_SIGN:  crypto_sign(csm, &smlen, cmsg, msglen, sk); break;
		case ALG_TWEET_VERIFY:if (crypto_sign_open(cm2, &mlen2, csm, smlen, pk) != 0) ok = 0; break;
		case ALG_HMAC:        hmac_sha256(key_seed, 32, cmsg, msglen, mac); break;
		}
		st_add(&s, now() - t0, (int)i);
	}
	if (alg == ALG_TWEET_SIGN) memcpy(sig, csm, 64);

	*p++ = (uint8_t)ok;
	p = wr16(p, (uint16_t)reps);
	p = wr_stats(p, &s);
	if (alg == ALG_HMAC) { *p++ = 32; memcpy(p, mac, 32); p += 32; }
	else if (alg == ALG_MONO_SIGN || alg == ALG_TWEET_SIGN) { *p++ = 96; memcpy(p, sig, 64); memcpy(p + 64, pk, 32); p += 96; }
	else { *p++ = 0; }
	*end = p;
	return ST_OK;
}

static int do_compute(const uint8_t *b, int blen, uint8_t *p, uint8_t **end)
{
	uint8_t kind, res[64];
	uint32_t size, reps, i;
	uint64_t seed, t0, gen_min = 0;
	stats s;
	int rlen = 0;

	if (blen < 15) return ST_BAD_REQUEST;
	kind = b[0]; size = rd32(b + 1); seed = rd64(b + 5); reps = rd16(b + 13);
	if (reps == 0) return ST_BAD_SIZE;
	for (i = 0; i < reps; i++) {
		t0 = now();
		if (wk_generate(kind, size, seed) != 0) return ST_BAD_SIZE;
		t0 = now() - t0;
		if (i == 0 || t0 < gen_min) gen_min = t0;
		t0 = now();
		rlen = wk_compute(kind, size, res);
		st_add(&s, now() - t0, (int)i);
		if (rlen < 0) return ST_BAD_REQUEST;
	}
	p = wr16(p, (uint16_t)reps);
	p = wr64(p, gen_min);
	p = wr_stats(p, &s);
	*p++ = (uint8_t)rlen;
	memcpy(p, res, (size_t)rlen);
	*end = p + rlen;
	return ST_OK;
}

static void recv_cb(void *arg, struct udp_pcb *upcb, struct pbuf *p, const ip_addr_t *addr, u16_t port)
{
	static uint8_t rx[MSG_MAX];
	uint16_t n;
	uint8_t *o, *end;
	int status;
	struct pbuf *q;
	(void)arg;

	if (!p) return;
	n = p->tot_len > MSG_MAX ? MSG_MAX : p->tot_len;
	{   /* P5j: source IP and MAC of this frame (the Ethernet header is just before the IP header, no VLAN) */
		const struct ip_hdr *ih = ip4_current_header();
		traced_rx_set_src(lwip_ntohl(ip4_addr_get_u32(ip_2_ip4(addr))), ih ? (const uint8_t *)ih - 14 + 6 : NULL);
	}
	pbuf_copy_partial(p, rx, n, 0);
	pbuf_free(p);
	if (traced_peer_rx(rx, n, addr, port)) return;          /* board-to-board packet */
	if (n < HDR_LEN || memcmp(rx, "TPM1", 4) != 0) return;   /* not for us: drop */

	memcpy(tx, rx, HDR_LEN);
	o = tx + HDR_LEN + 1;
	end = o;
	switch (rx[4]) {
	case CMD_INFO: {
		uint32_t sctlr;
		__asm__ volatile("mrc p15, 0, %0, c1, c0, 0" : "=r"(sctlr));
		o = wr64(o, hw_cps());
		o = wr32(o, (uint32_t)hw_cpu_hz());
		o = wr32(o, (uint32_t)sw);
		o = wr32(o, sctlr);
		o = wr32(o, (uint32_t)traced_rx_refills());
		o = wr32(o, hw_cpu_div());
		o = wr32(o, hw_eth_speed());
		o = wr32(o, (uint32_t)traced_hw_last_eth());
		o = wr32(o, hw_phy_status());
		end = o; status = ST_OK;
		break;
	}
	case CMD_COMPUTE: status = do_compute(rx + HDR_LEN, n - HDR_LEN, o, &end); break;
	case CMD_CRYPTO:  status = do_crypto(rx + HDR_LEN, n - HDR_LEN, o, &end); break;
	case CMD_ECHO:
		memcpy(o, rx + HDR_LEN, n - HDR_LEN);
		end = o + (n - HDR_LEN); status = ST_OK;
		break;
	default:
		status = traced_peer_cmd(rx[4], rx + HDR_LEN, n - HDR_LEN, o, &end, rx, addr, port);
		if (status < 0) return;                      /* answered when the job ends */
		break;
	}
	tx[HDR_LEN] = (uint8_t)status;
	if (status != ST_OK) end = tx + HDR_LEN + 1;

	q = pbuf_alloc(PBUF_TRANSPORT, (u16_t)(end - tx), PBUF_RAM);
	if (!q) return;
	memcpy(q->payload, tx, (size_t)(end - tx));
	udp_sendto(upcb, q, addr, port);
	pbuf_free(q);
}

int traced_measure_start(void)
{
	pcb = udp_new();
	if (!pcb) return -1;
	if (udp_bind(pcb, IP_ADDR_ANY, TRACED_MEASURE_PORT) != ERR_OK) return -1;
	udp_recv(pcb, recv_cb, NULL);
	traced_peer_init(pcb);
	return 0;
}
