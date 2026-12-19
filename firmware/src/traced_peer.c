/*
 * TRACED board-to-board measurements (step 4b, second part).
 * All times are taken on the boards with the global timer.
 *
 * Packets between boards (same UDP port as the measurement service):
 *   "TPMP" seq u32 | pad          RTT probe        A -> B   (B answers "TPMR")
 *   "TPMR" seq u32 | pad          RTT answer       B -> A
 *   "TPMB" seq u32 | pad          bandwidth data   A -> B   (B counts)
 *   "TPMH" seq u32 | tA u64 | pad heartbeat-like   A -> B   (B records tB on arrival)
 *
 * Commands from the PC (body after the common header, big-endian):
 *   PEER_RTT  dst u32 | n u16 | len u16 | timeout_ms u16
 *             -> (when finished) n u16 | lost u16 | rtt_ticks u32[n] (0xFFFFFFFF = lost)
 *   BLAST     dst u32 | count u32 | len u16 | gap_ticks u32 (0 = as fast as possible)
 *             -> sent u32 | send_errors u32 | t_start u64 | t_end u64
 *   SINK      op u8 (0 reset, 1 read)
 *             -> count u32 | bytes u64 | t_first u64 | t_last u64 | max_seq u32
 *   HB_SEND   dst u32 | n u32 | interval_ticks u32 | len u16
 *             -> (when finished) n u32 | late_min u64 | late_max u64 | late_sum u64
 *                (late = actual send time - scheduled time, ticks)
 *   HB_READ   op u8 (0 reset, 1 read) | offset u32
 *             -> total u32 | offset u32 | k u8 | k x (seq u32 | tA u64 | tB u64)
 *
 * Periodic sending uses a deadline on the global timer checked by the main
 * loop (traced_peer_poll). The protocol may later drive heartbeats from a
 * timer interrupt; what is measured here is the send/arrival regularity of
 * this main-loop method.
 */

#include <string.h>
#include "xil_io.h"
#include "xemacps_hw.h"
#include "traced_net.h"
#include "xtime_l.h"
#include "lwip/udp.h"
#include "lwip/pbuf.h"
#include "traced_peer.h"
#include "traced_hw.h"
#include "traced_keys.h"
#include "traced_work.h"
#include "sha256.h"
#include "traced_msg.h"
#include "traced_params.h"
#include "traced_proto.h"

#define PAD_MAX 1472
#define RTT_MAX 300
#define HB_REC_MAX 8192

static uint8_t pkt[PAD_MAX];

static uint64_t now(void) { XTime t; XTime_GetTime(&t); return (uint64_t)t; }
static uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint64_t rd64(const uint8_t *p) { return ((uint64_t)rd32(p) << 32) | rd32(p + 4); }
static uint8_t *wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = (uint8_t)v; return p + 2; }
static uint8_t *wr32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; return p + 4; }
static uint8_t *wr64(uint8_t *p, uint64_t v) { return wr32(wr32(p, (uint32_t)(v >> 32)), (uint32_t)v); }

static struct udp_pcb *pcb;

static err_t send_to(const ip_addr_t *dst, u16_t port, const uint8_t *data, uint16_t len)
{
	struct pbuf *q = pbuf_alloc(PBUF_TRANSPORT, len, PBUF_RAM);
	err_t e;
	if (!q) return ERR_MEM;
	memcpy(q->payload, data, len);
	e = udp_sendto(pcb, q, dst, port);
	pbuf_free(q);
	return e;
}

/* ---- pending reply to the PC (async jobs) ---------------------------- */
static ip_addr_t pc_addr;
static u16_t pc_port;
static uint8_t pc_hdr[9];

static void reply_pc(const uint8_t *body, uint16_t blen)
{
	static uint8_t out[PAD_MAX];
	memcpy(out, pc_hdr, 9);
	out[9] = 0;
	memcpy(out + 10, body, blen);
	send_to(&pc_addr, pc_port, out, (uint16_t)(10 + blen));
}

/* ---- RTT job --------------------------------------------------------- */
static struct {
	int active;
	ip_addr_t dst;
	uint16_t n, len, i;
	uint64_t timeout, t_sent;
	int waiting;
	uint32_t rtt[RTT_MAX];
	uint16_t lost;
} rj;

static void rtt_send_next(void)
{
	memcpy(pkt, "TPMP", 4);
	wr32(pkt + 4, rj.i);
	rj.t_sent = now();
	rj.waiting = 1;
	send_to(&rj.dst, TRACED_PEER_PORT, pkt, rj.len);
}

static void rtt_finish(void)
{
	static uint8_t b[4 + 4 * RTT_MAX];
	uint8_t *p = wr16(wr16(b, rj.n), rj.lost);
	uint16_t i;
	for (i = 0; i < rj.n; i++) p = wr32(p, rj.rtt[i]);
	rj.active = 0;
	reply_pc(b, (uint16_t)(p - b));
}

/* ---- sink (bandwidth receiver) --------------------------------------- */
static struct { uint32_t count, max_seq; uint64_t bytes, t_first, t_last; } sink;

/* ---- heartbeat sender / recorder ------------------------------------- */
static struct {
	int active;
	ip_addr_t dst;
	uint32_t n, i, interval;
	uint16_t len;
	uint64_t t0, lmin, lmax, lsum;
} hs;

static struct { uint32_t seq; uint64_t ta, tb; } hrec[HB_REC_MAX];
static uint32_t hrec_n;

/* ---- packets from other boards --------------------------------------- */
/* ---- signed test messages (point 6, test only; the real header is point 8)
 * "TPMS" | sender u16 | nonce u64 | plen u16 | payload | Ed25519 sig 64
 * signature over everything after the magic, up to the payload end. */
static struct {
	uint32_t ok, bad_sig, unknown, replay, malformed;
	uint64_t vmin, vmax, vsum;
	uint16_t last_sender;
} sg;
static uint64_t last_nonce[256];          /* per sender id, nonce must grow */
static uint64_t my_nonce;

static void sig_rx(const uint8_t *rx, uint16_t n)
{
	uint16_t sender, plen;
	uint64_t nonce, t0, dt;
	int r;
	if (n < 4 + 12 + 64) { sg.malformed++; return; }
	sender = (uint16_t)((rx[4] << 8) | rx[5]);
	nonce = rd64(rx + 6);
	plen = (uint16_t)((rx[14] << 8) | rx[15]);
	if ((uint32_t)n != 4u + 12u + plen + 64u) { sg.malformed++; return; }
	if (!keys_pub(sender)) { sg.unknown++; return; }           /* header check: no key, no verify */
	if (sender < 256 && nonce <= last_nonce[sender]) { sg.replay++; return; }
	t0 = now();
	r = keys_verify(sender, rx + 4, 12u + plen, rx + 16 + plen);
	dt = now() - t0;
	if (r != 0) { sg.bad_sig++; return; }
	if (sender < 256) last_nonce[sender] = nonce;              /* only after a valid signature */
	sg.ok++; sg.last_sender = sender;
	if (sg.ok == 1 || dt < sg.vmin) sg.vmin = dt;
	if (dt > sg.vmax) sg.vmax = dt;
	sg.vsum += dt;
}

/* ---- end-to-end challenge test (point 7, test only; real header: point 8)
 * TPMC | sender u16 | dest u16 | nonce u64 | chal_id u32 | kind u8 | size u32 | seed u64 | sig 64
 * TPMA | sender u16 | dest u16 | nonce u64 | chal_id u32 | proc u32 | rlen u8 | result | sig 64
 * seed = first 8 bytes of SHA-256(params_seed u64 | round u32 | challenger u16 | challenged u16 | r u64),
 * r = 8 bytes of keys_prf(challenger key, chal_id | timer)  (decision 7j; params_seed = round = 0 here) */
#define CHAL_MAX 64
static struct {
	int active;
	ip_addr_t dst; uint16_t dst_id; uint16_t n, i, answered;
	uint32_t slot; uint64_t t0;
	uint8_t kinds[5]; uint32_t sizes[5];
	struct { uint8_t status, kind; uint32_t size; uint64_t seed, t_sent; uint32_t rtt, proc, check; } r[CHAL_MAX];
} ch;
enum { CH_PENDING = 0, CH_VALID = 1, CH_WRONG = 2, CH_BADSIG = 3 };
static uint8_t res_buf[64], res2[64];

static void chal_send_next(void)
{
	uint8_t *m = pkt, in[12], h[32], sd[24];
	uint16_t i = ch.i;
	uint64_t t = now(), rnd, seed;
	int j;
	wr32(in, i); wr64(in + 4, t);
	keys_prf(0, in, sizeof in, h);
	rnd = rd64(h);
	wr64(sd, 0); wr32(sd + 8, 0); wr16(sd + 12, keys_own_id(0)); wr16(sd + 14, ch.dst_id); wr64(sd + 16, rnd);
	sha256(sd, sizeof sd, h);
	seed = rd64(h);
	j = i % 5;
	ch.r[i].kind = ch.kinds[j]; ch.r[i].size = ch.sizes[j]; ch.r[i].seed = seed; ch.r[i].status = CH_PENDING;
	if (my_nonce == 0) my_nonce = t;
	my_nonce++;
	memcpy(m, "TPMC", 4);
	wr16(m + 4, keys_own_id(0)); wr16(m + 6, ch.dst_id); wr64(m + 8, my_nonce); wr32(m + 16, i);
	m[20] = ch.kinds[j]; wr32(m + 21, ch.sizes[j]); wr64(m + 25, seed);
	keys_sign(0, m + 4, 29, m + 33);
	ch.r[i].t_sent = now();
	send_to(&ch.dst, TRACED_PEER_PORT, m, 97);
	ch.i++;
}

static void chal_rx_challenge(const uint8_t *rx, uint16_t n, const ip_addr_t *addr, u16_t port)
{
	uint64_t t_rx = now(), nonce;
	uint16_t sender, dest;
	uint8_t kind, *m = pkt;
	uint32_t size, id;
	int rl;
	if (n != 97) { sg.malformed++; return; }
	sender = rd16(rx + 4); dest = rd16(rx + 6); nonce = rd64(rx + 8);
	if (dest != keys_own_id(0) || !keys_pub(sender)) { sg.unknown++; return; }
	if (sender < 256 && nonce <= last_nonce[sender]) { sg.replay++; return; }
	if (keys_verify(sender, rx + 4, 29, rx + 33) != 0) { sg.bad_sig++; return; }
	if (sender < 256) last_nonce[sender] = nonce;
	id = rd32(rx + 16); kind = rx[20]; size = rd32(rx + 21);
	if (wk_generate(kind, size, rd64(rx + 25)) != 0) return;
	rl = wk_compute(kind, size, res_buf);
	if (rl < 0) return;
	my_nonce++;
	memcpy(m, "TPMA", 4);
	wr16(m + 4, keys_own_id(0)); wr16(m + 6, sender); wr64(m + 8, my_nonce); wr32(m + 16, id);
	wr32(m + 20, (uint32_t)(now() - t_rx));
	m[24] = (uint8_t)rl; memcpy(m + 25, res_buf, rl);
	keys_sign(0, m + 4, 21u + rl, m + 25 + rl);
	send_to(addr, port, m, (uint16_t)(25 + rl + 64));
}

static void chal_rx_answer(const uint8_t *rx, uint16_t n)
{
	uint64_t t_rx = now(), t1;
	uint16_t sender; uint32_t id; uint8_t rl; int rl2;
	if (!ch.active || n < 25) return;
	sender = rd16(rx + 4); id = rd32(rx + 16); rl = rx[24];
	if (n != 25u + rl + 64u || id >= ch.n || sender != ch.dst_id || ch.r[id].status != CH_PENDING) return;
	ch.r[id].rtt = (uint32_t)(t_rx - ch.r[id].t_sent);
	ch.r[id].proc = rd32(rx + 20);
	if (keys_verify(sender, rx + 4, 21u + rl, rx + 25 + rl) != 0) { ch.r[id].status = CH_BADSIG; ch.answered++; return; }
	wk_generate(ch.r[id].kind, ch.r[id].size, ch.r[id].seed);          /* the verifier recomputes */
	rl2 = wk_compute(ch.r[id].kind, ch.r[id].size, res2);
	t1 = now();
	ch.r[id].check = (uint32_t)(t1 - t_rx);
	ch.r[id].status = (rl2 == rl && memcmp(res2, rx + 25, rl) == 0) ? CH_VALID : CH_WRONG;
	ch.answered++;
}

int traced_peer_rx(const uint8_t *rx, uint16_t n, const ip_addr_t *addr, u16_t port)
{
	uint64_t t = now();
	if (n >= 2 && rx[0] == 'T' && rx[1] == 'D') {   /* capability transfer data (decision P2c) */
		proto_xfer_rx(rx, n, traced_rx_arrival());
		return 1;
	}
	if (n >= 2 && rx[0] == 'T' && rx[1] == '+') {   /* TRACED message (decision 8a) */
		proto_rx(rx, n, traced_rx_arrival());   /* checked and used by proto_poll (traced_proto.c) */
		return 1;
	}
	if (n < 8) return 0;
	if (memcmp(rx, "TPMS", 4) == 0) { sig_rx(rx, n); return 1; }
	if (memcmp(rx, "TPMC", 4) == 0) { chal_rx_challenge(rx, n, addr, port); return 1; }
	if (memcmp(rx, "TPMA", 4) == 0) { chal_rx_answer(rx, n); return 1; }
	if (memcmp(rx, "TPMP", 4) == 0) {          /* answer a probe */
		memcpy(pkt, rx, n);
		memcpy(pkt, "TPMR", 4);
		send_to(addr, port, pkt, n);
		return 1;
	}
	if (memcmp(rx, "TPMR", 4) == 0) {          /* our probe came back */
		if (rj.active && rj.waiting && rd32(rx + 4) == rj.i) {
			rj.rtt[rj.i] = (uint32_t)(t - rj.t_sent);
			rj.waiting = 0;
			rj.i++;
			if (rj.i >= rj.n) rtt_finish(); else rtt_send_next();
		}
		return 1;
	}
	if (memcmp(rx, "TPMB", 4) == 0) {
		uint32_t s = rd32(rx + 4);
		if (sink.count == 0) sink.t_first = t;
		sink.t_last = t;
		sink.count++;
		sink.bytes += n;
		if (s > sink.max_seq) sink.max_seq = s;
		return 1;
	}
	if (memcmp(rx, "TPMH", 4) == 0 && n >= 16) {
		if (hrec_n < HB_REC_MAX) {
			hrec[hrec_n].seq = rd32(rx + 4);
			hrec[hrec_n].ta = rd64(rx + 8);
			hrec[hrec_n].tb = t;
			hrec_n++;
		}
		return 1;
	}
	return 0;
}

/* ---- hardware configuration (point 5) -----------------------------------
 * SET_HW is answered first and applied ~20 ms later from the main loop,
 * because changing the Ethernet speed takes the link down for a few seconds. */
extern struct netif *node_netif;
static struct { int pending; uint64_t at; uint32_t div; uint32_t eth; } hwp;

/* ---- signed-message sender for the load test (MSG_SEND) ---- */
#define GEM0_BASE 0xE000B000u
static struct {
	int active;
	uint8_t type, copies, nt;
	uint16_t dest, n, plen, built;
	uint32_t round, pkt_gap, msg_gap, sent, err, sign_max;
	uint8_t c, t;                       /* next copy / target of the current message */
	int len;
	uint64_t t_start, t_end, next;
	ip_addr_t ip[32];
	uint8_t msg[TMSG_MAX];
} ms;
static struct { uint32_t frames, reserr, overrun, resets, frames0, reserr0, overrun0; unsigned long refills0, resets0; } ld;

static void ms_poll(void)
{
	static uint8_t pay[TMSG_MAX_PAYLOAD];
	uint64_t t = now();
	if (!ms.active || t < ms.next) return;
	if (ms.len == 0) {                                  /* build (sign) the next message */
		uint16_t i;
		if (ms.built >= ms.n) { ms.active = 0; ms.t_end = t; return; }
		for (i = 0; i < ms.plen; i++) pay[i] = (uint8_t)i;
		if (ms.plen > 1) { pay[0] = (uint8_t)(ms.built >> 8); pay[1] = (uint8_t)ms.built; }
		ms.len = tmsg_build(ms.msg, 0, ms.type, ms.dest, ms.round, pay, ms.plen);
		if (ms.len < 0) { ms.active = 0; ms.t_end = now(); return; }
		if ((uint32_t)(now() - t) > ms.sign_max) ms.sign_max = (uint32_t)(now() - t);
		ms.built++; ms.c = 0; ms.t = 0;
	}
	if (send_to(&ms.ip[ms.t], TRACED_PEER_PORT, ms.msg, (uint16_t)ms.len) == ERR_OK) ms.sent++; else ms.err++;
	ms.next = now() + ms.pkt_gap;
	if (++ms.t >= ms.nt) { ms.t = 0; if (++ms.c >= ms.copies) { ms.len = 0; ms.next = ms.t_start + (uint64_t)ms.built * ms.msg_gap; if (ms.next < now()) ms.next = now(); } }
}

void traced_peer_schedule_hw(int div, int eth)
{
	hwp.div = (uint32_t)div; hwp.eth = (uint32_t)eth;
	hwp.at = now() + hw_cps() / 50;      /* 20 ms: let the other copies arrive first */
	hwp.pending = 1;
}

int traced_peer_send(const ip_addr_t *dst, u16_t port, const uint8_t *data, uint16_t len)
{
	return send_to(dst, port, data, len) == ERR_OK ? 0 : -1;
}
static int32_t hw_last_eth_result;
int32_t traced_hw_last_eth(void) { return hw_last_eth_result; }

/* ---- commands from the PC -------------------------------------------- */
int traced_peer_cmd(int cmd, const uint8_t *b, int blen, uint8_t *o, uint8_t **end,
		const uint8_t *hdr, const ip_addr_t *addr, u16_t port)
{
	ip_addr_t dst;

	switch (cmd) {
	case PCMD_PEER_RTT:
		if (blen < 10 || rj.active || hs.active) return 1;
		ip_addr_set_ip4_u32(&dst, PP_HTONL(rd32(b)));
		rj.dst = dst; rj.n = rd16(b + 4); rj.len = rd16(b + 6);
		rj.timeout = (uint64_t)rd16(b + 8) * (hw_cps() / 1000);
		if (rj.n == 0 || rj.n > RTT_MAX || rj.len < 8 || rj.len > PAD_MAX) return 2;
		memset(pkt, 0, sizeof pkt);
		rj.i = 0; rj.lost = 0; rj.active = 1;
		memcpy(pc_hdr, hdr, 9); pc_addr = *addr; pc_port = port;
		rtt_send_next();
		return -1;                               /* reply later */

	case PCMD_BLAST: {
		uint32_t count, i, errs = 0, gap;
		uint16_t len;
		uint64_t t0, t1, next;
		if (blen < 14) return 1;
		ip_addr_set_ip4_u32(&dst, PP_HTONL(rd32(b)));
		count = rd32(b + 4); len = rd16(b + 8); gap = rd32(b + 10);
		if (len < 8 || len > PAD_MAX) return 2;
		memset(pkt, 0, sizeof pkt);
		memcpy(pkt, "TPMB", 4);
		t0 = now();
		next = t0;
		for (i = 0; i < count; i++) {
			if (gap) { while (now() < next) ; next += gap; }
			wr32(pkt + 4, i + 1);
			if (send_to(&dst, TRACED_PEER_PORT, pkt, len) != ERR_OK) errs++;
		}
		t1 = now();
		o = wr32(o, count - errs); o = wr32(o, errs); o = wr64(o, t0); o = wr64(o, t1);
		*end = o;
		return 0;
	}

	case PCMD_SINK:
		if (blen < 1) return 1;
		if (b[0] == 0) memset(&sink, 0, sizeof sink);
		o = wr32(o, sink.count); o = wr64(o, sink.bytes); o = wr64(o, sink.t_first);
		o = wr64(o, sink.t_last); o = wr32(o, sink.max_seq);
		*end = o;
		return 0;

	case PCMD_HB_SEND:
		if (blen < 14 || rj.active || hs.active) return 1;
		ip_addr_set_ip4_u32(&dst, PP_HTONL(rd32(b)));
		hs.dst = dst; hs.n = rd32(b + 4); hs.interval = rd32(b + 8); hs.len = rd16(b + 12);
		if (hs.n == 0 || hs.interval == 0 || hs.len < 16 || hs.len > PAD_MAX) return 2;
		memset(pkt, 0, sizeof pkt);
		hs.i = 0; hs.lmin = ~0ULL; hs.lmax = 0; hs.lsum = 0;
		hs.t0 = now() + hs.interval;
		hs.active = 1;
		memcpy(pc_hdr, hdr, 9); pc_addr = *addr; pc_port = port;
		return -1;

	case PCMD_SET_HW:
		/* cpu_div u8 (0 = leave) | eth_speed u16 (0 = leave) */
		if (blen < 3) return 1;
		hwp.div = b[0]; hwp.eth = rd16(b + 1);
		if (hwp.div && (hwp.div < 2 || hwp.div > 63)) return 1;
		if (hwp.eth && hwp.eth != 1000 && hwp.eth != 100 && hwp.eth != 10) return 1;
		hwp.at = now() + hw_cps() / 50;
		hwp.pending = 1;
		*o++ = (uint8_t)hwp.div; o = wr16(o, (uint16_t)hwp.eth);
		*end = o;
		return 0;

	case PCMD_KEYS_INFO: {
		/* -> status u8 | n_own u8 | n_pub u16 | n_own x (id u16 | pk 32) | sig 64 of "TRACED+ key check" by own key 0 */
		static const uint8_t txt[] = "TRACED+ key check";
		int k;
		*o++ = (uint8_t)keys_status(); *o++ = (uint8_t)keys_n_own(); o = wr16(o, (uint16_t)keys_n_pub());
		for (k = 0; k < keys_n_own() && keys_pub(keys_own_id(k)); k++) {
			o = wr16(o, keys_own_id(k)); memcpy(o, keys_pub(keys_own_id(k)), 32); o += 32;
		}
		if (keys_status() == KEYS_OK) { keys_sign(0, txt, sizeof txt - 1, o); o += 64; }
		*end = o;
		return 0;
	}
	case PCMD_SIGTEST_SEND: {
		/* dst u32 | n u16 | mode u8 | claim u16 | plen u16 | gap_ticks u32
		 * mode 0 honest, 1 tampered after signing, 2 sender field = claim (signed with own key),
		 * 3 each message sent twice (replay)                      -> sent u32 | sign min,max,sum u64 */
		uint16_t cnt, claim, plen, i;
		uint8_t mode;
		uint32_t gap, sent = 0;
		uint64_t smin = 0, smax = 0, ssum = 0, t0, dt, next;
		if (blen < 15 || keys_status() != KEYS_OK) return 1;
		ip_addr_set_ip4_u32(&dst, PP_HTONL(rd32(b)));
		cnt = rd16(b + 4); mode = b[6]; claim = rd16(b + 7); plen = rd16(b + 9); gap = rd32(b + 11);
		if (plen > PAD_MAX - 4 - 12 - 64 || mode > 3) return 1;
		next = now();
		for (i = 0; i < cnt; i++) {
			uint8_t *m = pkt;
			if (gap) { while (now() < next) ; next += gap; }
			if (my_nonce == 0) my_nonce = now();
			my_nonce++;
			memcpy(m, "TPMS", 4);
			wr16(m + 4, mode == 2 ? claim : keys_own_id(0));
			wr64(m + 6, my_nonce);
			wr16(m + 14, plen);
			memset(m + 16, (uint8_t)i, plen);
			t0 = now();
			keys_sign(0, m + 4, 12u + plen, m + 16 + plen);
			dt = now() - t0;
			if (i == 0 || dt < smin) smin = dt;
			if (dt > smax) smax = dt;
			ssum += dt;
			if (mode == 1) m[16 + plen / 2] ^= 0x01;
			if (send_to(&dst, TRACED_PEER_PORT, m, (uint16_t)(16 + plen + 64)) == ERR_OK) sent++;
			if (mode == 3 && send_to(&dst, TRACED_PEER_PORT, m, (uint16_t)(16 + plen + 64)) == ERR_OK) sent++;
		}
		o = wr32(o, sent); o = wr64(o, smin); o = wr64(o, smax); o = wr64(o, ssum);
		*end = o;
		return 0;
	}
	case PCMD_CHAL_RUN: {
		/* dst u32 | dst_id u16 | n u16 | slot_ticks u32 | 5 x (kind u8 | size u32) */
		int j;
		if (blen < 37 || keys_status() != KEYS_OK) return 1;
		memset(&ch, 0, sizeof ch);
		ip_addr_set_ip4_u32(&ch.dst, PP_HTONL(rd32(b)));
		ch.dst_id = rd16(b + 4); ch.n = rd16(b + 6); ch.slot = rd32(b + 8);
		if (ch.n == 0 || ch.n > CHAL_MAX) return 1;
		for (j = 0; j < 5; j++) { ch.kinds[j] = b[12 + 5 * j]; ch.sizes[j] = rd32(b + 13 + 5 * j); }
		ch.t0 = now(); ch.active = 1;
		*end = o;
		return 0;
	}
	case PCMD_CHAL_READ: {
		/* -> n u16 | sent u16 | answered u16 | n x (status u8 | kind u8 | rtt u32 | proc u32 | check u32) */
		uint16_t i;
		o = wr16(o, ch.n); o = wr16(o, ch.i); o = wr16(o, ch.answered);
		for (i = 0; i < ch.n; i++) {
			*o++ = ch.r[i].status; *o++ = ch.r[i].kind;
			o = wr32(o, ch.r[i].rtt); o = wr32(o, ch.r[i].proc); o = wr32(o, ch.r[i].check);
		}
		*end = o;
		return 0;
	}
	case PCMD_MSG_SETUP:
		/* run_id u32 | my_id u16 | started u8 | round u32 | max_jump u32 | max_behind u32 | reset u8 (test only) */
		if (blen < 20) return 1;
		tmsg_set_run(rd32(b), rd16(b + 4));
		tmsg_set_round(b[6], rd32(b + 7), rd32(b + 11), rd32(b + 15));
		if (b[19]) tmsg_reset_stats();
		*end = o;
		return 0;
	case PCMD_MSG_STATS: {
		/* -> epoch u16 | epoch_ok u8 | keys_status u8 | MT_COUNT u8 | accepted u32[MT_COUNT]
		 *    | DROP_COUNT u8 | dropped u32[DROP_COUNT] | t_drop_max u32 | t_ok_min u32 | t_ok_max u32 */
		const tmsg_stats *st = tmsg_get_stats();
		int k;
		o = wr16(o, tmsg_epoch()); *o++ = (uint8_t)tmsg_epoch_valid(); *o++ = (uint8_t)keys_status();
		*o++ = MT_COUNT; for (k = 0; k < MT_COUNT; k++) o = wr32(o, st->accepted[k]);
		*o++ = DROP_COUNT; for (k = 0; k < DROP_COUNT; k++) o = wr32(o, st->dropped[k]);
		o = wr32(o, st->t_drop_max); o = wr32(o, st->t_ok_min); o = wr32(o, st->t_ok_max);
		*end = o;
		return 0;
	}
	case PCMD_MSG_SEND: {
		/* type u8 | dest u16 | round u32 | n u16 | copies u8 | pkt_gap_ticks u32 | plen u16 | nt u8 | nt x target u16
		 * [| msg_gap_ticks u32]
		 * n messages, each signed ONCE, `copies` identical copies to every target (unicast, decision 8i).
		 * Sent from the main loop (traced_peer_poll): receiving goes on while sending.
		 * -> accepted u8 (1); progress with LOAD_STATS */
		uint8_t nt;
		uint16_t t;
		if (blen < 17 || keys_status() != KEYS_OK || ms.active) return 1;
		nt = b[16];
		if (blen < 17 + 2 * nt || nt > 32 || rd16(b + 14) > TMSG_MAX_PAYLOAD) return 1;
		memset(&ms, 0, sizeof ms);
		ms.type = b[0]; ms.dest = rd16(b + 1); ms.round = rd32(b + 3); ms.n = rd16(b + 7); ms.copies = b[9];
		ms.pkt_gap = rd32(b + 10); ms.plen = rd16(b + 14); ms.nt = nt;
		for (t = 0; t < nt; t++) {
			uint16_t id = rd16(b + 17 + 2 * t);
			IP4_ADDR(ip_2_ip4(&ms.ip[t]), 10, 0, 0, id & 0xFF);
		}
		ms.msg_gap = blen >= 21 + 2 * nt ? rd32(b + 17 + 2 * nt) : 0;
		ms.t_start = ms.next = now(); ms.active = 1;
		*o++ = 1;
		*end = o;
		return 0;
	}
	case PCMD_LOAD_STATS: {
		/* op u8 (0 reset, 1 read) -> rx_frames u32 | rx_resource_err u32 | rx_overrun u32 | rx_refills u32
		 *   | t_first_ok u64 | t_last_ok u64 | send_active u8 | built u16 | sent u32 | send_err u32
		 *   | t_send_start u64 | t_send_end u64 | sign_max u32 | now u64 | rx_resets u32 */
		const tmsg_stats *st = tmsg_get_stats();
		uint32_t fr, re, ov; unsigned long rs;
		traced_net_counters(&fr, &re, &ov, &rs);
		if (blen >= 1 && b[0] == 0) { ld.frames0 = fr; ld.reserr0 = re; ld.overrun0 = ov; ld.resets0 = rs; ld.refills0 = traced_rx_refills(); }
		ld.frames = fr - ld.frames0; ld.reserr = re - ld.reserr0; ld.overrun = ov - ld.overrun0; ld.resets = (uint32_t)(rs - ld.resets0);
		o = wr32(o, ld.frames); o = wr32(o, ld.reserr); o = wr32(o, ld.overrun);
		o = wr32(o, (uint32_t)(traced_rx_refills() - ld.refills0));
		o = wr64(o, st->t_first_ok); o = wr64(o, st->t_last_ok);
		*o++ = (uint8_t)ms.active; o = wr16(o, ms.built); o = wr32(o, ms.sent); o = wr32(o, ms.err);
		o = wr64(o, ms.t_start); o = wr64(o, ms.t_end); o = wr32(o, ms.sign_max); o = wr64(o, now()); o = wr32(o, ld.resets);
		*end = o;
		return 0;
	}
	case PCMD_PARAMS_STATUS:
		/* -> status u8 | run_id u32 | hash 32 | n_kv u8 | n_nodes u8 | own_class u8 | started u8 | rejected u32
		 *    | static_arp u8 | cpu_div u8 | eth u16 */
		{
			*o++ = (uint8_t)tparams_status(); o = wr32(o, tparams_run_id());
			memcpy(o, tparams_hash(), 32); o += 32;
			*o++ = (uint8_t)(PK_COUNT - 1); *o++ = (uint8_t)tparams_n_nodes(); *o++ = (uint8_t)tparams_own_class();
			*o++ = (uint8_t)tparams_started(); o = wr32(o, tparams_rejected()); *o++ = (uint8_t)tparams_static_arp();
			*o++ = (uint8_t)hw_cpu_div(); o = wr16(o, (uint16_t)hw_eth_speed());
		}
		*end = o;
		return 0;
	case PCMD_PROTO_STATUS: {
		/* -> phase u8 | n u8 | admitted u8 | rejected u8 | rq_len u32 | rq_drops u32 | recompute_left u32 | judgements u32 */
		proto_status_t ps;
		proto_status(&ps);
		*o++ = ps.phase; *o++ = ps.n_participants; *o++ = ps.admitted; *o++ = ps.rejected;
		o = wr32(o, ps.rq_len); o = wr32(o, ps.rq_drops); o = wr32(o, ps.recompute_left); o = wr32(o, ps.judgements);
		*end = o;
		return 0;
	}
	case PCMD_LOG_NOW:
		/* round u32 | role u8 -> result i8 */
		if (blen < 5) return 1;
		*o++ = (uint8_t)tparams_log_send(rd32(b), b[4]);
		*end = o;
		return 0;
	case PCMD_SIGTEST_STATS:
		/* op u8 (0 reset, 1 read) -> ok, bad_sig, unknown, replay, malformed u32 | verify min,max,sum u64 | last_sender u16 */
		if (blen < 1) return 1;
		if (b[0] == 0) { memset(&sg, 0, sizeof sg); memset(last_nonce, 0, sizeof last_nonce); }
		o = wr32(o, sg.ok); o = wr32(o, sg.bad_sig); o = wr32(o, sg.unknown); o = wr32(o, sg.replay); o = wr32(o, sg.malformed);
		o = wr64(o, sg.vmin); o = wr64(o, sg.vmax); o = wr64(o, sg.vsum); o = wr16(o, sg.last_sender);
		*end = o;
		return 0;

	case PCMD_HB_READ: {
		uint32_t off, k, i;
		if (blen < 5) return 1;
		if (b[0] == 0) hrec_n = 0;
		off = rd32(b + 1);
		k = off < hrec_n ? hrec_n - off : 0;
		if (k > 70) k = 70;
		o = wr32(o, hrec_n); o = wr32(o, off); *o++ = (uint8_t)k;
		for (i = 0; i < k; i++) {
			o = wr32(o, hrec[off + i].seq); o = wr64(o, hrec[off + i].ta); o = wr64(o, hrec[off + i].tb);
		}
		*end = o;
		return 0;
	}
	}
	return 1;
}

/* ---- main-loop work --------------------------------------------------- */
void traced_peer_poll(void)
{
	uint64_t t;

	if (ch.active && ch.i < ch.n && now() >= ch.t0 + (uint64_t)ch.i * ch.slot)
		chal_send_next();
	ms_poll();
	if (hwp.pending && now() >= hwp.at) {
		hwp.pending = 0;
		if (hwp.div) hw_set_cpu_div(hwp.div);
		if (hwp.eth) hw_last_eth_result = hw_set_eth(node_netif, hwp.eth);
	}

	if (rj.active && rj.waiting) {
		t = now();
		if (t - rj.t_sent > rj.timeout) {
			rj.rtt[rj.i] = 0xFFFFFFFFu;
			rj.lost++;
			rj.waiting = 0;
			rj.i++;
			if (rj.i >= rj.n) rtt_finish(); else rtt_send_next();
		}
	}
	if (hs.active) {
		uint64_t sched = hs.t0 + (uint64_t)hs.i * hs.interval;
		t = now();
		if (t >= sched) {
			uint64_t late = t - sched;
			memcpy(pkt, "TPMH", 4);
			wr32(pkt + 4, hs.i);
			wr64(pkt + 8, t);
			send_to(&hs.dst, TRACED_PEER_PORT, pkt, hs.len);
			if (late < hs.lmin) hs.lmin = late;
			if (late > hs.lmax) hs.lmax = late;
			hs.lsum += late;
			hs.i++;
			if (hs.i >= hs.n) {
				uint8_t b[28], *p = b;
				p = wr32(p, hs.n); p = wr64(p, hs.lmin); p = wr64(p, hs.lmax); p = wr64(p, hs.lsum);
				hs.active = 0;
				reply_pc(b, (uint16_t)(p - b));
			}
		}
	}
}

void traced_peer_init(struct udp_pcb *shared_pcb)
{
	pcb = shared_pcb;
}
