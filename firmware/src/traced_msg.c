/* See traced_msg.h. */
#include <string.h>
#include "xtime_l.h"
#include "traced_msg.h"
#include "traced_keys.h"

/* boot epoch: written by deploy.tcl via JTAG, outside the key blob region */
#define EPOCH_ADDR  (KEY_ADDR + KEY_BLOB_MAX)
#define EPOCH_MAGIC 0x5445504Fu        /* "TEPO" */

/* phases, from the round of the message (decision 8a: no phase field) */
#define P_PRE  0x1   /* receiver not started yet (before START) */
#define P_R0   0x2   /* round 0: announce and admission */
#define P_BOOT 0x4   /* rounds 1-5 */
#define P_OP   0x8   /* round 6 and later */
#define P_ALL  0xF
#define FROM_PC 0x10 /* only the PC may send it */

/* where each type may arrive (spec sec. 5.2, 9, 13.4 rule 5, 14.4) */
static const uint8_t allowed[MT_COUNT] = {
	[MT_PARAMS]         = P_ALL | FROM_PC,
	[MT_START]          = P_ALL | FROM_PC,
	[MT_ANNOUNCE]       = P_R0,
	[MT_JOIN_REQ]       = P_R0 | P_OP,            /* P5f: a restarted board sends round 0 until it learns the round */
	[MT_ADM_CHALLENGE]  = P_R0 | P_BOOT | P_OP,   /* admission, rounds 1-5, late join */
	[MT_ADM_ANSWER]     = P_R0 | P_BOOT | P_OP,
	[MT_JUDGEMENT]      = P_R0 | P_BOOT,
	[MT_ADMITTED]       = P_R0 | P_BOOT | P_OP,
	[MT_REJECTED]       = P_R0 | P_BOOT | P_OP,
	[MT_ELECTION_LIST]  = P_BOOT,
	[MT_HB]             = P_OP | P_PRE,           /* a board that missed START learns the round from HB */
	[MT_PEER_HB]        = P_OP,
	[MT_WORK]           = P_OP,
	[MT_RESULT]         = P_OP,
	[MT_CHECK]          = P_OP,
	[MT_CHECK_REPLY]    = P_OP,
	[MT_PEER_CHALLENGE] = P_OP,
	[MT_PEER_ANSWER]    = P_OP,
	[MT_SYNC]           = P_OP,
	[MT_SYNC_REQ]       = P_OP,
	[MT_ROLE_ANNOUNCE]  = P_BOOT | P_OP | P_PRE,
	[MT_LOG]            = 0,                      /* boards never receive LOG */
	[MT_TEST]           = P_ALL,
	[MT_XFER_END]       = P_BOOT | P_OP,          /* end of a 64 KB capability transfer (decision P2c) */
	[MT_AUDIT]          = P_OP,                   /* P6-23: request of a cross-cluster audit, with the proofs */
};

static struct {
	uint32_t run_id; uint16_t my_id;
	int started; uint32_t round, max_jump, max_behind, boot_last;
	uint16_t epoch; int epoch_ok; uint64_t counter;
	uint64_t last_nonce[TMSG_MAX_ID + 1];            /* highest accepted nonce per sender */
	uint64_t win[TMSG_MAX_ID + 1][TMSG_WIN / 64];    /* bit i = nonce last-i accepted */
	uint8_t seen[TMSG_MAX_ID + 1];
	tmsg_stats st;
} S;

static uint64_t now(void) { XTime t; XTime_GetTime(&t); return (uint64_t)t; }
static uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint64_t rd64(const uint8_t *p) { return ((uint64_t)rd32(p) << 32) | rd32(p + 4); }
static uint8_t *wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = (uint8_t)v; return p + 2; }
static uint8_t *wr32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; return p + 4; }
static uint8_t *wr64(uint8_t *p, uint64_t v) { return wr32(wr32(p, (uint32_t)(v >> 32)), (uint32_t)v); }

void tmsg_init(void)
{
	volatile uint32_t *e = (volatile uint32_t *)EPOCH_ADDR;
	memset(&S, 0, sizeof S);
	S.max_jump = 3; S.max_behind = 1;           /* replaced by PARAMS */
	S.st.t_ok_min = 0xFFFFFFFFu;
	if (e[0] == EPOCH_MAGIC) { S.epoch = (uint16_t)e[1]; S.epoch_ok = 1; }
	if (keys_n_own() > 0) S.my_id = keys_own_id(0);
}

uint16_t tmsg_epoch(void) { return S.epoch; }
int tmsg_epoch_valid(void) { return S.epoch_ok; }
void tmsg_set_run(uint32_t run_id, uint16_t my_id) { S.run_id = run_id; S.my_id = my_id; }
void tmsg_set_round(int started, uint32_t round, uint32_t max_jump, uint32_t max_behind)
{
	S.started = started; S.round = round; S.max_jump = max_jump; S.max_behind = max_behind;
}
void tmsg_set_boot_last(uint32_t r) { S.boot_last = r; }
const tmsg_stats *tmsg_get_stats(void) { return &S.st; }
void tmsg_reset_stats(void)
{
	memset(&S.st, 0, sizeof S.st);
	S.st.t_ok_min = 0xFFFFFFFFu;
	memset(S.last_nonce, 0, sizeof S.last_nonce);
	memset(S.seen, 0, sizeof S.seen);
	memset(S.win, 0, sizeof S.win);
}

/* P6 (user, A, 2026-12-15): at a new run, forget the anti-replay state of an ID that is not in
 * the PARAMS table (e.g. a second ID): it has no state worth keeping, and the messages of earlier
 * runs are dropped anyway by their run_id. Measured: the second ID 200 carried by a different
 * board every run was dropped as a replay when its board had a lower boot epoch */
void tmsg_forget(uint16_t id)
{
	if (id > TMSG_MAX_ID) return;
	S.seen[id] = 0; S.last_nonce[id] = 0; memset(S.win[id], 0, sizeof S.win[id]);
}

/* weak hook: the protocol replaces it when roles exist */
__attribute__((weak)) int tmsg_role_ok(uint8_t type, uint16_t sender) { (void)type; (void)sender; return 1; }

int tmsg_build(uint8_t *out, int key, uint8_t type, uint16_t dest, uint32_t round,
               const uint8_t *payload, uint16_t len)
{
	uint8_t *p = out;
	uint64_t nonce;
	if (len > TMSG_MAX_PAYLOAD || key >= keys_n_own()) return -1;
	S.counter++;
	nonce = ((uint64_t)S.epoch << 48) | (S.counter & 0xFFFFFFFFFFFFull);
	*p++ = 'T'; *p++ = '+'; *p++ = TMSG_VERSION; *p++ = type;
	p = wr16(p, len); p = wr32(p, S.run_id); p = wr16(p, keys_own_id(key)); p = wr16(p, dest);
	p = wr32(p, round); p = wr64(p, nonce);
	if (len) memcpy(p, payload, len);
	p += len;
	keys_sign(key, out, (size_t)(p - out), p);
	return (int)(p - out) + TMSG_SIG;
}

static int drop(int why, uint64_t t0);
/* P6-17: drops by sender for the checks a replayed copy can hit (round, duplicate, anti-replay) */
static uint32_t drop_from[TMSG_MAX_ID + 1][3];
static uint32_t drop_run;                /* run of the counters: cleared at a new run */
void tmsg_drops_from(uint16_t id, uint32_t out[3])
{
	int k;
	for (k = 0; k < 3; k++) out[k] = id <= TMSG_MAX_ID && drop_run == S.run_id ? drop_from[id][k] : 0;
}
static int drop_s(int why, uint64_t t0, uint16_t sender)
{
	if (drop_run != S.run_id) { memset(drop_from, 0, sizeof drop_from); drop_run = S.run_id; }
	if (sender <= TMSG_MAX_ID) {
		if (why == DROP_ROUND) drop_from[sender][0]++;
		else if (why == DROP_DUPLICATE) drop_from[sender][1]++;
		else if (why == DROP_REPLAY) drop_from[sender][2]++;
	}
	return drop(why, t0);
}

static int drop(int why, uint64_t t0)
{
	uint32_t dt = (uint32_t)(now() - t0);
	S.st.dropped[why]++;
	if (why != DROP_BAD_SIG && dt > S.st.t_drop_max) S.st.t_drop_max = dt;
	return why + 1;
}

int tmsg_parse(const uint8_t *rx, uint16_t n, tmsg *m)
{
	uint64_t t0 = now();
	uint8_t ph, a;
	uint32_t dt;
	/* 1. form */
	if (n < TMSG_HDR + TMSG_SIG || rx[0] != 'T' || rx[1] != '+' || rx[2] != TMSG_VERSION) return drop(DROP_MALFORMED, t0);
	m->type = rx[3]; m->length = rd16(rx + 4);
	if (m->length > TMSG_MAX_PAYLOAD || n != TMSG_HDR + m->length + TMSG_SIG) return drop(DROP_MALFORMED, t0);
	m->run_id = rd32(rx + 6); m->sender = rd16(rx + 10); m->dest = rd16(rx + 12);
	m->round = rd32(rx + 14); m->nonce = rd64(rx + 18); m->payload = rx + TMSG_HDR;
	/* 2. run (PARAMS carries the run_id, so it is exempt) */
	if (m->type != MT_PARAMS && m->run_id != S.run_id) return drop(DROP_RUN, t0);
	/* 3. dest */
	if (m->dest != S.my_id && m->dest != TMSG_DEST_ALL) return drop(DROP_DEST, t0);
	/* 4. type for phase, origin and role */
	if (m->type == 0 || m->type >= MT_COUNT) return drop(DROP_TYPE, t0);
	a = allowed[m->type];
	ph = !S.started ? P_PRE : m->round == 0 ? P_R0 : m->round <= (S.boot_last ? S.boot_last : 5) ? P_BOOT : P_OP;
	if (!(a & ph) || ((a & FROM_PC) != 0) != (m->sender == TMSG_PC_ID) || !tmsg_role_ok(m->type, m->sender))
		return drop(DROP_TYPE, t0);
	/* 5. sender known */
	if (m->sender > TMSG_MAX_ID || !keys_pub(m->sender) || m->sender == S.my_id) return drop(DROP_SENDER, t0);
	/* 6. round window (not before START; PC messages exempt) */
	if (S.started && m->sender != TMSG_PC_ID && m->type != MT_JOIN_REQ &&
	    (m->round + S.max_behind < S.round || m->round > S.round + S.max_jump)) return drop_s(DROP_ROUND, t0, m->sender);
	/* JOIN_REQ (P5f) is exempt: a restarted board does not know the round yet; signature and
	 * nonce (boot epoch, 8d) still apply */
	/* 7. nonce: anti-replay window of TMSG_WIN per sender (RFC 4303 style, decision 8b-rev):
	 * newer than the last = new; inside the window = new unless already seen (duplicate);
	 * older than the window = replay */
	if (S.seen[m->sender] && m->nonce <= S.last_nonce[m->sender]) {
		uint64_t d = S.last_nonce[m->sender] - m->nonce;
		if (d >= TMSG_WIN) return drop_s(DROP_REPLAY, t0, m->sender);
		if (S.win[m->sender][d / 64] & (1ull << (d % 64))) return drop_s(DROP_DUPLICATE, t0, m->sender);
	}
	/* 8. signature, then record the nonce */
	if (keys_verify(m->sender, rx, TMSG_HDR + m->length, rx + TMSG_HDR + m->length) != 0) return drop(DROP_BAD_SIG, t0);
	{
		uint16_t q = m->sender;
		if (!S.seen[q] || m->nonce > S.last_nonce[q]) {
			uint64_t sh = S.seen[q] ? m->nonce - S.last_nonce[q] : TMSG_WIN;
			int w;
			if (sh >= TMSG_WIN) memset(S.win[q], 0, sizeof S.win[q]);
			else {                                          /* shift the window by sh bits */
				for (w = TMSG_WIN / 64 - 1; w >= 0; w--) {
					int from = w - (int)(sh / 64);
					uint64_t v = 0;
					if (from >= 0) {
						v = S.win[q][from] << (sh % 64);
						if (sh % 64 && from - 1 >= 0) v |= S.win[q][from - 1] >> (64 - sh % 64);
					}
					S.win[q][w] = v;
				}
			}
			S.win[q][0] |= 1;
			S.last_nonce[q] = m->nonce; S.seen[q] = 1;
		} else {
			uint64_t d = S.last_nonce[q] - m->nonce;
			S.win[q][d / 64] |= 1ull << (d % 64);
		}
	}
	S.st.accepted[m->type]++;
	S.st.t_last_ok = now();
	if (S.st.t_first_ok == 0) S.st.t_first_ok = S.st.t_last_ok;
	dt = (uint32_t)(S.st.t_last_ok - t0);
	if (dt < S.st.t_ok_min) S.st.t_ok_min = dt;
	if (dt > S.st.t_ok_max) S.st.t_ok_max = dt;
	return 0;
}
