/* See traced_proto.h.
 *
 * Round 0 (block P1), times on the local global timer, t0 = arrival of START:
 *   t0                       ANNOUNCE to every protocol node of PARAMS (2 copies)
 *   t0 + announce_ms         participant list closed (announced nodes + self, by id)
 *   t_adm = t0 + announce_ms admission: 10 slots of adm_slot_ms. In slot s the
 *                            s-th challenger of X sends X's s-th challenge to all
 *   ...                      everybody records arrival times, recomputes, judges
 *   JUDGEMENT                when all is recomputed (after the last slot + timeout),
 *                            at the latest t_adm + adm_judge_deadline_ms
 *   t_adm + admission_ms     decision (median of the judgements >= adm_pass_valid),
 *                            ADMITTED (2 copies), LOG line
 *
 * Message payloads (after the header of traced_msg.h):
 *   ANNOUNCE       timer u64 | declared cpu_hz u32
 *   ADM_CHALLENGE  X u16 | slot u8 | kind u8 | size u32 | seed u64 | [echo bytes]
 *   ADM_ANSWER     slot u8 | kind u8 | len u16 | data[len]
 *                  (compute: result; ECHO: the bytes; TIMESTAMP: timer u64;
 *                   SELF-REPORT: cpu_hz u32 | eth u16)
 *   JUDGEMENT      n u8 | n x (X u16 | observed_mask u16 | valid_mask u16 | 10 x time u16 [0.1 ms, 0xFFFF none])
 *   ADMITTED       n u8 | n x (X u16 | admitted u8 | median_x10 u8)
 *
 * Rounds 1-5 (block P2, decisions 7h, P2a-P2e), t_r1 = t_adm + admission_ms,
 * round r starts at t_r1 + (r-1) round_ms, A = admitted nodes sorted by id:
 *   slot s (0..18, slot_ms): judge A[i] -> target A[i+s+1] (circular), unicast:
 *                            ECHO (p2_echo_bytes), then a compute challenge
 *                            (kind and seed from decision 7j, kind hidden)
 *   turn k (0..3, after the slots, xfer_turn_ms): A[i] sends 64 KB to
 *                            A[i+o], o = ((r-1)*turns + k) mod (n-1) + 1 (P2c):
 *                            "TD" data packets (unsigned) + signed XFER_END with
 *                            their SHA-256 (data from a secret PRF seed)
 *   start of round r+1       JUDGEMENT of round r (with proofs for wrong answers, P2a)
 *   + p2_outcome_ms          outcome of round r for every node, b and trust (spec 12.1),
 *                            LOG line; after round 5 also the capability (P2d, P2e)
 *   ADM_CHALLENGE (r>0)    X u16 | slot u8 | kind u8 | size u32 | seed u64 | [echo bytes]
 *   ADM_ANSWER (r>0)       slot u8 | kind u8 | len u16 | seed u64 | size u32 | data[len]
 *   JUDGEMENT (r>0)        nc u8 | nc x (X u16 | slot u8 | kind u8 | verdict u8 | size u32 | seed u64
 *                          | cpu_us u32 | plen u16 | proof[plen]) | nx u8 | nx x (from u16 | turn u8
 *                          | xfer_us u32 | bytes u32);  verdict 0 ok, 1 wrong (proof = X's signed
 *                          ADM_ANSWER), 2 missing or late, 3 not judged
 *   XFER_END               turn u8 | target u16 | bytes u32 | packets u8 | sha256 32
 *   "TD" packet            'T' 'D' | run_id u32 | sender u16 | round u8 | turn u8 | idx u8 | n u8 | data
 */
#include <string.h>
#include "xtime_l.h"
#include "lwip/ip_addr.h"
#include "sha256.h"
#include "traced_proto.h"
#include "traced_msg.h"
#include "traced_params.h"
#include "traced_keys.h"
#include "traced_work.h"
#include "traced_hw.h"

/* P6-20 (user): excluded with bad_rounds_exclude bad rounds in the last bad_rounds_window
 * (bit 0 = last round); window 5 = 5 in a row (spec 12.1), window 10 = spec 15.3 */
static int bad_excluded(uint16_t h)
{
	uint32_t w = P[PK_BAD_ROUNDS_WINDOW], n = 0;
	if (w < 1) w = 1;
	if (w > 16) w = 16;
	h &= (uint16_t)((1u << w) - 1u);
	while (h) { n += h & 1u; h >>= 1; }
	return n >= P[PK_BAD_ROUNDS_EXCLUDE];
}

/* P6-21 (user, A): excluded with neg_exclude negative outcomes in the last neg_window work rounds (0 = off) */
static int neg_excluded(uint16_t h)
{
	uint32_t w = P[PK_NEG_WINDOW], n = 0;
	if (!P[PK_NEG_EXCLUDE]) return 0;
	if (w < 1) w = 1;
	if (w > 16) w = 16;
	h &= (uint16_t)((1u << w) - 1u);
	while (h) { n += h & 1u; h >>= 1; }
	return n >= P[PK_NEG_EXCLUDE];
}
#include "traced_peer.h"
#include "traced_config.h"

#define MAXN   TP_MAX_NODES
#define NSLOT  10
#define ECHO_MAX 1024
enum { K_ECHO = 100, K_TIMESTAMP = 101, K_SELFREPORT = 102 };
enum { PH_IDLE = 0, PH_ANNOUNCE = 1, PH_ADMISSION = 2, PH_DONE = 3 };
#define ATTACK_BAD_ADM_ANSWERS 1   /* test hook for P1: wrong answers (formal attackers: block P6) */
#define ATTACK_CLAIM_STRONG    2   /* test hook for P1: declares 666.7 MHz whatever its clock */
#define ATTACK_FALSE_ACCUSE    3   /* test hook for P2: as judge, reports every answer as wrong */
#define ATTACK_SILENT          4   /* test hook for P2: never answers the challenges of rounds 1-5 */
#define ATTACK_BAD_P2_ANSWERS  5   /* test hook for P2: honest at admission, wrong answers in rounds 1-5 */
#define ATTACK_BAD_ELECTION    6   /* test hook for P3: its ELECTION_LIST names itself first coordinator */
#define ATTACK_FAKE_ROLE       7   /* test hook for P3: sends a ROLE_ANNOUNCE for cluster 0 although not elected */
#define ATTACK_LIAR            8   /* test hook for P4: SELF-REPORT with 2 completed items more (P4-2e) */
#define ATTACK_REFUSE_ALL      9   /* test hook for P4: refuses every item */
#define ATTACK_REFUSE_THIRD   10   /* test hook for P4: refuses 1 item in 3 */
#define ATTACK_OLD_CLOCK      11   /* test hook for P4: every TIMESTAMP answer repeats its first one (admission) */
#define ATTACK_BAD_PEER_ANSWER 12   /* test hook for P4-3: as coordinator, wrong PEER_ANSWERs */
#define ATTACK_FALSE_SYNC     13   /* test hook for P4-3: as coordinator, one pair in its SYNC differs from the hash rule */
#define ATTACK_LYING_JUDGE    14   /* test hook for P4-3: as coordinator, trust 0 for every other coordinator in its SYNC */
#define ATTACK_ROUND_AHEAD    15   /* test hook for P5h: as coordinator, its PEER_HBs carry round + 1 */
#define ATTACK_SABOTAGE       20   /* P6 phase 1 (P6-4): computes, then corrupts one byte of the result of the items hit */
#define ATTACK_FREELOAD       21   /* P6 phase 1 (P6-4): does not compute the items hit, answers at once with random bytes */
#define ATTACK_DELAY          22   /* P6 phase 1 (P6-4): computes, holds the answer of the items hit until timeout_ms + 100 ms after receipt */
#define ATTACK_ONOFF          23   /* P6 phase 1 (P6-4): honest worker until it is coordinator, then attacks from the next round */
#define ATTACK_UNDER          24   /* P6 phase 2 (P6-11): sabotages a whole round only if its own worst-case b stays >= bad_round_b */
#define ATTACK_ONOFF4         25   /* P6 phase 2 (P6-12): 4 rounds wrong, then right until its own b is back to 1.0, again */
#define ATTACK_SLANDER        26   /* P6 phase 2 (P6-13): as coordinator, drops every result of the strong worker of its cluster
                                    * (lowest ID; else the highest capability), from its first work round as coordinator */
#define ATTACK_COLLUSION      27   /* P6 phase 2 (P6-14): secret channel with the accomplice (attack_param bits 24-31 = its ID):
                                    * same task data on both -> both send the same wrong result, else honest */
#define ATTACK_DELAY_LIMIT    28   /* P6 phase 2 (P6-15): right answers held until 90 % of timeout_ms after receipt */
#define ATTACK_LIAR_P6        29   /* P6 phase 2 (P6-16): every SELF-REPORT of the work rounds claims 2 completed items more */
#define ATTACK_REPLAY         30   /* P6 phase 2 (P6-17): byte-identical copies of its own RESULTs and CHECK_REPLYs 1 s, 1 round
                                    * and 10 rounds after the original, honest otherwise */
#define ATTACK_SECOND_ID      16   /* test hook for P5j: asks a second ID with its second key; param 0 = at the boot
                                    * (an ANNOUNCE in round 0), R > 0 = during the run (a JOIN_REQ at work round R) */
static uint64_t ts_first;          /* first TIMESTAMP answer this board sent in the run (hook 11) */
#define NS2    19                  /* slots per round in rounds 1-5 (decision 7h) */
#define NTURN  4                   /* transfer turns per round (decision P2c) */
#define MAXCPU (NS2 * 5 + 5)       /* CPU samples per node over the 5 rounds */
#define MAXBW  (NTURN * 5 + 4)
#define XFER_MAX 65536
#define PROOF_MAX 200
enum { PH_BOOT = 4, PH_BOOT_DONE = 5, PH_ELECT = 6, PH_CLUSTER = 7 };   /* PH_ELECT/PH_CLUSTER: block P3 */
enum { ROLE_NONE = 0, ROLE_WORKER = 1, ROLE_COORD = 2 };
#define ST_FAILED 4               /* status: 1 ACTIVE, 2 REJECTED, 3 DEACTIVATED, 4 FAILED (P5e) */
#define EL_MAX 192                 /* ELECTION_LIST payload (P3c) */
#define RA_MAX 96                  /* ROLE_ANNOUNCE payload (P3d) */
enum { V_OK = 0, V_WRONG = 1, V_MISSING = 2, V_UNJUDGED = 3 };

static uint64_t now(void) { XTime t; XTime_GetTime(&t); return (uint64_t)t; }
static uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint64_t rd64(const uint8_t *p) { return ((uint64_t)rd32(p) << 32) | rd32(p + 4); }
static uint8_t *wr16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = (uint8_t)v; return p + 2; }
static uint8_t *wr32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; return p + 4; }
static uint8_t *wr64(uint8_t *p, uint64_t v) { return wr32(wr32(p, (uint32_t)(v >> 32)), (uint32_t)v); }

/* ---- receive queue: packets wait here with their arrival time -------- */
#include "traced_net.h"
#define RQ 512
static struct { uint64_t t; uint32_t seq, ip; uint16_t n; uint8_t used, mac[6]; uint8_t d[TMSG_MAX]; } rq[RQ];
static uint32_t cur_ip; static uint8_t cur_mac[6];       /* P5j: source of the message being handled */
static uint32_t rq_seq, rq_len, rq_drops;

static void p2_peek_echo(const uint8_t *d, uint16_t n, uint64_t t);
void proto_rx(const uint8_t *pkt, uint16_t n, uint64_t t_arrival)
{
	int i;
	if (n > TMSG_MAX) { rq_drops++; return; }
	for (i = 0; i < RQ; i++) if (!rq[i].used) break;
	if (i == RQ) { rq_drops++; return; }
	p2_peek_echo(pkt, n, t_arrival);
	memcpy(rq[i].d, pkt, n); rq[i].n = n; rq[i].t = t_arrival; rq[i].seq = rq_seq++; rq[i].used = 1;
	traced_rx_src(&rq[i].ip, rq[i].mac);
	rq_len++;
}

/* ---- state ----------------------------------------------------------- */
typedef struct {
	uint8_t have_c, have_a, kind, recomputed, rlen, erlen;
	uint16_t from;
	uint32_t size;
	uint64_t seed, t_c, t_a;
	uint8_t res[40], exp[40];
	uint64_t ts;            /* TIMESTAMP answer */
	uint32_t sr_hz;         /* SELF-REPORT answer */
	uint16_t time01;        /* send->answer as seen here, 0.1 ms, 0xFFFF none */
	uint8_t valid;
} rec_t;

static struct {
	int phase;
	uint16_t me;
	uint64_t t0, t_adm, cps;
	uint32_t ms;            /* ticks per ms */
	/* participants */
	int n; uint16_t id[MAXN]; uint32_t ip[MAXN];
	uint8_t list_hash[32];
	/* per node (index into id[]) */
	uint8_t announced[MAXN]; uint64_t ann_ts[MAXN], ann_arr[MAXN]; uint32_t ann_hz[MAXN];
	uint16_t chall[MAXN][NSLOT]; uint8_t kind[MAXN][NSLOT];
	rec_t r[MAXN][NSLOT];
	uint8_t echo_c[MAXN][ECHO_MAX], echo_a[MAXN][ECHO_MAX];
	uint16_t echo_alen[MAXN];
	uint16_t sr_ratio_milli[MAXN]; int32_t ts_err_ppm[MAXN];
	/* judgements received: valid count per (judge, X); 0xFF = none */
	uint8_t jv[MAXN][MAXN];
	uint32_t judgements;
	uint8_t status[MAXN], median_x10[MAXN]; uint16_t b_milli[MAXN];
	/* own work */
	int sent_slot;                      /* last slot whose challenges were sent */
	uint8_t own_answered[NSLOT];
	uint16_t job[MAXN * NSLOT][2]; int jobs_head, jobs_tail;
	int judged, decided;
	uint32_t t_list_ms, t_judge_ms, t_backlog_ms, n_recomputed;
	uint32_t own_proc_max_us, own_proc_sum_us, own_answers;
	uint32_t bad_challenger, unjudged, admitted_msgs, admitted_agree;
	uint32_t attack, attack_param;
	uint32_t tx_fail, tx_retried, tx_ok; uint64_t tx_wait_max, tx_free_at;

	/* ---- rounds 1-5 (block P2) ---- */
	int na, ai[MAXN], my_a;                  /* admitted nodes (indices into id[]), sorted by id; my position */
	uint32_t round;                          /* current round 1..5 */
	uint64_t t_r1;                           /* start of round 1 */
	int p2_sent;                             /* last slot sent in this round (-1 none) */
	int x_sent;                              /* last transfer turn sent in this round (-1 none) */
	int p2_judged;                           /* last round whose JUDGEMENT was built */
	int jpend_len; int p2_prep;              /* JUDGEMENT built, waiting to be sent; last slot prepared */
	int p2_done;                             /* last round whose outcome was computed */
	uint8_t p2_own[NS2];                     /* own challenge of the slot answered */
	/* as judge, current round */
	struct {
		int x; uint8_t kind, have_e, have_a, recomputed, rlen, erlen, sent;
		uint32_t size; uint64_t seed, te_s, te_a, tc_s, tc_a;
		uint8_t res[40], exp[40];
		uint16_t alen; uint8_t araw[PROOF_MAX];     /* X's signed answer, kept as proof */
		uint16_t clen; uint8_t cpkt[128];           /* compute challenge, signed, sent after the ECHO answer (P2f-1) */
		uint16_t elen; uint8_t epkt[160]; uint8_t prep;   /* ECHO, signed in advance (P2f-1) */
	} jr[NS2];
	int p2_jobs[NS2]; int p2_jh, p2_jt;      /* recomputations of my own challenges */
	/* as receiver of a transfer, current round */
	struct {
		int from; uint8_t started, broken, got, n, end_ok, next, ecode;   /* ecode: what happened to its XFER_END (diagnostic) */
		uint8_t badpkt;                     /* packets whose per-packet checksum did not match (diagnostic) */
		uint64_t t_first, t_last; uint32_t bytes_after_first, bytes;
		sha256_ctx h;
	} xr[NTURN];
	/* outcome of the pending round: built from the JUDGEMENTs */
	uint8_t jrx[MAXN];                       /* JUDGEMENT received from judge j */
	uint8_t nj[MAXN], miss[MAXN], proven[MAXN], disproved[MAXN];
	uint32_t late_judgements, proofs_checked, p2_unjudged; uint64_t t_last_j;
	/* diagnostic of the P2 ECHO at the target (P2f-1 cause): per round and slot, in 10 us units:
	 * ECHO wait (arrival -> handler), ECHO total (arrival -> answer sent), compute challenge wait;
	 * and ECHO arrival minus my own slot start (0.1 ms, signed) */
	uint16_t d_ew[6][NS2], d_et[6][NS2], d_cw[6][NS2]; int16_t d_eo[6][NS2];
	/* GEM receive errors during the transfer turns of each round (P2 transfer diagnostic) */
	uint32_t x_res0, x_ovr0, x_res[6], x_ovr[6];
	/* proofs to check: every accusation of the round (at most one per judge and slot). Measured
	 * 2026-12-12: with room for 8 the later proofs were dropped and boards disagreed (the false
	 * accuser filled its own queue with its 19 accusations and never saw the proof against 28) */
	struct { int j, x; uint8_t kind; uint32_t size; uint64_t seed; uint16_t len; uint8_t raw[PROOF_MAX]; } pj[MAXN * NS2];
	int pj_done; uint32_t pj_overflow; uint64_t t_outcome;
	int p2_coll, pj_sorted; uint32_t pj_skipped, forced_outcomes, jobs_waited; uint64_t job_max, t_coll;   /* P2i */
	/* decision P2j: judges caught with a false accusation (a proof that did not hold) in this run;
	 * all their later accusations are ignored. Never reset inside the run. */
	uint8_t liar[MAXN]; uint32_t pj_liar_skipped;
	uint8_t xr_ecode_snap[NTURN], xr_bad_snap[NTURN];
	int npj;
	/* b, trust (spec 12.1), samples for the capability */
	float b_ch[MAXN], b_task[MAXN], trust[MAXN]; int streak[MAXN];
	uint8_t outcome[MAXN];
	float cpu_s[MAXN][MAXCPU]; uint8_t cpu_k[MAXN][MAXCPU]; int ncpu[MAXN];   /* cpu_us and kind (P2f-1) */
	float bw_s[MAXN][MAXBW]; int nbw[MAXN]; uint8_t bw_rounds[MAXN];   /* P5k-B: boot rounds with a transfer sample */
	float cap[MAXN], cpu_med[MAXN], bw_med[MAXN];
	float cpu_best[6], bw_best; uint8_t late[MAXN];
	/* P5j: banned sources, bans seen (requested ID, ID already bound to that source, round), boot bans */
	uint32_t ban_ip[4]; uint8_t ban_mac[4][6]; int nban;
	struct { uint16_t req, bound; uint32_t round; uint8_t by_ip, by_mac; } bev[4];
	uint8_t banned[MAXN]; uint32_t ban_drops, src_mismatch;     /* P5i: best medians of the boot (the reference), boards added late */
	/* block P3: exclusion (P3a), election (spec 9.4, P3c), clusters (spec 9.5, P3b), ROLE_ANNOUNCE (P3d) */
	uint8_t nbad[MAXN];                                              /* bad rounds in a row */
	uint16_t hbad[MAXN];                                             /* P6-20: bad-round history, bit 0 = last round */
	uint16_t hneg[MAXN];                                             /* P6-21: negative-outcome history of the work rounds, bit 0 = last */
	uint8_t el_have[MAXN]; uint16_t el_len[MAXN]; uint8_t el_pl[MAXN][EL_MAX];   /* ELECTION_LISTs (own included) */
	uint8_t ra_have[MAXN], ra_done[MAXN]; uint16_t ra_len[MAXN]; uint8_t ra_pl[MAXN][RA_MAX];
	uint8_t ra_coord_ok[MAXN];                                       /* cluster k: valid ROLE_ANNOUNCE of its coordinator */
	int el_state;                    /* 0 none, 1 collecting, 2 adopted, 3 no majority */
	int el_nactive, el_nlists, el_votes, el_other; uint32_t el_late, ra_ok, ra_bad, ra_late;
	uint8_t el_adopt[EL_MAX]; uint16_t el_adopt_len;
	uint32_t boot_last; uint8_t el_tries;                            /* P5k: last all-against-all round, elections repeated */
	int nco, coord[MAXN]; int8_t clu[MAXN];                          /* adopted: coordinators, cluster of each node (-1 none) */
	int my_role, my_cluster;
	uint64_t t_el_sent, t_el_done, t_ra_deadline; int p3_logged;
	uint32_t adm_round;              /* round written in my ADM_ANSWERs: 0 at boot, the current one at a join (P5f) */
} S;

static void op_reset(void);
static int nidx(uint16_t id) { int i; for (i = 0; i < S.n; i++) if (S.id[i] == id) return i; return -1; }

/* one copy to one node: decision 7g pacing at the board's own link speed
 * (frame + 66 B of headers, preamble and gap), retry while the Tx ring drains */
extern struct netif *node_netif;
#include "traced_net.h"
static void send_ip(uint32_t ipv, const uint8_t *pkt, int len)
{
	ip_addr_t ip;
	IP4_ADDR(ip_2_ip4(&ip), (ipv >> 24) & 0xFF, (ipv >> 16) & 0xFF, (ipv >> 8) & 0xFF, ipv & 0xFF);
	{
		uint64_t wire = (uint64_t)(len + 66) * 8u * S.cps / ((uint64_t)hw_eth_speed() * 1000000u);
		while (now() < S.tx_free_at) traced_rx_refill(node_netif);   /* keep the Rx ring fed while waiting */
		S.tx_free_at = now() + wire;
	}
	/* the Tx ring can be full; measured 2026-12-11: failures were silent.
	 * Retry while the ring drains (at most 50 ms), count what happens */
	{
		uint64_t t0 = now(), lim = S.cps / 20;
		int tries = 0;
		while (traced_peer_send(&ip, TRACED_PEER_PORT, pkt, (uint16_t)len) != 0) {
			tries++;
			if (now() - t0 > lim) { S.tx_fail++; tries = -tries - 1; break; }
		}
		if (tries >= 0) S.tx_ok++;
		if (tries) { S.tx_retried++; if (now() - t0 > S.tx_wait_max) S.tx_wait_max = now() - t0; }
	}
}

/* last_id: that node gets its copy after all the others (decision P1d: the
 * challenged board last, so every observer has the challenge before the answer
 * can exist); 0xFFFF = plain order */
static void send_all_last(const uint8_t *pkt, int len, int copies, uint16_t last_id)
{
	int c, k, i;
	int li = last_id == 0xFFFF ? -1 : nidx(last_id);
	for (c = 0; c < copies; c++)
		for (k = 0; k <= S.n; k++) {
			if (k < S.n) { i = k; if (i == li) continue; }
			else { if (li < 0) break; i = li; }
			if (S.id[i] == S.me) continue;
			send_ip(S.ip[i], pkt, len);
		}
}

static void send_all(const uint8_t *pkt, int len, int copies) { send_all_last(pkt, len, copies, 0xFFFF); }

static uint32_t declared_hz(void)
{
	return S.attack == ATTACK_CLAIM_STRONG ? 666666687u : hw_cpu_hz();
}

/* ---- start: ANNOUNCE to the protocol nodes of PARAMS ----------------- */
static void proto_start(uint64_t t_start)
{
	static uint8_t pl[16], out[TMSG_MAX];
	int i, len;
	memset(&S, 0, sizeof S);
	S.boot_last = P[PK_BOOT_ROUNDS]; tmsg_set_boot_last(S.boot_last);
	op_reset();                                    /* block P4 state of the previous run */
	ts_first = 0;
	S.me = keys_own_id(0);
	S.cps = hw_cps(); S.ms = (uint32_t)(S.cps / 1000);
	S.t0 = t_start;
	S.attack = (uint32_t)tparams_own_attack(&S.attack_param);
	S.sent_slot = -1;
	memset(S.jv, 0xFF, sizeof S.jv);
	/* provisional list = every protocol node of PARAMS (closed after announce_ms) */
	for (i = 0; i < tparams_n_nodes() && S.n < MAXN; i++) {
		const tp_node *nd = tparams_node(i);
		if (!(nd->flags & TP_FLAG_PROTOCOL)) continue;
		S.id[S.n] = nd->id; S.ip[S.n] = nd->ip; S.n++;
	}
	wr64(pl, now()); wr32(pl + 8, declared_hz());
	len = tmsg_build(out, 0, MT_ANNOUNCE, TMSG_DEST_ALL, 0, pl, 12);
	if (len > 0) send_all(out, len, (int)P[PK_CONTROL_COPIES]);
	if (S.attack == ATTACK_SECOND_ID && S.attack_param == 0 && keys_n_own() >= 2) {   /* test hook: second ID at the boot */
		len = tmsg_build(out, 1, MT_ANNOUNCE, TMSG_DEST_ALL, 0, pl, 12);
		if (len > 0) send_all(out, len, (int)P[PK_CONTROL_COPIES]);
	}
	S.phase = PH_ANNOUNCE;
}

/* ---- participant list, challengers and kinds (sec. 9.2, decision 7k) - */
static const uint8_t COMPUTE[4] = { WK_HASH, WK_SEQUENCE, WK_RANGE, WK_MATVEC };

static uint32_t task_size(uint8_t k)
{
	switch (k) {
	case WK_HASH: return P[PK_SIZE_HASH];
	case WK_SORT: return P[PK_SIZE_SORT];
	case WK_MATVEC: return P[PK_SIZE_MATVEC];
	case WK_RANGE: return P[PK_SIZE_RANGE];
	case WK_SEQUENCE: return P[PK_SIZE_SEQUENCE];
	case K_ECHO: return P[PK_ECHO_BYTES] > ECHO_MAX ? ECHO_MAX : P[PK_ECHO_BYTES];
	default: return 0;
	}
}

static void close_list(void)
{
	uint16_t id[MAXN]; uint32_t ip[MAXN]; uint8_t ann[MAXN]; uint64_t ats[MAXN], aarr[MAXN]; uint32_t ahz[MAXN];
	int i, j, m = 0;
	uint8_t buf[2 * MAXN], in[14], h[32];
	/* keep announced nodes + self, sorted by id (PARAMS order is by id already; sort anyway) */
	for (i = 0; i < S.n; i++)
		if (S.announced[i] || S.id[i] == S.me) {
			id[m] = S.id[i]; ip[m] = S.ip[i]; ann[m] = S.announced[i]; ats[m] = S.ann_ts[i]; aarr[m] = S.ann_arr[i]; ahz[m] = S.ann_hz[i]; m++;
		}
	for (i = 1; i < m; i++)
		for (j = i; j > 0 && id[j - 1] > id[j]; j--) {
			uint16_t t = id[j]; id[j] = id[j - 1]; id[j - 1] = t;
			{ uint32_t u = ip[j]; ip[j] = ip[j - 1]; ip[j - 1] = u; }
			{ uint8_t u = ann[j]; ann[j] = ann[j - 1]; ann[j - 1] = u; }
			{ uint64_t u = ats[j]; ats[j] = ats[j - 1]; ats[j - 1] = u; u = aarr[j]; aarr[j] = aarr[j - 1]; aarr[j - 1] = u; }
			{ uint32_t u = ahz[j]; ahz[j] = ahz[j - 1]; ahz[j - 1] = u; }
		}
	S.n = m;
	for (i = 0; i < m; i++) {
		S.id[i] = id[i]; S.ip[i] = ip[i]; S.announced[i] = ann[i]; S.ann_ts[i] = ats[i]; S.ann_arr[i] = aarr[i]; S.ann_hz[i] = ahz[i];
		wr16(buf + 2 * i, id[i]);
	}
	sha256(buf, 2u * m, S.list_hash);
	/* challengers of X: SHA-256(seed u64 | X u16 | i u32) mod n, i = 1, 2, ..., skipping X and repeats */
	for (i = 0; i < m; i++) {
		int got = 0, want = m - 1 < NSLOT ? m - 1 : NSLOT;
		uint32_t k;
		for (k = 1; got < want && k < 1000; k++) {
			uint16_t c; int dup = 0, q;
			wr64(in, tparams_seed()); wr16(in + 8, id[i]); wr32(in + 10, k);
			sha256(in, 14, h);
			c = id[rd32(h) % (uint32_t)m];
			if (c == id[i]) continue;
			for (q = 0; q < got; q++) if (S.chall[i][q] == c) dup = 1;
			if (dup) continue;
			S.chall[i][got++] = c;
		}
		/* kinds: the 7 kinds + 3 more compute kinds, rotated by X (decision 7k) */
		{
			uint8_t K[NSLOT] = { WK_HASH, WK_SEQUENCE, WK_RANGE, WK_MATVEC, K_ECHO, K_TIMESTAMP, K_SELFREPORT,
			                     COMPUTE[id[i] % 4], COMPUTE[(id[i] + 1) % 4], COMPUTE[(id[i] + 2) % 4] };
			int s;
			for (s = 0; s < NSLOT; s++) S.kind[i][s] = K[(s + id[i]) % NSLOT];
		}
	}
	S.t_adm = S.t0 + (uint64_t)P[PK_ANNOUNCE_MS] * S.ms;
	S.t_list_ms = (uint32_t)((now() - S.t0) / S.ms);
	S.phase = PH_ADMISSION;
}

/* ---- challenges I send (decision 7j seed) ---------------------------- */
static void echo_fill(uint8_t *b, uint32_t len, uint64_t seed)
{
	splitmix64 g; uint32_t i;
	sm64_seed(&g, seed);
	for (i = 0; i < len; i++) b[i] = (uint8_t)sm64_next(&g);
}

static void send_challenges(int s)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	int x;
	for (x = 0; x < S.n; x++) {
		uint8_t in[12], h[32], sd[24];
		uint64_t seed; uint32_t size; uint8_t k; uint8_t *p = pl; int len;
		if (S.chall[x][s] != S.me) continue;
		k = S.kind[x][s]; size = task_size(k);
		wr32(in, (uint32_t)(x * NSLOT + s)); wr64(in + 4, now());
		keys_prf(0, in, sizeof in, h);
		wr64(sd, tparams_seed()); wr32(sd + 8, 0); wr16(sd + 12, S.me); wr16(sd + 14, S.id[x]); wr64(sd + 16, rd64(h));
		sha256(sd, sizeof sd, h);
		seed = rd64(h);
		p = wr16(p, S.id[x]); *p++ = (uint8_t)s; *p++ = k; p = wr32(p, size); p = wr64(p, seed);
		if (k == K_ECHO) { echo_fill(p, size, seed); p += size; }
		len = tmsg_build(out, 0, MT_ADM_CHALLENGE, TMSG_DEST_ALL, 0, pl, (uint16_t)(p - pl));
		if (len > 0) send_all_last(out, len, 1, S.id[x]);   /* decision P1d */
		/* my own record of it: arrival = sending time */
		{
			rec_t *r = &S.r[x][s];
			r->have_c = 1; r->from = S.me; r->kind = k; r->size = size; r->seed = seed; r->t_c = now();
			if (k == K_ECHO) echo_fill(S.echo_c[x], size, seed);
			if (k < K_ECHO && S.jobs_tail < MAXN * NSLOT) { S.job[S.jobs_tail][0] = (uint16_t)x; S.job[S.jobs_tail][1] = (uint16_t)s; S.jobs_tail++; }
		}
	}
}

/* ---- my own challenge: answer at once (decision P1a rule 2) ---------- */
static uint8_t res_buf[64];

static void answer_own(int s, uint8_t k, uint32_t size, uint64_t seed, const uint8_t *echo, uint64_t t_arr)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	uint8_t *p = pl + 4; int dlen = 0, len; uint32_t us;
	if (k < K_ECHO) {
		if (wk_generate(k, size, seed) == 0 && (dlen = wk_compute(k, size, res_buf)) > 0) memcpy(p, res_buf, dlen);
		else dlen = 0;
		if (S.attack == ATTACK_BAD_ADM_ANSWERS && dlen) p[0] ^= 0xFF;
	} else if (k == K_ECHO) {
		memcpy(p, echo, size); dlen = (int)size;
		if (S.attack == ATTACK_BAD_ADM_ANSWERS) p[0] ^= 0xFF;
	} else if (k == K_TIMESTAMP) {
		uint64_t v = now();
		if (!ts_first) ts_first = v;
		wr64(p, v); dlen = 8;
	} else if (k == K_SELFREPORT) {
		wr32(p, declared_hz()); wr16(p + 4, (uint16_t)hw_eth_speed()); dlen = 6;
	}
	pl[0] = (uint8_t)s; pl[1] = k; wr16(pl + 2, (uint16_t)dlen);
	len = tmsg_build(out, 0, MT_ADM_ANSWER, TMSG_DEST_ALL, S.adm_round, pl, (uint16_t)(4 + dlen));
	if (len > 0) send_all(out, len, 1);
	us = (uint32_t)((now() - t_arr) * 1000000ull / S.cps);
	if (us > S.own_proc_max_us) S.own_proc_max_us = us;
	S.own_proc_sum_us += us; S.own_answers++;
	S.own_answered[s] = 1;
}

/* ---- processing of one received message ------------------------------ */
static void p2_on_challenge(const tmsg *m, uint64_t t);
static void p2_on_answer(const tmsg *m, uint64_t t);
static void p2_on_xfer_end(const tmsg *m);
static void p2_apply_judgement(int j, const uint8_t *p, uint16_t len, uint32_t r);
static void p2_init(void);
static void p3_begin(void);
static void p3_on_msg(const tmsg *m, uint64_t t);
static void op_on_work(const tmsg *m, uint64_t t);
static void op_on_result(const tmsg *m, uint64_t t);
static void op_on_hb(const tmsg *m, uint64_t t);
static void op_on_check(const tmsg *m, uint64_t t);
static void op_on_check_reply(const tmsg *m, uint64_t t);
static void op_on_peer_hb(const tmsg *m, uint64_t t);
static void op_on_peer_challenge(const tmsg *m, uint64_t t);
static void op_on_peer_answer(const tmsg *m, uint64_t t);
static void op_on_sync(const tmsg *m, uint64_t t);
static void op_on_change(const tmsg *m, uint64_t t);
static void op_on_audit(const tmsg *m, uint64_t t);
static void jn_start(uint64_t t);
static void jn_on_req(const tmsg *m, uint64_t t);
static void jn_on_challenge(const tmsg *m, uint64_t t);
static void jn_on_answer(const tmsg *m, uint64_t t);
static void jn_on_admitted(const tmsg *m, uint64_t t);
static void jn_poll(uint64_t t);
static void jn_add(uint16_t id);
static int op_running(void);
static void jn_xfer_rx(const uint8_t *rx, uint16_t n, uint64_t t);
static int p2_poll(uint64_t t);
static int p2_job(void);
/* P5j, spec 4.1 and 14.5, decision 3: one ID per source (IP + MAC). The source of each ID is the
 * one PARAMS gives (10.0.0.<id>, ..:<id>), the same table on every board. A signed message of
 * ID A from the IP or the MAC of another ID B = the source of B asks a second ID: the source
 * is banned (all its messages dropped) and both IDs are deactivated, by every board that saw it. */
static void src_ban_ids(uint16_t a, uint16_t b);
static int src_check(const tmsg *m)
{
	int i, k; static const uint8_t z[6] = { 0 };
	if (m->sender == TMSG_PC_ID) return 0;
	for (k = 0; k < S.nban; k++)
		if (S.ban_ip[k] == cur_ip || memcmp(S.ban_mac[k], cur_mac, 6) == 0) { S.ban_drops++; return 1; }
	for (i = 0; i < tparams_n_nodes(); i++) {
		const tp_node *nd = tparams_node(i);
		int bip = nd->ip == cur_ip, bmac = memcmp(nd->mac, cur_mac, 6) == 0 && memcmp(cur_mac, z, 6) != 0;
		if (nd->id == m->sender) { if (!bip || !bmac) S.src_mismatch++; continue; }
		if (!bip && !bmac) continue;
		if (S.nban < 4) {
			S.ban_ip[S.nban] = cur_ip; memcpy(S.ban_mac[S.nban], cur_mac, 6);
			S.bev[S.nban].req = m->sender; S.bev[S.nban].bound = nd->id; S.bev[S.nban].round = S.round;
			S.bev[S.nban].by_ip = (uint8_t)bip; S.bev[S.nban].by_mac = (uint8_t)bmac; S.nban++;
		}
		src_ban_ids(m->sender, nd->id);
		return 1;
	}
	return 0;
}

static void p6_col_on_msg(const tmsg *m, uint64_t t);   /* P6-14, below */
static void on_msg(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload;
	int x;
	if (src_check(m)) return;
	if (m->round > 0) {                                   /* rounds 1-5 (block P2) */
		if (m->type == MT_ROLE_ANNOUNCE && m->length && m->payload[0] == 2) {                   /* block P4-3: change */
			if (S.phase == PH_CLUSTER && S.p3_logged) op_on_change(m, t);
			return;
		}
		if (m->type == MT_ELECTION_LIST || m->type == MT_ROLE_ANNOUNCE) { p3_on_msg(m, t); return; }   /* block P3 */
		if (S.phase == PH_CLUSTER && S.p3_logged && m->round > S.boot_last) {                /* block P4 */
			if (m->type == MT_JOIN_REQ) { if (op_running()) jn_add(m->sender); if (S.my_role == ROLE_COORD) jn_on_req(m, t); return; }      /* P5f */
			if (m->type == MT_ADM_CHALLENGE) { if (op_running() && m->length >= 2) jn_add(rd16(m->payload)); jn_on_challenge(m, t); return; }
			if (m->type == MT_ADM_ANSWER) { if (S.my_role == ROLE_COORD) jn_on_answer(m, t); return; }
			if (m->type == MT_ADMITTED) { if (op_running() && m->length >= 3) jn_add(rd16(m->payload + 1)); jn_on_admitted(m, t); return; }
			if (m->type == MT_WORK) op_on_work(m, t);
			else if (m->type == MT_RESULT && S.my_role == ROLE_COORD) op_on_result(m, t);
			else if (m->type == MT_HB) op_on_hb(m, t);
			else if (m->type == MT_CHECK && S.my_role == ROLE_WORKER) op_on_check(m, t);
			else if (m->type == MT_CHECK_REPLY && S.my_role == ROLE_COORD) op_on_check_reply(m, t);
			else if (m->type == MT_PEER_HB && S.my_role == ROLE_COORD) op_on_peer_hb(m, t);
			else if (m->type == MT_PEER_CHALLENGE && S.my_role == ROLE_COORD) op_on_peer_challenge(m, t);
			else if (m->type == MT_PEER_ANSWER && S.my_role == ROLE_COORD) op_on_peer_answer(m, t);
			else if (m->type == MT_SYNC) op_on_sync(m, t);        /* any role: a promoted worker gets the SYNCs of its last round as worker */
			else if (m->type == MT_AUDIT && S.my_role == ROLE_COORD) op_on_audit(m, t);   /* P6-23 */
			else if (m->type == MT_TEST && S.attack == ATTACK_COLLUSION) p6_col_on_msg(m, t);   /* P6-14: secret channel */
			return;
		}
		if (S.phase != PH_BOOT) return;
		switch (m->type) {
		case MT_ADM_CHALLENGE: p2_on_challenge(m, t); return;
		case MT_ADM_ANSWER: p2_on_answer(m, t); return;
		case MT_JUDGEMENT: p2_apply_judgement(nidx(m->sender), m->payload, m->length, m->round); return;
		case MT_XFER_END: p2_on_xfer_end(m); return;
		default: break;
		}
	}
	if (m->type == MT_JOIN_REQ) {
		if (S.phase == PH_CLUSTER && S.p3_logged && op_running()) jn_add(m->sender);
		if (S.phase == PH_CLUSTER && S.p3_logged && S.my_role == ROLE_COORD) jn_on_req(m, t);
		return;
	}
	switch (m->type) {
	case MT_PARAMS: {
		uint32_t old = tparams_run_id();
		tparams_on_msg(m);
		if (tparams_run_id() != old) {                       /* a new run */
			int id, i, in;
			S.phase = PH_IDLE;
			for (id = 1; id <= TMSG_MAX_ID; id++) {            /* P6: IDs not in the table (second IDs) start clean */
				for (in = 0, i = 0; i < tparams_n_nodes() && !in; i++) in = tparams_node(i)->id == id;
				if (!in) tmsg_forget((uint16_t)id);
			}
		}
		break;
	}
	case MT_START:
		tparams_on_msg(m);
		if (tparams_started() && S.phase == PH_IDLE && m->length >= 1 && m->payload[0] == 1) jn_start(t);   /* P5f: join */
		else if (tparams_started() && S.phase == PH_IDLE && !(tparams_own_flags() & TP_FLAG_LATE))
			proto_start(t);
		break;
	case MT_ANNOUNCE:
		if (S.phase != PH_ANNOUNCE || m->length < 12 || (x = nidx(m->sender)) < 0) break;
		S.announced[x] = 1; S.ann_ts[x] = rd64(p); S.ann_hz[x] = rd32(p + 8); S.ann_arr[x] = t;
		break;
	case MT_ADM_CHALLENGE: {
		int s; rec_t *r; uint8_t k; uint32_t size; uint64_t seed;
		if (S.phase != PH_ADMISSION || m->length < 16 || (x = nidx(rd16(p))) < 0) break;
		s = p[2]; k = p[3]; size = rd32(p + 4); seed = rd64(p + 8);
		if (s >= NSLOT || S.chall[x][s] != m->sender || k != S.kind[x][s] || size != task_size(k)) { S.bad_challenger++; break; }
		if (k == K_ECHO && m->length != 16 + size) { S.bad_challenger++; break; }
		r = &S.r[x][s];
		if (r->have_c) break;
		r->have_c = 1; r->from = m->sender; r->kind = k; r->size = size; r->seed = seed; r->t_c = t;
		if (k == K_ECHO) memcpy(S.echo_c[x], p + 16, size);
		if (S.id[x] == S.me) answer_own(s, k, size, seed, p + 16, t);
		else if (k < K_ECHO && S.jobs_tail < MAXN * NSLOT) { S.job[S.jobs_tail][0] = (uint16_t)x; S.job[S.jobs_tail][1] = (uint16_t)s; S.jobs_tail++; }
		break;
	}
	case MT_ADM_ANSWER: {
		int s; rec_t *r; uint16_t dl;
		if (S.phase != PH_ADMISSION || m->length < 4 || (x = nidx(m->sender)) < 0 || S.id[x] == S.me) break;
		s = p[0]; dl = rd16(p + 2);
		if (s >= NSLOT || p[1] != S.kind[x][s] || m->length != 4u + dl) break;
		r = &S.r[x][s];
		if (r->have_a) break;
		r->have_a = 1; r->t_a = t;
		if (p[1] < K_ECHO) { r->rlen = dl > sizeof r->res ? sizeof r->res : (uint8_t)dl; memcpy(r->res, p + 4, r->rlen); }
		else if (p[1] == K_ECHO) { S.echo_alen[x] = dl > ECHO_MAX ? ECHO_MAX : dl; memcpy(S.echo_a[x], p + 4, S.echo_alen[x]); }
		else if (p[1] == K_TIMESTAMP && dl >= 8) r->ts = rd64(p + 4);
		else if (p[1] == K_SELFREPORT && dl >= 6) r->sr_hz = rd32(p + 4);
		break;
	}
	case MT_JUDGEMENT: {
		int j = nidx(m->sender), k, cnt;
		if (j < 0 || m->length < 1) break;
		cnt = p[0];
		if (m->length < 1 + cnt * 26) break;
		if (S.jv[j][j] == 0xFE) break;          /* already have this judge (marker on the diagonal) */
		for (k = 0; k < cnt; k++) {
			const uint8_t *e = p + 1 + k * 26;
			int xx = nidx(rd16(e)); uint16_t v = rd16(e + 4); int c = 0;
			if (xx < 0) continue;
			while (v) { c += v & 1; v >>= 1; }
			S.jv[j][xx] = (uint8_t)c;
		}
		S.jv[j][j] = 0xFE;
		S.judgements++;
		break;
	}
	case MT_ADMITTED: {
		int k, cnt = m->length ? p[0] : 0, agree = 1;
		if (m->length < 1 + cnt * 4 || !S.decided) { S.admitted_msgs++; break; }
		for (k = 0; k < cnt; k++) {
			int xx = nidx(rd16(p + 1 + 4 * k));
			if (xx >= 0 && (p[3 + 4 * k] ? 1 : 2) != S.status[xx]) agree = 0;
		}
		S.admitted_msgs++; S.admitted_agree += agree;
		break;
	}
	default:
		break;
	}
}

/* ---- judging (decision P1b) ------------------------------------------ */
static uint32_t ref_us(uint8_t k)
{
	switch (k) {
	case WK_HASH: return P[PK_REF_US_HASH];
	case WK_SEQUENCE: return P[PK_REF_US_SEQUENCE];
	case WK_RANGE: return P[PK_REF_US_RANGE];
	case WK_MATVEC: return P[PK_REF_US_MATVEC];
	default: return 0;
	}
}

static void judge_one(int x)
{
	int s;
	uint64_t to = (uint64_t)P[PK_TIMEOUT_MS] * S.ms;
	{
		float ratios[NSLOT]; int nr = 0;
		if (S.id[x] == S.me) return;
		for (s = 0; s < NSLOT; s++) {
			rec_t *r = &S.r[x][s];
			r->time01 = 0xFFFF; r->valid = 0;
			/* diagnostic codes in the LOG: FFFF none, FFFD challenge but no answer,
			 * FFFC answer but no challenge, FFFB answer before challenge */
			if (!r->have_c && !r->have_a) continue;
			if (!r->have_a) { r->time01 = 0xFFFD; continue; }
			if (!r->have_c) { r->time01 = 0xFFFC; continue; }
			if (r->t_a < r->t_c) { r->time01 = 0xFFFB; continue; }
			{ uint64_t t01 = (r->t_a - r->t_c) * 10000ull / S.cps; r->time01 = t01 > 0xFFFE ? 0xFFFE : (uint16_t)t01; }
			if (r->t_a - r->t_c > to) continue;
			if (r->kind < K_ECHO) {
				if (!r->recomputed) { S.unjudged++; continue; }
				r->valid = r->rlen == r->erlen && memcmp(r->res, r->exp, r->rlen) == 0;
				if (r->valid && ref_us(r->kind)) {
					/* for SELF-REPORT: measured / expected at the declared clock */
					uint32_t hz = S.ann_hz[x] ? S.ann_hz[x] : 1;
					float expd = (float)ref_us(r->kind) * (float)P[PK_SELFREPORT_REF_HZ] / (float)hz;
					ratios[nr++] = (float)r->time01 * 100.0f / expd;
				}
			} else if (r->kind == K_ECHO) {
				r->valid = S.echo_alen[x] == r->size && memcmp(S.echo_a[x], S.echo_c[x], r->size) == 0;
			}
		}
		/* TIMESTAMP and SELF-REPORT need the other answers */
		for (s = 0; s < NSLOT; s++) {
			rec_t *r = &S.r[x][s];
			if (r->time01 >= 0xFFFB || r->t_a - r->t_c > to) continue;
			if (r->kind == K_TIMESTAMP) {
				float sx, so, err;
				if (!S.announced[x] || r->ts <= S.ann_ts[x] || r->t_a <= S.ann_arr[x] || !S.ann_hz[x]) continue;
				sx = (float)(r->ts - S.ann_ts[x]) / ((float)S.ann_hz[x] / 2.0f);
				so = (float)(r->t_a - S.ann_arr[x]) / (float)S.cps;
				err = sx / so - 1.0f;
				S.ts_err_ppm[x] = (int32_t)(err * 1e6f);
				r->valid = (err < 0 ? -err : err) * 1000.0f <= (float)P[PK_TS_RATE_TOLERANCE];
			} else if (r->kind == K_SELFREPORT) {
				float med; int i, j;
				if (r->sr_hz != S.ann_hz[x] || nr == 0) continue;
				for (i = 1; i < nr; i++) for (j = i; j > 0 && ratios[j - 1] > ratios[j]; j--) { float t = ratios[j]; ratios[j] = ratios[j - 1]; ratios[j - 1] = t; }
				med = nr % 2 ? ratios[nr / 2] : (ratios[nr / 2 - 1] + ratios[nr / 2]) / 2.0f;
				S.sr_ratio_milli[x] = med * 1000.0f > 65535.0f ? 65535 : (uint16_t)(med * 1000.0f);
				r->valid = med * 1000.0f <= 1000.0f + (float)P[PK_SELFREPORT_TOLERANCE];
			}
		}
	}
}

static void judge_all(void)
{
	int x;
	for (x = 0; x < S.n; x++) judge_one(x);
}

static void send_judgement(void)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	uint8_t *p = pl + 1; int x, s, cnt = 0, len;
	judge_all();
	for (x = 0; x < S.n; x++) {
		uint16_t obs = 0, val = 0;
		if (S.id[x] == S.me) continue;
		for (s = 0; s < NSLOT; s++) {
			if (S.r[x][s].have_c && S.r[x][s].have_a) obs |= 1u << s;
			if (S.r[x][s].valid) val |= 1u << s;
		}
		p = wr16(p, S.id[x]); p = wr16(p, obs); p = wr16(p, val);
		for (s = 0; s < NSLOT; s++) p = wr16(p, S.r[x][s].time01);
		{ int c = 0; uint16_t v = val; while (v) { c += v & 1; v >>= 1; } S.jv[nidx(S.me)][x] = (uint8_t)c; }
		cnt++;
	}
	pl[0] = (uint8_t)cnt;
	len = tmsg_build(out, 0, MT_JUDGEMENT, TMSG_DEST_ALL, 0, pl, (uint16_t)(p - pl));
	if (len > 0) send_all(out, len, (int)P[PK_CONTROL_COPIES]);
	S.jv[nidx(S.me)][nidx(S.me)] = 0xFE;
	S.judged = 1;
	S.t_judge_ms = (uint32_t)((now() - S.t0) / S.ms);
}

static void decide_and_log(void)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX], ext[TMSG_MAX_PAYLOAD];
	uint8_t *p = pl + 1, *e; int x, j, len;
	for (x = 0; x < S.n; x++) {
		uint8_t v[MAXN]; int nv = 0, i, k;
		for (j = 0; j < S.n; j++) if (j != x && S.jv[j][x] <= NSLOT) v[nv++] = S.jv[j][x];
		for (i = 1; i < nv; i++) for (k = i; k > 0 && v[k - 1] > v[k]; k--) { uint8_t t = v[k]; v[k] = v[k - 1]; v[k - 1] = t; }
		if (nv == 0) { S.median_x10[x] = 0; S.status[x] = 2; continue; }
		S.median_x10[x] = (uint8_t)(nv % 2 ? v[nv / 2] * 10 : (v[nv / 2 - 1] + v[nv / 2]) * 5);
		S.status[x] = S.median_x10[x] >= P[PK_ADM_PASS_VALID] * 10 ? 1 : 2;
		if (S.banned[x]) S.status[x] = 3;                                        /* P5j: its source asked a second ID */
		S.b_milli[x] = (uint16_t)(S.median_x10[x] * 10);
		p = wr16(p, S.id[x]); *p++ = S.status[x] == 1; *p++ = S.median_x10[x];
	}
	pl[0] = (uint8_t)S.n;
	len = tmsg_build(out, 0, MT_ADMITTED, TMSG_DEST_ALL, 0, pl, (uint16_t)(p - pl));
	if (len > 0) send_all(out, len, (int)P[PK_CONTROL_COPIES]);
	S.decided = 1;
	/* LOG line of round 0 (decision 8l + P1c) */
	e = ext;
	*e++ = (uint8_t)S.n;
	for (x = 0; x < S.n; x++) {
		int me = nidx(S.me);
		e = wr16(e, S.id[x]); *e++ = S.status[x]; *e++ = S.median_x10[x];
		*e++ = S.id[x] == S.me ? 0xFF : S.jv[me][x];
		e = wr16(e, S.b_milli[x]); e = wr16(e, S.sr_ratio_milli[x]); e = wr32(e, (uint32_t)S.ts_err_ppm[x]);
	}
	memcpy(e, S.list_hash, 8); e += 8;
	e = wr32(e, S.t_list_ms); e = wr32(e, S.t_judge_ms); e = wr32(e, S.t_backlog_ms);
	e = wr16(e, (uint16_t)S.n_recomputed); e = wr32(e, S.own_proc_max_us); e = wr32(e, S.own_proc_sum_us);
	*e++ = (uint8_t)S.own_answers; e = wr16(e, (uint16_t)S.bad_challenger); e = wr16(e, (uint16_t)rq_drops);
	e = wr16(e, (uint16_t)S.unjudged); *e++ = (uint8_t)S.judgements; *e++ = (uint8_t)S.attack;
	for (x = 0; x < S.n; x++) { int s; for (s = 0; s < NSLOT; s++) e = wr16(e, S.r[x][s].time01); }
	e = wr32(e, S.tx_retried); e = wr32(e, S.tx_fail); e = wr32(e, (uint32_t)(S.tx_wait_max * 1000000ull / S.cps));   /* send retries, failures, max wait us */
	e = wr32(e, S.tx_ok);   /* frames handed to the driver with ERR_OK */
	{ extern volatile uint32_t traced_tx_errs[3]; int q; for (q = 0; q < 3; q++) e = wr32(e, traced_tx_errs[q]); }   /* driver Tx errors since boot (patch 7) */
	tparams_log_send_ext(0, 0, ext, (uint16_t)(e - ext));
	S.phase = PH_DONE;
	p2_init();                                            /* rounds 1-5 follow (block P2) */
}

/* ===================================================================== */
/* ---- rounds 1-5 (block P2) ------------------------------------------- */
static uint64_t t_round(uint32_t r) { return S.t_r1 + (uint64_t)(r - 1) * P[PK_ROUND_MS] * S.ms; }
static uint64_t t_slot(uint32_t r, int s) { return t_round(r) + (uint64_t)s * P[PK_SLOT_MS] * S.ms; }
static uint64_t t_turn(uint32_t r, int k) { return t_slot(r, NS2) + (uint64_t)k * P[PK_XFER_TURN_MS] * S.ms; }
static int a_at(int off) { int n = S.na; return S.ai[((S.my_a + off) % n + n) % n]; }   /* index into id[] */
static int xfer_off(uint32_t r, int k) { return (int)(((r - 1) * NTURN + (uint32_t)k) % (uint32_t)(S.na - 1)) + 1; }
/* decision P2h: part of turn k in which I send. The sends of a turn form rings
 * (position p -> p + off); along each ring consecutive boards get different parts, so a
 * board never sends while it receives: parts 0,1,0,1,... and, for a ring of odd length,
 * part 2 for its last board. Every board computes the same parts from the agreed list. */
static int xfer_part(uint32_t r, int k)
{
	int n = S.na, off = xfer_off(r, k), g = n, a = off, b, len, c, i, p = S.my_a;
	while (a) { b = g % a; g = a; a = b; }          /* g = gcd(n, off): number of rings */
	len = n / g; c = p % g;
	for (i = 0; i < len; i++) if ((c + i * off) % n == p) break;
	if ((len & 1) && i == len - 1) return 2;
	return i & 1;
}

static float medianf(float *v, int n)
{
	int i, j;
	if (n <= 0) return 0.0f;
	for (i = 1; i < n; i++) for (j = i; j > 0 && v[j - 1] > v[j]; j--) { float t = v[j]; v[j] = v[j - 1]; v[j - 1] = t; }
	return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2.0f;
}

static void p2_prepare_slot(int s);
static void p2_begin_round(uint32_t r)
{
	S.round = r;
	tmsg_set_round(1, r, P[PK_MAX_ROUND_JUMP], P[PK_MAX_ROUND_BEHIND]);
	memset(S.jr, 0, sizeof S.jr); memset(S.xr, 0, sizeof S.xr); memset(S.p2_own, 0, sizeof S.p2_own);
	S.p2_sent = -1; S.x_sent = -1; S.p2_jh = S.p2_jt = 0; S.p2_prep = -1;
	p2_prepare_slot(0);
}

static void p2_init(void)
{
	int x;
	S.na = 0; S.my_a = -1;
	for (x = 0; x < S.n; x++) if (S.status[x] == 1) { if (S.id[x] == S.me) S.my_a = S.na; S.ai[S.na++] = x; }
	S.t_r1 = S.t_adm + (uint64_t)P[PK_ADMISSION_MS] * S.ms;
	S.p2_judged = 0; S.p2_done = 0;
	for (x = 0; x < S.n; x++) {
		S.b_ch[x] = S.b_task[x] = S.b_milli[x] / 1000.0f;           /* valid/10 of the admission */
		S.trust[x] = P[PK_TRUST_INIT] / 1000.0f; S.streak[x] = 0;
	}
	if (S.my_a < 0 || S.na < 2) { S.phase = PH_BOOT_DONE; return; }   /* not admitted: does not take part */
	S.phase = PH_BOOT;
	S.round = 0;
}

/* slot s: ECHO then a compute challenge to my target of this slot (decision P2b) */
/* slot s, prepared in advance (both messages signed before the slot: decision P2f-1,
 * measured: signing at the slot start delayed the ECHO of the board challenging me) */
static void p2_prepare_slot(int s)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD];
	int x, len; uint8_t in[16], h[32], sd[32], *p;
	uint64_t seed; uint8_t k; uint32_t size;
	if (s >= NS2 || s + 1 > S.na - 1 || S.jr[s].prep) return;   /* fewer nodes than slots */
	x = a_at(s + 1);
	wr32(in, S.round); wr16(in + 4, S.id[x]); wr16(in + 6, (uint16_t)s); wr64(in + 8, now());
	keys_prf(0, in, sizeof in, h);                 /* random part only the judge knows (7j) */
	wr64(sd, tparams_seed()); wr32(sd + 8, S.round); wr16(sd + 12, S.me); wr16(sd + 14, S.id[x]); memcpy(sd + 16, h, 16);
	sha256(sd, sizeof sd, h);
	seed = rd64(h); k = (uint8_t)(1 + h[8] % 5);   /* kind hidden until it arrives: one of the five (spec 9.3) */
	size = task_size(k);
	S.jr[s].x = x; S.jr[s].kind = k; S.jr[s].size = size; S.jr[s].seed = seed;
	p = pl; p = wr16(p, S.id[x]); *p++ = (uint8_t)s; *p++ = K_ECHO; p = wr32(p, P[PK_P2_ECHO_BYTES]); p = wr64(p, seed ^ 0x45u);
	echo_fill(p, P[PK_P2_ECHO_BYTES], seed ^ 0x45u); p += P[PK_P2_ECHO_BYTES];
	len = tmsg_build(S.jr[s].epkt, 0, MT_ADM_CHALLENGE, S.id[x], S.round, pl, (uint16_t)(p - pl));
	S.jr[s].elen = len > 0 && len <= (int)sizeof S.jr[s].epkt ? (uint16_t)len : 0;
	p = pl; p = wr16(p, S.id[x]); *p++ = (uint8_t)s; *p++ = k; p = wr32(p, size); p = wr64(p, seed);
	len = tmsg_build(S.jr[s].cpkt, 0, MT_ADM_CHALLENGE, S.id[x], S.round, pl, (uint16_t)(p - pl));
	S.jr[s].clen = len > 0 && len <= (int)sizeof S.jr[s].cpkt ? (uint16_t)len : 0;
	S.jr[s].prep = 1; S.p2_prep = s;
}

/* slot s starts: the ECHO goes out; the compute challenge follows its answer */
static void p2_send_slot(int s)
{
	if (s + 1 > S.na - 1) return;
	if (!S.jr[s].prep) p2_prepare_slot(s);         /* not prepared in time: sign now */
	if (!S.jr[s].elen) return;
	S.jr[s].sent = 1;
	send_ip(S.ip[S.jr[s].x], S.jr[s].epkt, S.jr[s].elen); S.jr[s].te_s = now();
	if (S.p2_jt < NS2) S.p2_jobs[S.p2_jt++] = s;   /* I recompute it to judge the answer */
}

static void p2_send_challenge(int s)
{
	if (!S.jr[s].clen || S.jr[s].tc_s) return;
	send_ip(S.ip[S.jr[s].x], S.jr[s].cpkt, S.jr[s].clen);
	S.jr[s].tc_s = now();
}

/* decision P2f-1: the answer to my ECHO releases my compute challenge as soon as it
 * arrives, on a header peek, before its signature is checked (a check costs 3-11 ms and,
 * measured, while every board waits for its own challenge first, nobody checked the
 * ECHO answers: all challenges went out only after the 100 ms fallback). The ECHO
 * answer is used for the network time only after its signature check, and only if it
 * arrived before the challenge left: a forged early answer can only make a sample be
 * discarded (as in P2g). */
static void p2_peek_echo(const uint8_t *d, uint16_t n, uint64_t t)
{
	const uint8_t *p = d + TMSG_HDR; int s;
	(void)t;
	if (S.phase != PH_BOOT || n < TMSG_HDR + 16 || d[0] != 'T' || d[1] != '+' || d[3] != MT_ADM_ANSWER) return;
	if (rd32(d + 6) != tparams_run_id() || rd16(d + 12) != S.me || rd32(d + 14) != S.round || p[1] != K_ECHO) return;
	s = p[0];
	if (s >= NS2 || !S.jr[s].sent || S.jr[s].tc_s || rd16(d + 10) != S.id[S.jr[s].x] || rd64(p + 4) != (S.jr[s].seed ^ 0x45u)) return;
	p2_send_challenge(s);
}

/* a challenge of rounds 1-5 for me: answer at once (P1a rule 2 kept) */
static void p2_on_challenge(const tmsg *m, uint64_t t)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	const uint8_t *p = m->payload;
	int s, j, dlen = 0, len; uint8_t k; uint32_t size, us; uint64_t seed; uint8_t *q;
	if (m->length < 16 || rd16(p) != S.me || m->round < S.round || m->round > S.round + 1) return;
	s = p[2]; k = p[3]; size = rd32(p + 4); seed = rd64(p + 8);
	if (s >= NS2 || (j = nidx(m->sender)) < 0 || S.status[j] != 1) { S.bad_challenger++; return; }
	if (S.attack == ATTACK_SILENT) { if (k != K_ECHO) S.p2_own[s] = 1; return; }
	if (m->round <= 5) {
		uint64_t w = (now() - t) * 100000ull / S.cps;
		int64_t o = ((int64_t)t - (int64_t)t_slot(m->round, s)) * 10000 / (int64_t)S.cps;
		if (w > 65535) w = 65535;
		if (o > 32767) o = 32767;
		if (o < -32768) o = -32768;
		if (k == K_ECHO) { S.d_ew[m->round][s] = (uint16_t)w; S.d_eo[m->round][s] = (int16_t)o; }
		else S.d_cw[m->round][s] = (uint16_t)w;
	}
	q = pl + 16;
	if (k == K_ECHO) {
		if (size > ECHO_MAX || m->length != 16 + size) { S.bad_challenger++; return; }
		memcpy(q, p + 16, size); dlen = (int)size;
	} else if (k >= WK_HASH && k <= WK_SEQUENCE && size == task_size(k)) {
		if (wk_generate(k, size, seed) == 0 && (dlen = wk_compute(k, size, res_buf)) > 0) memcpy(q, res_buf, dlen);
		else dlen = 0;
		if ((S.attack == ATTACK_BAD_ADM_ANSWERS || S.attack == ATTACK_BAD_P2_ANSWERS) && dlen) q[0] ^= 0xFF;
	} else { S.bad_challenger++; return; }
	pl[0] = (uint8_t)s; pl[1] = k; wr16(pl + 2, (uint16_t)dlen); wr64(pl + 4, seed); wr32(pl + 12, size);
	len = tmsg_build(out, 0, MT_ADM_ANSWER, m->sender, m->round, pl, (uint16_t)(16 + dlen));
	if (len > 0) send_ip(S.ip[j], out, len);
	if (k == K_ECHO && m->round <= 5) {
		uint64_t w = (now() - t) * 100000ull / S.cps;
		S.d_et[m->round][s] = (uint16_t)(w > 65535 ? 65535 : w);
	}
	if (k != K_ECHO) {
		us = (uint32_t)((now() - t) * 1000000ull / S.cps);
		if (us > S.own_proc_max_us) S.own_proc_max_us = us;
		S.own_proc_sum_us += us; S.own_answers++;
		S.p2_own[s] = 1;
	}
}

/* an answer to one of my challenges */
static void p2_on_answer(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload;
	int s; uint16_t dl; uint8_t k;
	if (m->round != S.round || m->length < 16) return;
	s = p[0]; k = p[1]; dl = rd16(p + 2);
	if (s >= NS2 || !S.jr[s].sent || m->sender != S.id[S.jr[s].x] || m->length != 16u + dl) return;
	if (k == K_ECHO) {
		if (!S.jr[s].have_e && rd64(p + 4) == (S.jr[s].seed ^ 0x45u)) { S.jr[s].have_e = 1; S.jr[s].te_a = t; p2_send_challenge(s); }
		return;
	}
	if (S.jr[s].have_a || k != S.jr[s].kind || !S.jr[s].tc_s) return;
	/* an answer to another question (seed or size not the ones I sent) is no answer */
	if (rd64(p + 4) != S.jr[s].seed || rd32(p + 12) != S.jr[s].size) return;
	S.jr[s].have_a = 1; S.jr[s].tc_a = t;
	S.jr[s].rlen = dl > sizeof S.jr[s].res ? sizeof S.jr[s].res : (uint8_t)dl;
	memcpy(S.jr[s].res, p + 16, S.jr[s].rlen);
	/* the signed answer as X sent it: the proof if it is wrong (P2a) */
	{
		uint16_t raw = (uint16_t)(TMSG_HDR + m->length + TMSG_SIG);
		S.jr[s].alen = 0;
		if (raw <= PROOF_MAX) {
			memcpy(S.jr[s].araw, p - TMSG_HDR, raw); S.jr[s].alen = raw;
		}
	}
}

/* ---- capability transfers (decision P2c) ---------------------------- */
static uint8_t xbuf[XFER_MAX];

/* per-packet checksum of a "TD" packet (diagnostic: tells whether a hash mismatch comes from
 * data changed between the sender's buffer and the receiver's copy, or from the hashing) */
static uint32_t fnv32(const uint8_t *d, uint32_t n)
{
	uint32_t h = 2166136261u;
	while (n--) { h ^= *d++; h *= 16777619u; }
	return h;
}

static void p2_send_xfer(int k)
{
	static uint8_t pkt[TMSG_MAX], pl[48], out[TMSG_MAX];
	int x, i, n, len; uint32_t bytes = P[PK_CAP_TRANSFER_BYTES], per = P[PK_XFER_PKT_BYTES], off;
	uint8_t in[8], h[32];
	if (bytes > XFER_MAX) bytes = XFER_MAX;
	if (k == 0 && S.round <= 5) {
		uint32_t f, re, ov; unsigned long rs;
		traced_net_stats_update(); traced_net_counters(&f, &re, &ov, &rs);
		S.x_res0 = re; S.x_ovr0 = ov;
	}
	if (per + 16 > TMSG_MAX || per == 0) return;
	x = a_at(xfer_off(S.round, k));
	wr32(in, S.round); wr16(in + 4, (uint16_t)k); wr16(in + 6, S.id[x]);
	keys_prf(0, in, sizeof in, h);                 /* secret seed: nobody else can produce these bytes */
	echo_fill(xbuf, bytes, rd64(h));
	sha256(xbuf, bytes, h);
	n = (int)((bytes + per - 1) / per);
	for (i = 0, off = 0; i < n; i++, off += per) {
		uint32_t dl = bytes - off < per ? bytes - off : per;
		pkt[0] = 'T'; pkt[1] = 'D'; wr32(pkt + 2, tparams_run_id()); wr16(pkt + 6, S.me);
		pkt[8] = (uint8_t)S.round; pkt[9] = (uint8_t)k; pkt[10] = (uint8_t)i; pkt[11] = (uint8_t)n;
		wr32(pkt + 12, fnv32(xbuf + off, dl));
		memcpy(pkt + 16, xbuf + off, dl);
		send_ip(S.ip[x], pkt, (int)(16 + dl));       /* paced at my own link speed (7g) */
	}
	pl[0] = (uint8_t)k; wr16(pl + 1, S.id[x]); wr32(pl + 3, bytes); pl[7] = (uint8_t)n; memcpy(pl + 8, h, 32);
	len = tmsg_build(out, 0, MT_XFER_END, S.id[x], S.round, pl, 40);
	if (len > 0) send_ip(S.ip[x], out, len);
}

/* "TD" packet: called by traced_peer.c for every one, with its arrival time */
static uint32_t xbad_pkts;
void proto_xfer_rx(const uint8_t *rx, uint16_t n, uint64_t t)
{
	int k, from, f;
	if (n >= 17 && rx[8] == 0xFF && rd32(rx + 2) == tparams_run_id() && S.phase == PH_CLUSTER) { jn_xfer_rx(rx, n, t); return; }   /* P5i */
	if (S.phase != PH_BOOT || n < 17 || rd32(rx + 2) != tparams_run_id() || rx[8] != S.round) return;
	k = rx[9];
	if (k >= NTURN) return;
	f = nidx(rd16(rx + 6)); from = a_at(-xfer_off(S.round, k));
	if (f < 0 || f != from) return;
	if (!S.xr[k].started) {
		S.xr[k].started = 1; S.xr[k].from = from; S.xr[k].n = rx[11]; S.xr[k].next = 0;
		sha256_init(&S.xr[k].h);
	}
	if (S.xr[k].broken) return;
	if (rx[10] != S.xr[k].next || rx[11] != S.xr[k].n) { S.xr[k].broken = 1; return; }   /* lost or reordered */
	if (rx[10] == 0) S.xr[k].t_first = t; else S.xr[k].bytes_after_first += n - 12u;   /* frame payload incl. checksum word */
	S.xr[k].t_last = t;
	S.xr[k].bytes += n - 16u;
	if (fnv32(rx + 16, n - 16u) != rd32(rx + 12)) { S.xr[k].badpkt++; xbad_pkts++; }
	sha256_update(&S.xr[k].h, rx + 16, n - 16u);
	S.xr[k].next++; S.xr[k].got++;
}

static uint32_t xend_late;
static void p2_on_xfer_end(const tmsg *m)
{
	const uint8_t *p = m->payload; int k; uint8_t h[32];
	if (m->length < 40 || (k = p[0]) >= NTURN) return;
	if (m->round != S.round) { if (m->round + 1 == S.round) xend_late++; return; }   /* 1 = came after my round changed */
	if (S.xr[k].end_ok) return;
	if (!S.xr[k].started) { S.xr[k].ecode = 2; return; }                  /* before any data packet */
	if (m->sender != S.id[S.xr[k].from]) { S.xr[k].ecode = 3; return; }
	if (S.xr[k].broken || S.xr[k].got != p[7] || S.xr[k].bytes != rd32(p + 3)) { S.xr[k].ecode = (uint8_t)(S.xr[k].got != p[7] ? 4 : 5); return; }
	sha256_final(&S.xr[k].h, h);
	if (memcmp(h, p + 8, 32) == 0) S.xr[k].end_ok = 1; else S.xr[k].ecode = 6;
}

/* my judge and transfer records of the round, for its LOG line (taken before the next round resets them) */
static uint8_t jlog[NS2 * 14 + NTURN * 14 + 2]; static uint16_t jlog_len;
static void p2_snapshot(void)
{
	uint8_t *e = jlog; int s, k;
	{
		uint8_t *pn = e++; int nc = 0;
		uint64_t to = (uint64_t)P[PK_TIMEOUT_MS] * S.ms;
		(void)to;
		for (s = 0; s < NS2; s++) {
			uint32_t tc = 0xFFFFFFFFu, te = 0xFFFFFFFFu;
			if (!S.jr[s].sent) continue;
			if (S.jr[s].have_a && S.jr[s].tc_a >= S.jr[s].tc_s) tc = (uint32_t)((S.jr[s].tc_a - S.jr[s].tc_s) * 1000000ull / S.cps);
			if (S.jr[s].have_e && S.jr[s].te_a >= S.jr[s].te_s) te = (uint32_t)((S.jr[s].te_a - S.jr[s].te_s) * 1000000ull / S.cps);
			e = wr16(e, S.id[S.jr[s].x]); *e++ = (uint8_t)s; *e++ = S.jr[s].kind;
			*e++ = (uint8_t)(!S.jr[s].have_a ? V_MISSING : !S.jr[s].recomputed ? V_UNJUDGED :
			       (S.jr[s].rlen == S.jr[s].erlen && memcmp(S.jr[s].res, S.jr[s].exp, S.jr[s].rlen) == 0) ? V_OK : V_WRONG);
			e = wr32(e, tc); e = wr32(e, te);
			nc++;
		}
		*pn = (uint8_t)nc;
	}
	{
		uint8_t *pn = e++; int nx = 0;
		for (k = 0; k < NTURN; k++) {
			uint32_t us = 0xFFFFFFFFu;
			if (!S.xr[k].started) continue;
			if (S.xr[k].end_ok && S.xr[k].t_last > S.xr[k].t_first) us = (uint32_t)((S.xr[k].t_last - S.xr[k].t_first) * 1000000ull / S.cps);
			e = wr16(e, S.id[S.xr[k].from]); *e++ = (uint8_t)k; e = wr32(e, us); e = wr32(e, S.xr[k].bytes_after_first);
			*e++ = S.xr[k].got; *e++ = S.xr[k].n; *e++ = (uint8_t)((S.xr[k].broken ? 2 : S.xr[k].end_ok ? 1 : 0) | (S.xr[k].ecode << 4));
			nx++;
		}
		*pn = (uint8_t)nx;
		for (k = 0; k < NTURN; k++) { S.xr_ecode_snap[k] = S.xr[k].ecode; S.xr_bad_snap[k] = S.xr[k].badpkt; }
	}
	jlog_len = (uint16_t)(e - jlog);
}

/* ---- JUDGEMENT of round r (sent at the start of round r+1) ---------- */
static void p2_apply_judgement(int j, const uint8_t *p, uint16_t len, uint32_t r);

static uint8_t jpkt[TMSG_MAX];
static void p2_send_judgement(void)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD];
	if (S.round <= 5) {
		uint32_t f, re, ov; unsigned long rs;
		traced_net_stats_update(); traced_net_counters(&f, &re, &ov, &rs);
		S.x_res[S.round] = re - S.x_res0; S.x_ovr[S.round] = ov - S.x_ovr0;
	}
	/* the verdicts may use the payload only up to the room kept for the transfer part
	 * (1 + NTURN x 11 B). Measured 2026-12-13: without this, when the proofs filled the
	 * payload exactly, the transfer count went 1 byte past the buffer, the payload was
	 * 1381 B, tmsg_build refused it and the JUDGEMENT was never sent (false accuser 30,
	 * run 20261213_142645_p3_attack round 4; also the lost JUDGEMENT of 2026-12-12) */
	uint8_t *p = pl + 1, *end = pl + sizeof pl - (1 + NTURN * 11); int s, k, nc = 0, nx = 0, len;
	uint64_t to = (uint64_t)P[PK_TIMEOUT_MS] * S.ms;
	for (s = 0; s < NS2; s++) {
		uint8_t v; uint32_t cpu = 0xFFFFFFFFu; uint16_t plen = 0;
		if (!S.jr[s].sent) continue;
		if (!S.jr[s].tc_s) v = V_UNJUDGED;           /* I never sent it (ECHO wait still running at the end) */
		else if (!S.jr[s].have_a || S.jr[s].tc_a < S.jr[s].tc_s || S.jr[s].tc_a - S.jr[s].tc_s > to) v = V_MISSING;
		else if (!S.jr[s].recomputed) v = V_UNJUDGED;
		else if (S.jr[s].rlen == S.jr[s].erlen && memcmp(S.jr[s].res, S.jr[s].exp, S.jr[s].rlen) == 0) v = V_OK;
		else v = V_WRONG;
		if (S.attack == ATTACK_FALSE_ACCUSE && v == V_OK) v = V_WRONG;     /* test hook: lie about a good answer */
		if (v == V_WRONG) plen = S.jr[s].alen;
		if (v == V_OK && S.jr[s].have_e && S.jr[s].te_a >= S.jr[s].te_s && S.jr[s].te_a <= S.jr[s].tc_s) {
			uint64_t tc = S.jr[s].tc_a - S.jr[s].tc_s, te = S.jr[s].te_a - S.jr[s].te_s;
			cpu = (uint32_t)((tc > te ? tc - te : 0) * 1000000ull / S.cps);   /* P2b: minus the network time */
		}
		if (v == V_UNJUDGED) S.p2_unjudged++;
		if (p + 23 + plen > end) plen = 0;
		if (p + 23 > end) break;
		p = wr16(p, S.id[S.jr[s].x]); *p++ = (uint8_t)s; *p++ = S.jr[s].kind; *p++ = v;
		p = wr32(p, S.jr[s].size); p = wr64(p, S.jr[s].seed); p = wr32(p, cpu); p = wr16(p, plen);
		if (plen) { memcpy(p, S.jr[s].araw, plen); p += plen; }
		nc++;
	}
	pl[0] = (uint8_t)nc;
	{
		uint8_t *pn = p++;
		for (k = 0; k < NTURN; k++) {
			uint32_t us = 0xFFFFFFFFu;
			if (!S.xr[k].started) continue;
			if (S.xr[k].end_ok && S.xr[k].t_last > S.xr[k].t_first)
				us = (uint32_t)((S.xr[k].t_last - S.xr[k].t_first) * 1000000ull / S.cps);
			p = wr16(p, S.id[S.xr[k].from]); *p++ = (uint8_t)k; p = wr32(p, us); p = wr32(p, S.xr[k].bytes_after_first);
			nx++;
		}
		*pn = (uint8_t)nx;
	}
	/* a new outcome begins: forget the previous one, then count my own JUDGEMENT */
	memset(S.jrx, 0, sizeof S.jrx); memset(S.nj, 0, sizeof S.nj); memset(S.miss, 0, sizeof S.miss);
	memset(S.proven, 0, sizeof S.proven); memset(S.disproved, 0, sizeof S.disproved); S.npj = 0; S.pj_done = 0; S.pj_sorted = 0;
	S.p2_judged = (int)S.round;
	p2_snapshot();
	p2_apply_judgement(nidx(S.me), pl, (uint16_t)(p - pl), S.round);
	len = tmsg_build(jpkt, 0, MT_JUDGEMENT, TMSG_DEST_ALL, S.round, pl, (uint16_t)(p - pl));
	S.jpend_len = len > 0 ? len : 0;       /* sent later, when it does not disturb a slot (P2f-1) */
	if (len <= 0) S.tx_fail++;             /* a JUDGEMENT that could not be built shows in the LOG as a tx failure */
}

static void p2_flush_judgement(void)
{
	if (S.jpend_len > 0) send_all(jpkt, S.jpend_len, (int)P[PK_CONTROL_COPIES]);
	S.jpend_len = 0;
}

/* a JUDGEMENT (mine or received) enters the pending outcome */
static void p2_apply_judgement(int j, const uint8_t *p, uint16_t len, uint32_t r)
{
	const uint8_t *e = p + 1, *end = p + len; int c, nc;
	if (j < 0 || len < 2 || S.jrx[j]) return;
	if ((int)r != S.p2_judged || S.p2_done >= (int)r || S.p2_coll >= (int)r) { S.late_judgements++; return; }   /* P2i: none after collection closed */
	S.jrx[j] = 1; S.t_last_j = now();
	nc = p[0];
	for (c = 0; c < nc; c++) {
		int x; uint8_t kind, v; uint32_t size, cpu; uint64_t seed; uint16_t plen;
		if (e + 23 > end) return;
		x = nidx(rd16(e)); kind = e[3]; v = e[4]; size = rd32(e + 5); seed = rd64(e + 9); cpu = rd32(e + 17); plen = rd16(e + 21);
		if (e + 23 + plen > end) return;
		if (x >= 0 && x != j && S.status[x] == 1) {
			if (v == V_OK || v == V_WRONG || v == V_MISSING) S.nj[x]++;
			if (v == V_MISSING) S.miss[x]++;
			if (v == V_OK && cpu != 0xFFFFFFFFu && kind >= WK_HASH && kind <= WK_SEQUENCE && S.ncpu[x] < MAXCPU) {
				S.cpu_s[x][S.ncpu[x]] = (float)cpu; S.cpu_k[x][S.ncpu[x]] = kind; S.ncpu[x]++;   /* P2e, P2f-1 */
			}
			if (v == V_WRONG) {
				if (plen && plen <= PROOF_MAX && S.npj >= (int)(sizeof S.pj / sizeof S.pj[0])) S.pj_overflow++;
				else if (plen && plen <= PROOF_MAX) {
					S.pj[S.npj].j = j; S.pj[S.npj].x = x; S.pj[S.npj].kind = kind; S.pj[S.npj].size = size;
					S.pj[S.npj].seed = seed; S.pj[S.npj].len = plen; memcpy(S.pj[S.npj].raw, e + 23, plen); S.npj++;
				} else if (!plen) S.disproved[j]++;     /* an accusation without proof does not count */
			}
		}
		e += 23 + plen;
	}
	if (e >= end) return;
	nc = *e++;
	for (c = 0; c < nc && e + 11 <= end; c++, e += 11) {
		int f = nidx(rd16(e)); uint32_t us = rd32(e + 3), bytes = rd32(e + 7);
		if (f >= 0 && f != j && us != 0xFFFFFFFFu && us > 0 && bytes > 0 && S.nbw[f] < MAXBW)
		{ S.bw_s[f][S.nbw[f]++] = (float)bytes * 8000.0f / (float)us;      /* kbit/s */
			  if (r >= 1 && r <= 8) S.bw_rounds[f] |= (uint8_t)(1u << (r - 1)); }
	}
}

/* check one proof: X's signature on its answer, then recompute (P2a) */
static void p2_check_proof(int q)
{
	const uint8_t *raw = S.pj[q].raw, *pl; uint16_t len, dl; int x = S.pj[q].x, j = S.pj[q].j, rl;
	uint8_t kind; uint32_t size; uint64_t seed;
	S.proofs_checked++;
	if (S.pj[q].len < TMSG_HDR + 16 + TMSG_SIG || raw[0] != 'T' || raw[1] != '+' || raw[3] != MT_ADM_ANSWER) { S.disproved[j]++; S.liar[j] = 1; return; }
	len = rd16(raw + 4);
	if (TMSG_HDR + len + TMSG_SIG != S.pj[q].len || rd16(raw + 10) != S.id[x] || rd16(raw + 12) != S.id[j] ||
	    keys_verify(S.id[x], raw, TMSG_HDR + len, raw + TMSG_HDR + len) != 0) { S.disproved[j]++; S.liar[j] = 1; return; }
	pl = raw + TMSG_HDR; kind = pl[1]; dl = rd16(pl + 2); seed = rd64(pl + 4); size = rd32(pl + 12);
	if (16u + dl != len || kind < WK_HASH || kind > WK_SEQUENCE || size != task_size(kind)) { S.disproved[j]++; S.liar[j] = 1; return; }
	if (wk_generate(kind, size, seed) == 0 && (rl = wk_compute(kind, size, res_buf)) > 0 && rl == dl && memcmp(res_buf, pl + 16, dl) == 0)
		{ S.disproved[j]++; S.liar[j] = 1; }   /* X's signed answer is right: the judge lied (P2j) */
	else
		S.proven[x] = 1;                  /* X signed a wrong answer */
}

/* ---- outcome of round r, b and trust (spec 12.1), LOG ---------------- */
/* decision P2i: proofs in a fixed order (accused, then judge ID) once the JUDGEMENTs are
 * collected; once X is proven wrong its other accusations are skipped (one proof is enough,
 * P2a). Decision P2j: once a judge is caught with a false accusation, all its other accusations
 * (this round and later rounds) are skipped. Every board checks the same accusations in the same
 * order, so every board gets the same result. */
static int p2_next_proof(void)
{
	if (!S.pj_sorted) {
		int a, b;
		for (a = 1; a < S.npj; a++)
			for (b = a; b > 0; b--) {
				int xa = S.id[S.pj[b - 1].x], xb = S.id[S.pj[b].x], ja = S.id[S.pj[b - 1].j], jb = S.id[S.pj[b].j];
				if (xa < xb || (xa == xb && ja <= jb)) break;
				{ __typeof__(S.pj[0]) tmp = S.pj[b]; S.pj[b] = S.pj[b - 1]; S.pj[b - 1] = tmp; }
			}
		S.pj_sorted = 1;
	}
	while (S.pj_done < S.npj && (S.proven[S.pj[S.pj_done].x] || S.liar[S.pj[S.pj_done].j])) {
		if (S.proven[S.pj[S.pj_done].x]) S.pj_skipped++; else S.pj_liar_skipped++;   /* P2i, P2j */
		S.pj_done++;
	}
	return S.pj_done < S.npj ? S.pj_done++ : -1;
}

/* decision P2i: the next moment my timing must not be disturbed (a slot start, my next
 * transfer part, building the next JUDGEMENT) */
static uint64_t p2_next_event(uint64_t t)
{
	uint64_t best = t_round(S.round + 1) - (uint64_t)P[PK_ADM_GUARD_MS] * S.ms, c;
	/* after the last boot round nothing of rounds 1-5 is timed any more (measured: the
	 * proofs of round 5 were never checked, so its outcome and LOG never came) */
	if (S.p2_judged >= (int)S.boot_last && t >= best) return ~0ull;
	uint64_t tl = (uint64_t)P[PK_XFER_TURN_MS] * S.ms, pl = P[PK_XFER_PARTS] ? tl / P[PK_XFER_PARTS] : tl;
	int q;
	for (q = 0; q < NS2; q++) { c = t_slot(S.round, q); if (c > t && c < best) best = c; }
	if (S.na > 1) for (q = S.x_sent + 1; q < NTURN; q++) { c = t_turn(S.round, q) + (uint64_t)xfer_part(S.round, q) * pl; if (c > t && c < best) best = c; }
	return best;
}
static int p2_job_fits(void)
{
	uint64_t t = now();
	static int last = 1;
	if (t + S.job_max <= p2_next_event(t)) { last = 1; return 1; }
	if (last) S.jobs_waited++;                 /* counted once per wait */
	last = 0;
	return 0;
}

static void p2_outcome(void)
{
	static uint8_t ext[TMSG_MAX_PAYLOAD];
	uint8_t *e = ext; int x, k; uint32_t r = (uint32_t)S.p2_judged;
	float alpha = P[PK_ALPHA] / 1000.0f;
	{ int q; while ((q = p2_next_proof()) >= 0) p2_check_proof(q); }
	for (x = 0; x < S.n; x++) {
		float rw;
		if (S.status[x] != 1) continue;
		S.outcome[x] = (S.proven[x] || (S.nj[x] && 2 * S.miss[x] > S.nj[x])) ? 2 : 1;   /* P2a */
		if (S.outcome[x] == 1) {
			S.streak[x]++;
			rw = (P[PK_REWARD_FIRST] + P[PK_REWARD_STEP] * (S.streak[x] - 1)) / 1000.0f;
			if (rw > P[PK_REWARD_MAX] / 1000.0f) rw = P[PK_REWARD_MAX] / 1000.0f;
			S.b_ch[x] += rw; if (S.b_ch[x] > 1.0f) S.b_ch[x] = 1.0f;
		} else {
			S.streak[x] = 0;
			S.b_ch[x] -= P[PK_PENALTY] / 1000.0f; if (S.b_ch[x] < 0.0f) S.b_ch[x] = 0.0f;
		}
		S.trust[x] = alpha * (S.b_ch[x] < S.b_task[x] ? S.b_ch[x] : S.b_task[x]) + (1.0f - alpha) * S.trust[x];
		/* decision P3a: bad round = b < bad_round_b at the end of the round, also in rounds 1-5;
		 * bad_rounds_exclude in a row -> DEACTIVATED (status 3) */
		if ((S.b_ch[x] < S.b_task[x] ? S.b_ch[x] : S.b_task[x]) < P[PK_BAD_ROUND_B] / 1000.0f) { if (S.nbad[x] < 255) S.nbad[x]++; S.hbad[x] = (uint16_t)(S.hbad[x] << 1 | 1); }
		else { S.nbad[x] = 0; S.hbad[x] = (uint16_t)(S.hbad[x] << 1); }
		if (bad_excluded(S.hbad[x])) S.status[x] = 3;
	}
	S.p2_done = (int)r;
	/* capability after the last boot round (spec 7, P2d, P2e) */
	if (r == P[PK_BOOT_ROUNDS]) {
		/* decision P2f-1: per kind, median of X's samples / best median of that kind in the run;
		 * CPU_norm = median over the kinds; bandwidth: median (P2d) / best */
		float kmed[MAXN][6], best[6], best_bw = 0, w = P[PK_CAP_WEIGHT_CPU] / 1000.0f, tmp[MAXCPU];
		int kk, q;
		for (kk = 0; kk < 6; kk++) best[kk] = 0;
		for (x = 0; x < S.n; x++) {
			if (S.status[x] != 1) continue;
			for (kk = WK_HASH; kk <= WK_SEQUENCE; kk++) {
				int nt = 0;
				for (q = 0; q < S.ncpu[x]; q++) if (S.cpu_k[x][q] == kk) tmp[nt++] = S.cpu_s[x][q];
				kmed[x][kk] = medianf(tmp, nt);
				if (nt && kmed[x][kk] > 0 && (best[kk] == 0 || kmed[x][kk] < best[kk])) best[kk] = kmed[x][kk];
			}
			S.bw_med[x] = medianf(S.bw_s[x], S.nbw[x]);
			/* decision P5k-B (user): only a board with transfers in every boot round is the
			 * reference; a board that died during the boot has a median of a few receivers
			 * (measured: 309 Mbit/s from 3 rounds, run 20261214_135724_p4) */
			if (S.nbw[x] && S.bw_med[x] > best_bw && S.bw_rounds[x] == (uint8_t)((1u << P[PK_BOOT_ROUNDS]) - 1)) best_bw = S.bw_med[x];
		}
		for (x = 0; x < S.n; x++) {
			float c, b = 0, cap, nk[5]; int n5 = 0;
			if (S.status[x] != 1) continue;
			for (kk = WK_HASH; kk <= WK_SEQUENCE; kk++) if (kmed[x][kk] > 0 && best[kk] > 0) nk[n5++] = best[kk] / kmed[x][kk];
			c = medianf(nk, n5);
			S.cpu_med[x] = c;
			for (kk = 0; kk < 6; kk++) S.cpu_best[kk] = best[kk];
			S.bw_best = best_bw;
			if (S.nbw[x] && best_bw > 0) b = S.bw_med[x] / best_bw;
			cap = w * c + (1.0f - w) * b;
			S.cap[x] = (float)(int)(cap * 100.0f + 0.5f) / 100.0f;    /* decision 7i: 2 decimals */
		}
	}
	/* LOG line of round r */
	*e++ = 2; *e++ = (uint8_t)S.na;
	for (k = 0; k < S.na; k++) {
		x = S.ai[k];
		e = wr16(e, S.id[x]); *e++ = S.outcome[x]; *e++ = S.nj[x]; *e++ = S.miss[x]; *e++ = S.proven[x]; *e++ = S.disproved[x];
		e = wr16(e, (uint16_t)(S.b_ch[x] * 1000.0f + 0.5f)); e = wr16(e, (uint16_t)(S.trust[x] * 1000.0f + 0.5f));
	}
	memcpy(e, jlog, jlog_len); e += jlog_len;
	{ int jn = 0; for (x = 0; x < S.n; x++) jn += S.jrx[x]; *e++ = (uint8_t)jn; }
	e = wr16(e, (uint16_t)S.late_judgements); e = wr16(e, (uint16_t)S.p2_unjudged); e = wr16(e, (uint16_t)S.proofs_checked);
	*e++ = (uint8_t)S.own_answers; e = wr32(e, S.own_proc_max_us); e = wr32(e, S.tx_fail); e = wr32(e, S.tx_ok);
	e = wr16(e, (uint16_t)rq_drops); *e++ = (uint8_t)S.attack;
	/* when the last JUDGEMENT of the round was taken, ms after the start of round r+1 (signed) */
	e = wr32(e, (uint32_t)(int32_t)(((int64_t)S.t_last_j - (int64_t)t_round(r + 1)) / (int64_t)S.ms));
	e = wr32(e, r <= 5 ? S.x_res[r] : 0); e = wr32(e, r <= 5 ? S.x_ovr[r] : 0); e = wr32(e, xend_late);   /* per-round diagnostics: rounds 1-5 only */
	e = wr32(e, S.pj_overflow); e = wr32(e, (uint32_t)((S.t_outcome - t_round(r + 1)) / S.ms));
	{	/* transfers whose hash did not match: how many had bad packets, how many had none */
		int q, hb = 0, hg = 0;
		for (q = 0; q < NTURN; q++) if (S.xr_ecode_snap[q] == 6) { if (S.xr_bad_snap[q]) hb++; else hg++; }
		e = wr32(e, xbad_pkts); *e++ = (uint8_t)hb; *e++ = (uint8_t)hg;
	}
	e = wr32(e, (uint32_t)((S.t_coll - t_round(r + 1)) / S.ms)); e = wr32(e, S.pj_skipped); e = wr32(e, S.jobs_waited);
	e = wr16(e, (uint16_t)S.forced_outcomes); e = wr32(e, (uint32_t)(S.job_max * 1000000ull / S.cps));
	{ const tmsg_stats *ts = tmsg_get_stats(); int q; for (q = 0; q < DROP_COUNT; q++) e = wr32(e, ts->dropped[q]); e = wr32(e, ts->accepted[MT_JUDGEMENT]); }   /* parser drops (diagnostic) */
	{ int q, nl = 0; for (q = 0; q < MAXN; q++) nl += S.liar[q]; e = wr32(e, S.pj_liar_skipped); *e++ = (uint8_t)nl; }   /* P2j */   /* outcome taken, ms after round r+1 start */
	{ int q, rr = r <= 5 ? (int)r : 0; for (q = 0; q < NS2; q++) { e = wr16(e, S.d_ew[rr][q]); e = wr16(e, S.d_et[rr][q]); e = wr16(e, S.d_cw[rr][q]); e = wr16(e, (uint16_t)S.d_eo[rr][q]); } }
	if (r == P[PK_BOOT_ROUNDS]) {
		for (k = 0; k < S.na; k++) {
			x = S.ai[k];
			e = wr16(e, S.id[x]); *e++ = (uint8_t)S.ncpu[x]; e = wr32(e, (uint32_t)(S.cpu_med[x] * 1000.0f));
			*e++ = (uint8_t)S.nbw[x]; e = wr32(e, (uint32_t)S.bw_med[x]); *e++ = (uint8_t)(S.cap[x] * 100.0f + 0.5f);
		}
	}
	tparams_log_send_ext(r, 0, ext, (uint16_t)(e - ext));
	S.own_answers = 0; S.own_proc_max_us = 0;          /* per round from now on */
	if (r == S.boot_last) p3_begin();            /* block P3: election (sets the phase) */
}

/* timers of rounds 1-5 */
static int p2_poll(uint64_t t)
{
	int s, k, guard = 0;
	uint32_t last = S.boot_last;
	uint64_t pre = (uint64_t)P[PK_ADM_GUARD_MS] * S.ms;          /* work done this early before a round */
	uint64_t gw = (uint64_t)P[PK_ADM_GUARD_MS] * S.ms;
	if (S.round == 0) { if (t + pre < S.t_r1) return 0; p2_begin_round(1); }
	/* end of the round (a little before the boundary, nothing is measured then): build and
	 * sign the JUDGEMENT, start the next round and prepare its first slot */
	if (t + pre >= t_round(S.round + 1) && S.p2_judged < (int)S.round) {
		if (S.p2_judged > S.p2_done) {            /* previous outcome not done: finish it now (counted) */
			if (S.p2_coll < S.p2_judged) { S.p2_coll = S.p2_judged; S.t_coll = t; }
			S.forced_outcomes++; S.t_outcome = t; p2_outcome();
		}
		p2_send_judgement();
		if (S.round < last) p2_begin_round(S.round + 1);
	}
	/* the JUDGEMENT leaves after my own challenge of slot 0 is answered (or the guard ended) */
	if (S.jpend_len > 0) {
		if (S.p2_judged == (int)last && S.round == last) { if (t >= t_round(last + 1)) p2_flush_judgement(); }
		else if (t >= t_round(S.round) && (S.p2_own[0] || t - t_round(S.round) >= gw)) p2_flush_judgement();
	}
	/* P2i: JUDGEMENTs of round p2_judged collected when all arrived or at the deadline */
	if (S.p2_judged > S.p2_coll) {
		int jn = 0, x;
		for (x = 0; x < S.n; x++) jn += S.jrx[x];
		if (jn >= S.na || t >= t_round((uint32_t)S.p2_judged + 1) + (uint64_t)P[PK_P2_OUTCOME_MS] * S.ms) { S.p2_coll = S.p2_judged; S.t_coll = t; }
	}
	if (S.p2_judged > S.p2_done && S.p2_coll == S.p2_judged && S.pj_done >= S.npj) {
		S.t_outcome = t; p2_outcome(); return 0;
	}
	if (S.p2_judged >= (int)S.round || t < t_round(S.round)) return 0;
	s = (int)((t - t_round(S.round)) / ((uint64_t)P[PK_SLOT_MS] * S.ms));
	if (s < NS2 && s > S.p2_sent) { S.p2_sent = s; p2_send_slot(s); }
	if (s < NS2 && S.p2_sent >= 0 && S.jr[S.p2_sent].sent && !S.jr[S.p2_sent].tc_s &&
	    t - t_slot(S.round, S.p2_sent) >= (uint64_t)P[PK_P2_ECHO_WAIT_MS] * S.ms) p2_send_challenge(S.p2_sent);
	if (s < NS2 && !S.p2_own[s] && t - t_slot(S.round, s) < gw) guard = 1;
	/* prepare the next slot once this one no longer needs me quickly */
	if (s < NS2 - 1 && S.p2_prep <= s && (S.p2_own[s] || t - t_slot(S.round, s) >= gw)) p2_prepare_slot(s + 1);
	if (s >= NS2) {
		uint64_t tl = (uint64_t)P[PK_XFER_TURN_MS] * S.ms, pl = P[PK_XFER_PARTS] ? tl / P[PK_XFER_PARTS] : tl;
		k = (int)((t - t_turn(S.round, 0)) / tl);
		if (k < NTURN && k > S.x_sent && S.na > 1 && t >= t_turn(S.round, k) + (uint64_t)xfer_part(S.round, k) * pl) {
			S.x_sent = k; p2_send_xfer(k);
		}
	}
	return guard;
}

/* one recomputation of my own challenges (judge) */
static int p2_job(void)
{
	int s, rl, q; uint64_t t0;
	if (S.p2_jh >= S.p2_jt) {
		/* proofs of the collected JUDGEMENTs, one per idle turn (P2i) */
		if (S.p2_judged > S.p2_done && S.p2_coll == S.p2_judged && S.pj_done < S.npj) {
			if (!p2_job_fits()) return 0;
			if ((q = p2_next_proof()) < 0) return 0;
			t0 = now(); p2_check_proof(q);
			if (now() - t0 > S.job_max) S.job_max = now() - t0;
			return 1;
		}
		return 0;
	}
	if (!p2_job_fits()) return 0;
	s = S.p2_jobs[S.p2_jh++];
	t0 = now();
	if (wk_generate(S.jr[s].kind, S.jr[s].size, S.jr[s].seed) == 0 && (rl = wk_compute(S.jr[s].kind, S.jr[s].size, S.jr[s].exp)) > 0) {
		S.jr[s].erlen = (uint8_t)rl; S.jr[s].recomputed = 1;
	}
	if (now() - t0 > S.job_max) S.job_max = now() - t0;
	return 1;
}

/* ---- block P3: exclusion, election and clusters (spec 9.4, 9.5; decisions P3a-P3d) ----
 * After the outcome of the last boot round every admitted board:
 *   - builds its ELECTION_LIST from its own (agreed) trust and capability values and
 *     sends it to all (P3c): ver u8 = 1 | round u8 | nc u8 | nc x coordinator u16
 *     | nw u8 | nw x (worker u16 | cluster u8) | nx u8 | nx x excluded u16
 *     candidates: ACTIVE, capability >= candidate_capability, trust >= candidate_trust,
 *     ordered by class, trust (descending), draw ticket (ascending) (P5a); the first
 *     n_coordinators are coordinators, the k-th of cluster k (spec 9.4);
 *     workers: the non-elected strong boards (capability >= cap_strong_min) one per
 *     cluster in draw order, then the others ordered by class (descending) and draw,
 *     round-robin (spec 9.5, P3b, P5a);
 *   - collects the lists of the ACTIVE nodes until all arrived or p2_outcome_ms after its
 *     own; adopts the list sent identically by more than half of the ACTIVE nodes;
 *     without such a list: no clusters (P3c: the repetition of the election is pending);
 *   - as coordinator sends ROLE_ANNOUNCE: ver u8 = 1 | cluster u8 | nw u8 | nw x worker u16;
 *     a ROLE_ANNOUNCE counts only if its sender is the coordinator of that cluster in the
 *     adopted list and its workers match the list (P3d); the others are counted as bad;
 *   - LOG line of round boot_rounds + 1 (extension ver 3) p2_outcome_ms after the adoption
 *     (measured 2026-12-13: logging as soon as the 4 coordinators were checked missed the
 *     false ROLE_ANNOUNCE of test hook 7, which arrives later). */
/* decision P5a (user, B2): boards are ordered by class (P2f-2 thresholds), then trust, then a
 * public draw: ticket = SHA-256("DRAW" | draw_seed u32 | ID u16), lowest first. Measured
 * 2026-12-13: ordering by the capability rounded to 2 decimals (7i) let the measurement noise
 * pick 3 different coordinator sets in 3 honest runs among identical strong boards */
static int p3_class(int x)
{
	if (S.cap[x] >= P[PK_CAP_STRONG_MIN] / 1000.0f) return 2;
	if (S.cap[x] >= P[PK_CAP_MEDIUM_MIN] / 1000.0f) return 1;
	return 0;
}

static uint64_t p3_ticket(int x)
{
	uint8_t in[10], h[32];
	in[0] = 'D'; in[1] = 'R'; in[2] = 'A'; in[3] = 'W'; wr32(in + 4, P[PK_DRAW_SEED]); wr16(in + 8, S.id[x]);
	sha256(in, sizeof in, h);
	return rd64(h);
}

static int p3_before(int a, int b, int mode)   /* mode 0: class, trust, draw; 1: draw; 2: class, draw */
{
	uint64_t ta, tb;
	if (mode != 1 && p3_class(a) != p3_class(b)) return p3_class(a) > p3_class(b);
	if (mode == 0 && S.trust[a] != S.trust[b]) return S.trust[a] > S.trust[b];
	ta = p3_ticket(a); tb = p3_ticket(b);
	if (ta != tb) return ta < tb;
	return S.id[a] < S.id[b];
}

static void p3_sort(int *v, int n, int mode)
{
	int i, j;
	for (i = 1; i < n; i++)
		for (j = i; j > 0 && p3_before(v[j], v[j - 1], mode); j--) { int t = v[j]; v[j] = v[j - 1]; v[j - 1] = t; }
}

static uint16_t p3_build_list(uint8_t *pl)
{
	int cand[MAXN], strong[MAXN], rest[MAXN], nc = 0, ns = 0, nr = 0, x, k;
	int8_t cl[MAXN]; uint8_t *p = pl, *pn; int cnt;
	float cc = P[PK_CANDIDATE_CAPABILITY] / 1000.0f, ct = P[PK_CANDIDATE_TRUST] / 1000.0f, cs = P[PK_CAP_STRONG_MIN] / 1000.0f;
	for (x = 0; x < S.n; x++) if (S.status[x] == 1 && S.cap[x] >= cc && S.trust[x] >= ct) cand[nc++] = x;
	p3_sort(cand, nc, 0);
	if (nc > (int)P[PK_N_COORDINATORS]) nc = (int)P[PK_N_COORDINATORS];
	for (x = 0; x < S.n; x++) cl[x] = -1;
	for (k = 0; k < nc; k++) cl[cand[k]] = (int8_t)k;
	for (x = 0; x < S.n; x++)
		if (S.status[x] == 1 && cl[x] < 0) { if (S.cap[x] >= cs) strong[ns++] = x; else rest[nr++] = x; }
	p3_sort(strong, ns, 1);
	if (nc) {
		for (k = 0; k < ns; k++) { if (k < nc) cl[strong[k]] = (int8_t)k; else rest[nr++] = strong[k]; }
		p3_sort(rest, nr, 2);
		for (k = 0; k < nr; k++) cl[rest[k]] = (int8_t)(k % nc);
	}
	*p++ = 1; *p++ = (uint8_t)S.round; *p++ = (uint8_t)nc;
	for (k = 0; k < nc; k++) p = wr16(p, S.id[cand[k]]);
	if (S.attack == ATTACK_BAD_ELECTION && nc) wr16(pl + 3, S.me);       /* test hook: names itself */
	pn = p++; cnt = 0;
	for (x = 0; x < S.n; x++) if (cl[x] >= 0 && !(cl[x] < nc && cand[cl[x]] == x)) { p = wr16(p, S.id[x]); *p++ = (uint8_t)cl[x]; cnt++; }
	*pn = (uint8_t)cnt;
	pn = p++; cnt = 0;
	for (x = 0; x < S.n; x++) if (S.status[x] == 3) { p = wr16(p, S.id[x]); cnt++; }
	*pn = (uint8_t)cnt;
	return (uint16_t)(p - pl);
}

/* adopted list -> coordinators, cluster of each node, my role; -1 if malformed */
static int p3_parse(const uint8_t *pl, uint16_t len)
{
	int nc, nw, k, x, o = 3;
	if (len < 5 || pl[0] != 1) return -1;
	nc = pl[2];
	if (o + 2 * nc + 1 > len) return -1;
	for (x = 0; x < S.n; x++) S.clu[x] = -1;
	for (k = 0; k < nc; k++, o += 2) { if ((x = nidx(rd16(pl + o))) < 0) return -1; S.coord[k] = x; S.clu[x] = (int8_t)k; }
	nw = pl[o++];
	if (o + 3 * nw + 1 > len) return -1;
	for (k = 0; k < nw; k++, o += 3) { if ((x = nidx(rd16(pl + o))) < 0 || pl[o + 2] >= nc) return -1; S.clu[x] = (int8_t)pl[o + 2]; }
	S.nco = nc;
	x = nidx(S.me);
	S.my_cluster = x >= 0 ? S.clu[x] : -1;
	S.my_role = S.my_cluster < 0 ? ROLE_NONE : (S.coord[S.my_cluster] == x ? ROLE_COORD : ROLE_WORKER);
	return 0;
}

/* ROLE_ANNOUNCE payload of cluster c as the adopted list says it */
static uint16_t p3_build_ra(int c, uint8_t *pl)
{
	uint8_t *p = pl, *pn; int x, cnt = 0;
	*p++ = 1; *p++ = (uint8_t)c; pn = p++;
	for (x = 0; x < S.n; x++) if (S.clu[x] == c && S.coord[c] != x) { p = wr16(p, S.id[x]); cnt++; }
	*pn = (uint8_t)cnt;
	return (uint16_t)(p - pl);
}

/* decision P3d: signature already checked by the parser; now the content against the adopted list */
static void p3_check_ra(int j)
{
	static uint8_t mine[RA_MAX];
	int c; uint16_t ml;
	S.ra_done[j] = 1;
	c = S.ra_len[j] >= 3 ? S.ra_pl[j][1] : -1;
	if (S.ra_pl[j][0] != 1 || c < 0 || c >= S.nco || S.coord[c] != j) { S.ra_bad++; return; }
	ml = p3_build_ra(c, mine);
	if (ml != S.ra_len[j] || memcmp(mine, S.ra_pl[j], ml) != 0) { S.ra_bad++; return; }
	S.ra_ok++; S.ra_coord_ok[c] = 1;
}

static void p3_send_ra(int c)
{
	static uint8_t pl[RA_MAX], out[TMSG_MAX];
	uint16_t l = p3_build_ra(c, pl);
	int len = tmsg_build(out, 0, MT_ROLE_ANNOUNCE, TMSG_DEST_ALL, S.round, pl, l);
	if (len > 0) send_all(out, len, (int)P[PK_CONTROL_COPIES]);
}

static void p3_begin(void)
{
	static uint8_t out[TMSG_MAX];
	int x = nidx(S.me), len;
	S.el_len[x] = p3_build_list(S.el_pl[x]); S.el_have[x] = 1;
	len = tmsg_build(out, 0, MT_ELECTION_LIST, TMSG_DEST_ALL, S.round, S.el_pl[x], S.el_len[x]);
	if (len > 0) send_all(out, len, (int)P[PK_CONTROL_COPIES]);
	S.t_el_sent = now(); S.el_state = 1; S.phase = PH_ELECT;
}

static void p3_on_msg(const tmsg *m, uint64_t t)
{
	int j = nidx(m->sender);
	(void)t;
	if (j < 0 || m->round != S.boot_last || (S.phase != PH_BOOT && S.phase != PH_ELECT && S.phase != PH_CLUSTER)) return;
	if (m->type == MT_ELECTION_LIST) {
		if (S.el_have[j] || m->length > EL_MAX) return;
		if (S.el_state >= 2) { S.el_late++; return; }
		memcpy(S.el_pl[j], m->payload, m->length); S.el_len[j] = m->length; S.el_have[j] = 1;
	} else {
		if (S.ra_have[j] || m->length > RA_MAX) return;
		if (S.p3_logged) { S.ra_late++; return; }
		memcpy(S.ra_pl[j], m->payload, m->length); S.ra_len[j] = m->length; S.ra_have[j] = 1;
		if (S.el_state == 2) p3_check_ra(j);
	}
}

static void p3_log(void)
{
	static uint8_t ext[TMSG_MAX_PAYLOAD];
	uint8_t *e = ext; int x, k, nok = 0;
	uint64_t t6 = t_round(S.boot_last + 1);
	for (k = 0; k < S.nco; k++) nok += S.ra_coord_ok[k];
	*e++ = 3; *e++ = (uint8_t)S.el_state; *e++ = (uint8_t)S.el_nactive; *e++ = (uint8_t)S.el_nlists;
	*e++ = (uint8_t)S.el_votes; *e++ = (uint8_t)S.el_other;
	e = wr32(e, S.el_late); e = wr32(e, S.ra_ok); e = wr32(e, S.ra_bad); *e++ = (uint8_t)nok;
	e = wr32(e, (uint32_t)(int32_t)(((int64_t)S.t_el_sent - (int64_t)t6) / (int64_t)S.ms));
	e = wr32(e, (uint32_t)(int32_t)(((int64_t)S.t_el_done - (int64_t)t6) / (int64_t)S.ms));
	e = wr32(e, (uint32_t)(int32_t)(((int64_t)now() - (int64_t)t6) / (int64_t)S.ms));
	*e++ = (uint8_t)S.my_role; *e++ = (uint8_t)(S.my_cluster < 0 ? 0xFF : S.my_cluster);
	e = wr16(e, S.el_adopt_len); memcpy(e, S.el_adopt, S.el_adopt_len); e += S.el_adopt_len;
	*e++ = (uint8_t)S.n;
	for (x = 0; x < S.n; x++) {
		e = wr16(e, S.id[x]); *e++ = S.status[x]; *e++ = S.nbad[x];
		*e++ = (uint8_t)(S.cap[x] * 100.0f + 0.5f); e = wr16(e, (uint16_t)(S.trust[x] * 1000.0f + 0.5f));
	}
	*e++ = S.el_tries; *e++ = (uint8_t)S.boot_last;                     /* P5k */
	tparams_log_send_ext(S.boot_last + 1, (uint8_t)S.my_role, ext, (uint16_t)(e - ext));
	S.p3_logged = 1;
}

static void p3_poll(uint64_t t)
{
	int x, y, best = -1, bv = 0;
	if (S.p3_logged) return;
	if (S.el_state == 1) {
		int na = 0, nl = 0;
		for (x = 0; x < S.n; x++) if (S.status[x] == 1) { na++; nl += S.el_have[x]; }
		if (nl < na && t < S.t_el_sent + (uint64_t)P[PK_P2_OUTCOME_MS] * S.ms) return;
		/* decision P3c: the list sent identically by more than half of the ACTIVE nodes */
		for (x = 0; x < S.n; x++) {
			int v = 0;
			if (S.status[x] != 1 || !S.el_have[x]) continue;
			for (y = 0; y < S.n; y++)
				if (S.status[y] == 1 && S.el_have[y] && S.el_len[y] == S.el_len[x] && memcmp(S.el_pl[y], S.el_pl[x], S.el_len[x]) == 0) v++;
			if (v > bv) { bv = v; best = x; }
		}
		S.el_nactive = na; S.el_nlists = nl; S.el_votes = bv; S.t_el_done = t;
		/* user 2026-12-14: an adopted list with no coordinator is a failed election too */
		if ((best < 0 || 2 * bv <= na || p3_parse(S.el_pl[best], S.el_len[best]) != 0 || S.nco == 0) && S.el_tries < P[PK_EL_MAX_TRIES]) {
			/* P5k (user, A): no list from more than half of the ACTIVE boards: one more
			 * all-against-all round, then the election again. The round after the failed
			 * election has already begun (the election takes the round after the last boot
			 * round, P4a), so the extra round is the one after it: boot_last + 2. */
			S.el_tries++;
			S.boot_last += 2; tmsg_set_boot_last(S.boot_last);
			memset(S.el_have, 0, sizeof S.el_have); memset(S.el_len, 0, sizeof S.el_len);
			memset(S.ra_have, 0, sizeof S.ra_have); memset(S.ra_done, 0, sizeof S.ra_done); memset(S.ra_coord_ok, 0, sizeof S.ra_coord_ok);
			S.el_state = 0; S.el_other = 0; S.el_adopt_len = 0; S.my_role = ROLE_NONE; S.my_cluster = -1; S.nco = 0;
			S.phase = PH_BOOT; S.p2_judged = S.p2_coll = S.p2_done = (int)S.boot_last - 1;
			p2_begin_round(S.boot_last);
			return;
		}
		if (best < 0 || 2 * bv <= na || S.nco == 0 || p3_parse(S.el_pl[best], S.el_len[best]) != 0) {
			S.el_state = 3; S.my_role = ROLE_NONE; S.my_cluster = -1;
			p3_log(); S.phase = PH_BOOT_DONE;
			return;
		}
		x = nidx(S.me);
		S.el_other = !(S.el_len[best] == S.el_len[x] && memcmp(S.el_pl[best], S.el_pl[x], S.el_len[x]) == 0);
		memcpy(S.el_adopt, S.el_pl[best], S.el_len[best]); S.el_adopt_len = S.el_len[best];
		S.el_state = 2; S.phase = PH_CLUSTER;
		if (S.my_role == ROLE_COORD && S.my_cluster < 4) {                  /* test hooks by role (P5a) */
			uint32_t hk = (P[PK_ROLE_HOOKS] >> (8 * S.my_cluster)) & 0xFF;
			if (hk) S.attack = hk;
		}
		if (S.my_role == ROLE_COORD) p3_send_ra(S.my_cluster);
		if (S.attack == ATTACK_FAKE_ROLE && S.my_role != ROLE_COORD && S.nco) p3_send_ra(0);   /* test hook */
		if (S.my_role == ROLE_COORD) S.ra_coord_ok[S.my_cluster] = 1;
		for (y = 0; y < S.n; y++) if (S.ra_have[y] && !S.ra_done[y]) p3_check_ra(y);
		S.t_ra_deadline = t + (uint64_t)P[PK_P2_OUTCOME_MS] * S.ms;
	}
	if (S.el_state == 2) {
		int nok = 0, k;
		for (k = 0; k < S.nco; k++) nok += S.ra_coord_ok[k];
		(void)nok;
		if (t >= S.t_ra_deadline) p3_log();   /* at the deadline: ROLE_ANNOUNCEs sent after the adoption (also false ones) are checked too */
	}
}

/* ---- block P4-1: work rounds (spec 10, 11, 12; decisions P4a-P4c) ---------------------
 * Round r >= boot_rounds + 1 runs from T(r) = t_round(r + 1) (P4a: one round left to the
 * election) for round_ms; op_rounds rounds, then the board stops (test length).
 * Coordinator of cluster c, at T(r):
 *   - workers = ACTIVE nodes of the cluster, by ID; quota 8 / 5 / 2 by capability
 *     (cap_strong_min, cap_medium_min);
 *   - tasks n = 1, 2, ...: candidate pairs = pairs (in ID order) of workers with quota
 *     left that do not lower the tasks still possible, min(total / 2, total - max);
 *     pair = SHA-256(round u32 | coordinator u16 | n u32) first 8 bytes mod candidates (P4b);
 *   - 1 hidden challenge per worker, at a random position among its items; the answer is
 *     computed before it is sent (spec 6.1);
 *   - WORK (one per item): item u32 | kind u8 | size u32 | seed u64 (item = opaque id,
 *     seed per 7j: only the coordinator knows it in advance);
 *   - RESULT: item u32 | flags u8 (1 = refusal) | len u16 | data; valid if right, within
 *     timeout_ms of the WORK, signed (spec 6.3);
 *   - redundancy (spec 11.1): same results -> valid, both positive; different -> third
 *     worker = SHA-256(round | coordinator | n | "third") mod remaining workers (ID order),
 *     majority 2 vs 1; all three different -> the coordinator computes, anomaly, no
 *     penalty; a worker that does not answer in time -> negative, the task goes to the
 *     third worker; no third worker -> the coordinator computes and decides (spec 11.4);
 *   - end of round: b_task / b_challenge updated once (P4c-1), b, trust, bad rounds
 *     (exclusion, P3a), high rounds; LOG line (ext ver 4) with the pairs, so the PC can
 *     redo the hashes.
 * Heartbeat (spec 10.2, 7c): worker -> coordinator and coordinator -> worker every hb_ms;
 *   worker HB: seq u32 | items_rx u32 | done u32 | refused u32 | hb_sent u32;
 *   coordinator HB: seq u32 (the round is in the header). Missed = nothing within
 *   hb_ms + hb_tolerance_ms; hb_missed_fail in a row -> FAILED (counted, P5 acts on it).
 * CHECK (P4-2a, 7d): replaces the coordinator's 4th HB of the round to each worker
 *   (counted by the worker as an HB). Kind by round: (round - first) mod 3 = ECHO,
 *   TIMESTAMP, SELF-REPORT. CHECK: id u32 | kind u8 | ECHO bytes; CHECK_REPLY: id u32 |
 *   kind u8 | ECHO bytes, or timer u64, or items_rx | done | refused | hb_sent (u32 each,
 *   since the first work round). Valid: ECHO identical; TIMESTAMP above the last value
 *   seen (or the ANNOUNCE one) and rate within ts_rate_tolerance of the coordinator's
 *   timer since the ANNOUNCE (P1b); SELF-REPORT equal to the coordinator's records, HB
 *   within 1. Answer later than the timeout or none -> missing. A failed or missing
 *   CHECK makes b_challenge negative for the round.
 * Refusals (P4-2b..d): a worker refuses a WORK at once when the queue is full or its
 *   estimate (time since the WORK arrived + queued items + this one, each at the
 *   longest time it measured for that kind) is above 80% of the timeout. Quota = class
 *   quota x (1 - refused / items over the last 10 rounds), rounded down, minimum 1.
 *   A round with a refusal while refusals are above 20% of the window -> b_task
 *   negative. A refused challenge is a refusal, not a failed challenge. */
#define OPW   8                    /* workers per cluster */
#define OPIT  64                   /* items per round (tasks x 2-3 + challenges) */
#define OPTK  32                   /* tasks per round */
enum { IT_SENT = 0, IT_ANS = 1, IT_REF = 2, IT_LATE = 3 };
enum { CH_NONE = 0, CH_OK = 1, CH_WRONG = 2, CH_MISSING = 3, CH_REFUSED = 4 };
enum { TK_OPEN = 0, TK_VALID = 1, TK_ANOMALY = 2, TK_UNRESOLVED = 3 };
enum { CK_NONE = 0, CK_SENT = 1, CK_OK = 2, CK_FAIL = 3, CK_MISSING = 4 };
enum { CKW_DATA = 1, CKW_DONE = 2, CKW_REFUSED = 4, CKW_HB = 8, CKW_NOT_INCREASING = 16, CKW_RATE = 32 };
#define OPWIN 10                   /* refusal window, rounds (spec 10.4) */
/* Block P4-3 (spec 12.6, 13.2, 13.3, 13.5; decisions P4-3a..f):
 *   - PEER_HB: seq u32, every hb_ms between the coordinators (round in the header);
 *   - PEER_CHALLENGE (id u32 | kind | size u32 | seed u64) peer_challenge_ms after the round
 *     start to each other coordinator; PEER_ANSWER id u32 | len u16 | data; valid if correct
 *     within timeout_ms;
 *   - SYNC at the end of round r to the coordinators of round r: ver 1 | r u32 | cluster |
 *     nw | nw x row (id u16 | quota | items | refused | out_t | out_c | b_ch f32 | b_task f32 |
 *     trust f32 | nbad | high | status | streak_c | streak_t | last_neg u16) | ntk | ntk x
 *     (a u16 | b u16) | nj | nj x (coordinator u16 | trust f32 | b f32) | candidate list hash 8
 *     (the list computed at the previous deadline);
 *   - deadline sync_deadline_ms after the start of round r+1: SYNC of round r checked
 *     (workers of round r, quotas from the refusal windows, rows recomputed exactly,
 *     DEACTIVATED only with the bad rounds, pairs by the hash rule); missing -> negative;
 *     then the medians of the judges' trusts, the candidate list (P4-3d), the demotions;
 *   - judges (P4-3b): one outcome per round per other coordinator (PEER_CHALLENGE, SYNC),
 *     own b / trust with the worker rules; coordinator trust = median of its judges
 *     (2 judges: the higher; a single judge never demotes);
 *   - demotion (P4-3e): median < demotion_trust -> each other coordinator broadcasts a
 *     ROLE_ANNOUNCE ver 2: 2 | effective round u32 | cluster | old u16 | new u16 | new's
 *     old cluster | nco x (coordinator u16 | trust f32 | b f32) | rows of the cluster after
 *     the change (id u16 | b_ch f32 | b_task f32 | trust f32 | streak_c | streak_t | nbad |
 *     high | last_neg u16 | window items 10 | window refused 10); a board applies it at the
 *     start of the effective round when 2 identical ones came from current coordinators.
 *     The demoted coordinator becomes a worker of its cluster with the judges' median b
 *     and trust; the promoted one takes the rows of its new cluster from the announcement
 *     and checks the other coordinators' SYNC rows from their first SYNC on.
 *   Worker counters for the SELF-REPORT restart when the cluster gets a new coordinator. */
#define OPC      4                 /* clusters */
#define SYNC_MAX 520                /* P6-23: + audit verdicts */
#define SYROW    30                /* P6-20: + hbad u16; P6-21: + hneg u16 */
#define CHG_MAX  400
#define CHROW    44                /* P6-20: + hbad u16; P6-21: + hneg u16 */
#define PRF_MAX  (TMSG_HDR + 7 + 40 + 13 + TMSG_SIG)   /* P6-23: a signed RESULT kept as a proof */
#define AUMAX    4                 /* P6-23: audits / verdicts per round */
enum { PC_NONE = 0, PC_SENT = 1, PC_OK = 2, PC_WRONG = 3, PC_MISSING = 4 };
enum { SY_NONE = 0, SY_OK = 1, SY_FAIL = 2, SY_MISSING = 3, SY_UNCHECKED = 4 };
enum { SYW_FORM = 1, SYW_PAIRS = 2, SYW_QUOTA = 4, SYW_ROW = 8, SYW_STATUS = 16, SYW_WORKERS = 32 };

static struct {
	int on, done; uint32_t r, last; uint64_t t_next_hb; uint32_t hb_seq;
	/* coordinator */
	int nw, w[OPW], quota[OPW];
	struct { uint32_t id; int k, task; uint8_t kind, isch, st, rlen; uint32_t size; uint64_t seed, t_sent, t_res; uint8_t res[40];
	         uint8_t wrong; uint16_t rawlen; uint8_t raw[PRF_MAX]; } it[OPIT];   /* P6-23: wrong answer, the signed RESULT */
	int nit;
	struct { int a, b, c, ia, ib, ic; uint8_t st, self, acc; uint8_t pch, pelen; uint8_t pexp[40]; } tk[OPTK];   /* acc (P6 metrics): bit 0/1/2 = result of a/b/c accepted; P6-24: pch = paired challenge, its expected answer */
	uint8_t pcaught[MAXN]; uint8_t pch_n, pch_caught;
	uint8_t slow[OPW]; uint8_t nslow;                                      /* P6-25: slow this round */                     /* P6-24: caught this round by a paired challenge */
	int ntk;
	uint8_t ch_exp[OPW][40], ch_elen[OPW], ch_st[OPW];
	int t_valid[OPW], t_neg[OPW], t_items[OPW], refused[OPW]; uint32_t rmax_us[OPW];
	uint8_t out_t[OPW], out_c[OPW];
	int thirds, selfc, anomalies, unresolved; uint32_t t_assign_us;
	uint64_t hb_last[MAXN]; uint8_t hb_missed[MAXN]; uint16_t hb_rx[MAXN]; uint8_t high[MAXN];
	int streak_t[MAXN];
	/* coordinator: CHECK of the round (P4-2a) */
	uint8_t ck_kind, ck_st[OPW], ck_why[OPW]; uint32_t ck_id[OPW], ck_rtt_us[OPW]; int32_t ck_val[OPW]; uint64_t ck_seed[OPW], ck_t[OPW];
	/* coordinator: records since the first work round, per node (SELF-REPORT) */
	uint32_t sent_c[MAXN], res_c[MAXN], ref_c[MAXN], hbrx_c[MAXN]; uint64_t ts_last[MAXN];
	/* coordinator: refusal window (P4-2c) */
	uint8_t w_items[MAXN][OPWIN], w_ref[MAXN][OPWIN]; uint16_t win_items[OPW], win_ref[OPW]; uint8_t ref_over[OPW];
	/* worker */
	struct { uint32_t id, r; uint8_t kind, hit; uint32_t size; uint64_t seed, t; } q[OPIT];
	int qh, qt; uint32_t items_rx, items_done, refused_n, refused_est, hb_tx, work_bad; uint32_t proc_max_us;
	uint32_t est_us[8]; uint16_t ck_rx;
	/* P4-3: coordinators */
	struct { uint32_t r; int nco, coord[OPC]; int8_t clu[MAXN]; uint8_t status[MAXN]; } snap[2];
	uint64_t peer_last[MAXN]; uint8_t peer_missed[MAXN], peer_rx[MAXN];
	uint8_t pc_st[MAXN], pc_exp[MAXN][40], pc_elen[MAXN]; uint32_t pc_id[MAXN], pc_rtt_us[MAXN]; uint64_t pc_t[MAXN];
	float jb[MAXN], jtr[MAXN]; int jstreak[MAXN]; uint8_t jinit[MAXN], jout[MAXN];
	float jt_recv[MAXN][MAXN], jb_recv[MAXN][MAXN]; uint8_t jt_have[MAXN][MAXN];
	float med_t[MAXN], med_b[MAXN]; uint8_t med_n[MAXN];
	uint8_t sync_have[MAXN], sync_st[MAXN], sync_why[MAXN], sync_fresh[MAXN]; uint16_t sync_len[MAXN]; uint32_t sync_r[MAXN];
	uint8_t sync_pl[MAXN][SYNC_MAX];
	uint16_t last_neg[MAXN];
	int dl_done, pc_done; uint32_t sync_unchecked, sync_late;
	uint8_t cand_hash[8], cand_valid; int ncand; uint16_t cand_first[4]; uint32_t cand_mismatch, cand_compared;
	/* P4-3e: changes of coordinator */
	uint8_t chg_have[MAXN][OPC]; uint16_t chg_len[MAXN][OPC]; uint8_t chg_pl[MAXN][OPC][CHG_MAX];
	uint8_t chg_ready[OPC], chg_sent[OPC]; uint32_t chg_eff[OPC]; uint16_t chg_alen[OPC]; uint8_t chg_apl[OPC][CHG_MAX];
	int n_ann, n_applied; struct { uint16_t r, old, nw; uint8_t c; } chg_log[4]; uint32_t chg_bad;
	int nwait, wait_d; uint32_t wait_us;     /* promoted: waits for the SYNC of the previous coordinator before its first WORKs */
	uint64_t coord_hb_last; uint16_t coord_hb_rx; uint8_t coord_missed;
	/* P5e / P5f: FAILED workers and (re)admission */
	uint8_t n_failed;                                  /* coordinator: workers declared FAILED this round */
	struct { int x, resp, sent, judged, active; uint64_t t0; uint8_t valid; } ja;
	/* P5i: transfers of the late board to the answering coordinator, and the capability measured */
	struct { uint64_t t_first, t_last; uint32_t bytes_after_first; uint8_t got, n, next, broken, started; } jx[3];
	int jx_sent; uint64_t jx_t0;
	uint16_t lj_id; uint8_t lj_cap, lj_ncpu, lj_nbw; uint16_t lj_cpu; uint32_t lj_bw;
	uint16_t lj_cpu_mine; uint8_t lj_refused;   /* dev choice 3: my own CPU_norm of the late board; admissions I refused */   /* coordinator: the admission in progress */
	struct { int x, c; uint32_t eff; } pend[4]; int npend;                       /* admissions applied at round eff */
	struct { uint16_t id, resp; uint8_t valid, pass, mine; } alog[2]; int nalog; /* admissions decided this round (LOG) */
	uint16_t join_rx, join_ignored;
	uint8_t ban_pend[MAXN];
	uint8_t fail_now[MAXN];      /* declared FAILED in this round: the SYNC row says it (bit 7 of the status), also if excluded too */
	/* P5h: round alignment; 14.1: deaths seen */
	uint32_t peer_round[MAXN]; uint64_t peer_round_t[MAXN];
	uint8_t align_n, dead_seen; uint32_t align_us; uint16_t ahead_ignored; uint64_t t_ahead;
	int js; uint64_t js_next; int js_nreq; uint16_t js_resp; uint32_t js_eff, join_first; uint8_t js_valid;   /* joiner */
	/* P6-23: cross-cluster audit. Every coordinator: round of the accusation under audit per row,
	 * last verdict per worker, accuser to judge negative this round. Coordinator: last 2 proofs per
	 * worker. Auditor: audits in progress, verdicts for the next SYNC. Worker: audit items to answer */
	uint32_t acr[MAXN], av_as[MAXN]; uint8_t av_pass[MAXN], aud_neg[MAXN];
	uint8_t prf[MAXN][2][PRF_MAX]; uint16_t prf_len[MAXN][2]; uint8_t prf_n[MAXN];
	struct { int x, acc, nit, nok, ndone, nvalid; uint32_t as; uint64_t t0, t1, tl; uint8_t done, sr; uint32_t sr_id;
	         struct { uint32_t id, size; uint64_t seed; uint8_t kind, elen, st; uint8_t exp[40]; } it[4]; } au[AUMAX];
	int nau; uint16_t au_bad;
	struct { uint16_t x, acc; uint32_t as; uint8_t pass, nvalid, nok, nsent, sr; uint16_t t_ms, lim_ms; } vo[AUMAX]; int nvo;
	struct { uint16_t x, aud; uint8_t np; } arq[AUMAX]; int narq;
	struct { uint16_t x; uint8_t res; } adec[8]; int ndec;
	struct { uint32_t id; int to; uint8_t used; } aq[4];
	uint32_t arx[MAXN], adone[MAXN];   /* P6-23 bis (B): worker, audit items received from / answered to each coordinator */
	uint32_t asent[MAXN], ares[MAXN];  /* P6-23 bis (B): auditor, audit items sent to / answered by each worker */
} O;
static int op_running(void) { return O.on; }

static void src_ban_ids(uint16_t a, uint16_t b)
{
	uint16_t ids[2]; int k;
	ids[0] = a; ids[1] = b;
	for (k = 0; k < 2; k++) {
		int x = nidx(ids[k]);
		if (x < 0) continue;
		S.banned[x] = 1;
		if (O.on) O.ban_pend[x] = 1;                         /* deactivated from the next round (P5j) */
	}
}

static uint64_t op_t(uint32_t r) { return t_round(r + 1); }       /* P4a */
/* P6 attackers (P6-1: honest in rounds 0..boot_last, attack only in the work rounds, O.on;
 * P6-2: one draw per item received from splitmix64(attack_seed, ID); the attacker cannot tell a
 * hidden challenge from a task, the draw decides the strategy, never the outcome of a check).
 * attack_param low byte = rate in % of the items hit (0 = 100). */
static struct {
	splitmix64 g; int seeded;
	uint32_t hits_r, hits;                  /* items hit this round / since the start of the work */
	uint32_t onoff_r;                       /* on-off: first round it attacked as coordinator (0 = never);
	                                         * slanderer: first round in bits 0-15, victim ID in bits 16-31 */
	int sl_x;                               /* slanderer: victim index + 1 (0 = none) */
	float best; int bstreak, rnd_on, prev_on, n_on;   /* P6-11/12: own b estimate (public rules, worst case), this/previous round attacked, attack rounds in the cycle */
	uint32_t est_r;                         /* last round the estimate was updated */
	struct { uint64_t due, h, t; uint32_t id, r; uint8_t used, rl, res[40]; } def[OPIT];   /* delay / collusion: answers held */
	struct { uint64_t h, t; } ph[OPIT]; uint32_t nph;   /* collusion: task hashes received from the accomplice (ring) */
	uint32_t col_lag_ms;                    /* collusion: max time from my receipt of an item to the match (ms) */
} A;
static int p6_worker_attack(void) { return S.attack == ATTACK_SABOTAGE || S.attack == ATTACK_FREELOAD || S.attack == ATTACK_DELAY ||
	                                     S.attack == ATTACK_UNDER || S.attack == ATTACK_ONOFF4 || S.attack == ATTACK_DELAY_LIMIT; }
static uint32_t p6_rand(void)
{
	if (!A.seeded) { sm64_seed(&A.g, ((uint64_t)P[PK_ATTACK_SEED] << 16) ^ (uint64_t)S.me ^ 0xA77AC4ull << 40); A.seeded = 1; }
	return sm64_next32(&A.g);
}
static int p6_draw(void)
{
	uint32_t rate = S.attack_param & 0xFF;
	if (!rate || rate > 100) rate = 100;
	return p6_rand() % 100u < rate;
}
static void p6_rp_reset(void);
static void op_reset(void) { memset(&O, 0, sizeof O); memset(&A, 0, sizeof A); p6_rp_reset(); }
/* P6-6 (user, A): the on-off attacks from the round after it became coordinator (elected or
 * promoted): it drops its workers' results (they end as timeouts in its own consistent SYNC)
 * and, as judge, gives trust 0 to the other coordinators */
static int p6_onoff_on(void) { return S.attack == ATTACK_ONOFF && S.my_role == ROLE_COORD && A.onoff_r && O.r >= A.onoff_r; }
/* P6-13 (user, A): the slanderer, as coordinator, chooses its victim once (the strong worker of
 * its cluster, its natural successor) and drops its results: they end as timeouts, negative
 * outcomes in its own consistent SYNC */
static void p6_slander_pick(uint32_t r)
{
	int x, v = -1;
	if (S.attack != ATTACK_SLANDER || S.my_role != ROLE_COORD || A.sl_x) return;
	for (x = 0; x < S.n; x++) {
		if (S.status[x] != 1 || S.clu[x] != S.my_cluster || S.id[x] == S.me) continue;
		if (v < 0 || (p3_class(x) == 2 && (p3_class(v) < 2 || S.id[x] < S.id[v])) ||
		    (p3_class(v) < 2 && p3_class(x) < 2 && S.cap[x] > S.cap[v])) v = x;
	}
	if (v < 0) return;
	A.sl_x = v + 1; A.onoff_r = (r & 0xFFFF) | (uint32_t)S.id[v] << 16;
}
static int p6_slander_drop(int x) { return S.attack == ATTACK_SLANDER && S.my_role == ROLE_COORD && O.on && A.sl_x && x == A.sl_x - 1; }
/* P6-14 (user, A): collusion. On each item received in the work rounds the accomplice sends the
 * other a unicast MT_TEST "CL" | hash of the task data (kind, size, seed). The two items of one
 * task carry the same data, so equal hashes = paired together: both send the same wrong result
 * (first byte XOR 0xA5) and the third worker is never asked. Without a match the right result is
 * held until 90 % of timeout_ms after receipt (waiting for the accomplice's hash), then sent. */
static uint64_t p6_col_hash(uint8_t kind, uint32_t size, uint64_t seed)
{
	uint64_t z = seed ^ ((uint64_t)kind << 56) ^ ((uint64_t)size << 24) ^ 0xC011u;
	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull; z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
	return z ^ (z >> 31);
}
static int p6_col_partner(void)
{
	return S.attack == ATTACK_COLLUSION && O.on && S.my_role == ROLE_WORKER ? nidx((uint16_t)(S.attack_param >> 24 & 0xFF)) : -1;
}
static int p6_col_seen(uint64_t h, uint64_t t)
{
	uint32_t k;
	for (k = 0; k < OPIT; k++) if (A.ph[k].t && A.ph[k].h == h && t - A.ph[k].t < 2000ull * S.ms) { A.ph[k].t = 0; return 1; }
	return 0;
}
static void p6_col_corrupt(uint8_t *res, int rl, uint64_t t_rx)
{
	uint32_t ms = (uint32_t)((now() - t_rx) / S.ms);
	if (rl) res[0] ^= 0xA5;
	A.hits_r++; A.hits++;
	if (ms > A.col_lag_ms) A.col_lag_ms = ms;
}
/* P6-17 (user, A): network replay. Every RESULT / CHECK_REPLY sent in the work rounds is kept
 * and sent again, byte-identical, 1 s, 1 round and 10 rounds later (to the same address) */
#define RPN 512
static struct { uint64_t due[3]; uint32_t ip; uint16_t len; uint8_t left, d[TMSG_MAX]; } RP[RPN];
static uint32_t rp_n, rp_lost, rp_sent;
static void p6_rp_keep(uint32_t ip, const uint8_t *pkt, int len)
{
	uint64_t t = now(), rd = op_t(O.r + 1) - op_t(O.r);
	int k = (int)(rp_n++ % RPN);
	if (S.attack != ATTACK_REPLAY || !O.on || len <= 0) return;
	if (len > (int)sizeof RP[0].d) { rp_lost += 3; return; }
	if (RP[k].left) rp_lost += RP[k].left;                               /* ring full: copies not sent */
	RP[k].due[0] = t + 1000ull * S.ms; RP[k].due[1] = t + rd; RP[k].due[2] = t + 10u * rd;
	RP[k].ip = ip; RP[k].len = (uint16_t)len; RP[k].left = 7; memcpy(RP[k].d, pkt, (size_t)len);
}
/* note 2026-12-16 (user, B): the ring is cleared at every run start, like O and A; before, copies still
 * pending at the end of a run were sent with the old run_id in the next replay run */
static void p6_rp_reset(void) { memset(RP, 0, sizeof RP); rp_n = rp_lost = rp_sent = 0; }
static void p6_rp_due(uint64_t t)
{
	int k, j;
	if (S.attack != ATTACK_REPLAY) return;
	for (k = 0; k < RPN; k++)
		for (j = 0; j < 3; j++)
			if (RP[k].left >> j & 1 && t >= RP[k].due[j]) {
				RP[k].left &= (uint8_t)~(1u << j);
				send_ip(RP[k].ip, RP[k].d, RP[k].len); rp_sent++; A.hits_r++; A.hits++;
			}
}
static void op_send_result(uint32_t id, uint32_t r, const uint8_t *res, int rl);
static void p6_col_on_msg(const tmsg *m, uint64_t t)
{
	int k, px = p6_col_partner();
	uint64_t h;
	if (px < 0 || nidx(m->sender) != px || m->length != 10 || m->payload[0] != 'C' || m->payload[1] != 'L') return;
	h = rd64(m->payload + 2);
	for (k = 0; k < OPIT; k++)
		if (A.def[k].used && A.def[k].h == h) {                   /* my answer is held: paired, send it wrong now */
			A.def[k].used = 0; p6_col_corrupt(A.def[k].res, A.def[k].rl, A.def[k].t);
			op_send_result(A.def[k].id, A.def[k].r, A.def[k].res, A.def[k].rl);
			return;
		}
	A.ph[A.nph % OPIT].h = h; A.ph[A.nph % OPIT].t = t; A.nph++;
}
static void p6_col_tell(uint64_t h)
{
	static uint8_t pl[10], out[TMSG_MAX]; int len, px = p6_col_partner();
	if (px < 0) return;
	pl[0] = 'C'; pl[1] = 'L'; wr64(pl + 2, h);
	len = tmsg_build(out, 0, MT_TEST, S.id[px], S.round, pl, 10);
	if (len > 0) send_ip(S.ip[px], out, len);
}
static int wk_result_len(int kind) { return kind == WK_RANGE ? 12 : kind == WK_SEQUENCE ? 40 : 32; }
static void op_align(uint64_t t);

static int op_class_quota(int x)
{
	if (S.cap[x] >= P[PK_CAP_STRONG_MIN] / 1000.0f) return (int)P[PK_TASKS_STRONG];
	if (S.cap[x] >= P[PK_CAP_MEDIUM_MIN] / 1000.0f) return (int)P[PK_TASKS_MEDIUM];
	return (int)P[PK_TASKS_WEAK];
}

/* P4-2c: class quota x (1 - refusal rate over the last OPWIN rounds), rounded down, minimum 1 */
static int op_quota(int x)
{
	int q = op_class_quota(x), j, it = 0, rf = 0;
	for (j = 0; j < OPWIN; j++) { it += O.w_items[x][j]; rf += O.w_ref[x][j]; }
	if (it > 0 && rf > 0) { q = q * (it - rf) / it; if (q < 1) q = 1; }
	return q;
}

static uint16_t op_milli(float v) { return (uint16_t)(v * 1000.0f + 0.5f); }
/* b and trust travel bit-exact between coordinators (IEEE 754 single): every copy of the table
 * stays identical. Measured 2026-12-13: with values rounded to 1/1000 the promoted coordinator's
 * copy drifted by 0.001 after a few rounds (row checks failed, candidate order changed) */
static uint8_t *wrf(uint8_t *p, float v) { uint32_t u; memcpy(&u, &v, 4); return wr32(p, u); }
static float rdf(const uint8_t *p) { uint32_t u = rd32(p); float v; memcpy(&v, &u, 4); return v; }
static uint32_t fbits(float v) { uint32_t u; memcpy(&u, &v, 4); return u; }
static int op_is_coord(int x) { return x >= 0 && S.clu[x] >= 0 && S.clu[x] < S.nco && S.coord[(int)S.clu[x]] == x; }

static uint64_t op_hash_c(uint32_t r, uint16_t cid, uint32_t n, int third)
{
	uint8_t in[16], h[32]; int l = 10;
	wr32(in, r); wr16(in + 4, cid); wr32(in + 6, n);
	if (third) { memcpy(in + 10, "third", 5); l = 15; }
	sha256(in, (size_t)l, h);
	return rd64(h);
}
static uint64_t op_hash(uint32_t r, uint32_t n, int third) { return op_hash_c(r, S.me, n, third); }

/* most tasks the quotas still allow: min(total / 2, total - largest quota) */
static int op_pairable(const int *q, int n)
{
	int i, tot = 0, mx = 0;
	for (i = 0; i < n; i++) { tot += q[i]; if (q[i] > mx) mx = q[i]; }
	return tot / 2 < tot - mx ? tot / 2 : tot - mx;
}

static int op_worker_k(int x) { int k; for (k = 0; k < O.nw; k++) if (O.w[k] == x) return k; return -1; }

/* P4b: pairs by the public hash among the candidate pairs (q is consumed); also used to
 * check another coordinator's SYNC (P4-3c) */
static int op_pairs(int *q, int nw, uint32_t r, uint16_t cid, int *ta, int *tb, int max)
{
	int nt = 0, n = 0;
	while (nt < max) {
		int ca[OPW * OPW / 2], cb[OPW * OPW / 2], nc = 0, a, b, i, can = op_pairable(q, nw);
		/* candidate = a pair that does not lower the number of tasks still possible.
		 * Measured 2026-12-13: the first rule (2 max <= total) gave 0 tasks to a cluster
		 * left with 2 workers of quotas 8 and 5 */
		for (a = 0; a < nw; a++) for (b = a + 1; b < nw; b++) {
			if (q[a] <= 0 || q[b] <= 0) continue;
			q[a]--; q[b]--;
			if (op_pairable(q, nw) == can - 1) { ca[nc] = a; cb[nc] = b; nc++; }
			q[a]++; q[b]++;
		}
		if (!nc) break;
		n++;
		i = (int)(op_hash_c(r, cid, (uint32_t)n, 0) % (uint64_t)nc);
		q[ca[i]]--; q[cb[i]]--;
		ta[nt] = ca[i]; tb[nt] = cb[i]; nt++;
	}
	return nt;
}

static int op_new_item(int k, int task, int isch)
{
	uint8_t in[16], h[32]; int i = O.nit;
	if (O.nit >= OPIT) return -1;
	wr32(in, S.round); wr16(in + 4, S.id[O.w[k]]); wr16(in + 6, (uint16_t)i); wr64(in + 8, now());
	keys_prf(0, in, sizeof in, h);                     /* 7j: random part only the coordinator knows */
	memset(&O.it[i], 0, sizeof O.it[i]);
	O.it[i].id = rd32(h); O.it[i].k = k; O.it[i].task = task; O.it[i].isch = (uint8_t)isch;
	O.it[i].seed = rd64(h + 8); O.it[i].kind = (uint8_t)(1 + h[16] % 5); O.it[i].size = task_size(O.it[i].kind);
	O.nit++;
	return i;
}

static void op_send_item(int i)
{
	static uint8_t pl[32], out[TMSG_MAX];
	uint8_t *p = pl; int len;
	p = wr32(p, O.it[i].id); *p++ = O.it[i].kind; p = wr32(p, O.it[i].size); p = wr64(p, O.it[i].seed);
	len = tmsg_build(out, 0, MT_WORK, S.id[O.w[O.it[i].k]], S.round, pl, (uint16_t)(p - pl));
	O.it[i].t_sent = now(); O.it[i].st = IT_SENT; O.t_items[O.it[i].k]++; O.sent_c[O.w[O.it[i].k]]++;
	if (len > 0) send_ip(S.ip[O.w[O.it[i].k]], out, len);
}

/* the coordinator computes a result itself (expected answer of a challenge, or a decision) */
static int op_compute(uint8_t kind, uint32_t size, uint64_t seed, uint8_t *out)
{
	int rl; uint64_t t0 = now();
	if (wk_generate(kind, size, seed) != 0 || (rl = wk_compute(kind, size, out)) <= 0 || rl > 40) return -1;
	if (now() - t0 > S.job_max) S.job_max = now() - t0;
	return rl;
}

static void op_begin_coord(void)
{
	int k, i, j, q[OPW], x, pos[OPW], cnt[OPW];
	uint64_t t0 = now();
	O.nw = 0; O.nit = 0; O.ntk = 0; O.thirds = O.selfc = O.anomalies = O.unresolved = 0; O.ck_kind = 0; O.pch_n = O.pch_caught = 0; O.nslow = 0; memset(O.slow, 0, sizeof O.slow);
	for (x = 0; x < S.n && O.nw < OPW; x++)
		if (S.status[x] == 1 && S.clu[x] == S.my_cluster && S.coord[S.my_cluster] != x) O.w[O.nw++] = x;   /* index order = ID order */
	for (k = 0; k < O.nw; k++) {
		O.quota[k] = q[k] = op_quota(O.w[k]);
		if (!O.hb_last[O.w[k]]) O.hb_last[O.w[k]] = t0;                 /* HB missing counted from the round start */
		O.t_valid[k] = O.t_neg[k] = O.t_items[k] = O.refused[k] = 0; O.rmax_us[k] = 0;
		O.ck_st[k] = CK_NONE; O.ck_why[k] = 0; O.ck_val[k] = 0; O.ck_rtt_us[k] = 0; O.ref_over[k] = 0;
		O.ch_st[k] = CH_NONE; O.out_t[k] = O.out_c[k] = 0; cnt[k] = 0;
	}
	/* P4b: pairs by the public hash among the feasible ones */
	{
		int ta[OPTK], tb[OPTK], nt = op_pairs(q, O.nw, S.round, S.me, ta, tb, OPTK);
		for (j = 0; j < nt; j++) {
			memset(&O.tk[O.ntk], 0, sizeof O.tk[0]);
			O.tk[O.ntk].a = ta[j]; O.tk[O.ntk].b = tb[j]; O.tk[O.ntk].c = -1; O.tk[O.ntk].ic = -1;
			O.ntk++;
		}
	}
	/* items: the same task data for both workers of a pair (same seed) */
	for (j = 0; j < O.ntk; j++) {
		int ia = op_new_item(O.tk[j].a, j, 0), ib = op_new_item(O.tk[j].b, j, 0);
		if (ia < 0 || ib < 0) break;
		O.it[ib].kind = O.it[ia].kind; O.it[ib].size = O.it[ia].size; O.it[ib].seed = O.it[ia].seed;
		O.tk[j].ia = ia; O.tk[j].ib = ib;
		cnt[O.tk[j].a]++; cnt[O.tk[j].b]++;
		if (P[PK_PHASE3_PAIR_CHALLENGE] && P[PK_PAIR_CHALLENGE]) {        /* P6-24 (user, B): 1 in pair_challenge, by a draw only I know */
			uint8_t in[16], h[32]; int rl;
			wr32(in, S.round); wr16(in + 4, S.me); wr16(in + 6, 0xBC24); wr32(in + 8, (uint32_t)j); wr32(in + 12, O.it[ia].id);
			keys_prf(0, in, sizeof in, h);
			if (rd32(h) % P[PK_PAIR_CHALLENGE] == 0 && (rl = op_compute(O.it[ia].kind, O.it[ia].size, O.it[ia].seed, O.tk[j].pexp)) > 0) {
				O.tk[j].pch = 1; O.tk[j].pelen = (uint8_t)rl; O.pch_n++;
			}
		}
	}
	/* hidden challenge: one per worker, answer computed now */
	for (k = 0; k < O.nw; k++) {
		int ic = op_new_item(k, -1, 1); int rl;
		if (ic < 0) { pos[k] = -1; continue; }
		rl = op_compute(O.it[ic].kind, O.it[ic].size, O.it[ic].seed, O.ch_exp[k]);
		O.ch_elen[k] = (uint8_t)(rl > 0 ? rl : 0);
		pos[k] = (int)(O.it[ic].id % (uint32_t)(cnt[k] + 1));     /* random position among its items */
		O.it[ic].task = -1 - k;                                   /* marks "challenge of worker k" */
	}
	/* send: each worker's items in order (its challenge at pos), round-robin over the workers */
	{
		static int ord[OPW][OPIT]; int no[OPW], sent[OPW], more = 1;
		for (k = 0; k < O.nw; k++) {
			int added = 0; no[k] = 0; sent[k] = 0;
			for (i = 0; i < O.nit; i++) {
				if (O.it[i].isch || O.it[i].k != k) continue;
				if (added == pos[k]) for (j = 0; j < O.nit; j++) if (O.it[j].isch && O.it[j].k == k) ord[k][no[k]++] = j;
				ord[k][no[k]++] = i; added++;
			}
			if (added == pos[k]) for (j = 0; j < O.nit; j++) if (O.it[j].isch && O.it[j].k == k) ord[k][no[k]++] = j;
		}
		while (more) {
			more = 0;
			for (k = 0; k < O.nw; k++) if (sent[k] < no[k]) { op_send_item(ord[k][sent[k]++]); more = 1; }
		}
	}
	O.t_assign_us = (uint32_t)((now() - t0) * 1000000ull / S.cps);
}

static void op_score(int x, int outcome, float *b, int *streak)
{
	if (outcome == 1) {
		float rw;
		(*streak)++;
		rw = (P[PK_REWARD_FIRST] + P[PK_REWARD_STEP] * (*streak - 1)) / 1000.0f;
		if (rw > P[PK_REWARD_MAX] / 1000.0f) rw = P[PK_REWARD_MAX] / 1000.0f;
		*b += rw; if (*b > 1.0f) *b = 1.0f;
	} else if (outcome == 2) {
		*streak = 0;
		*b -= P[PK_PENALTY] / 1000.0f; if (*b < 0.0f) *b = 0.0f;
	}
	(void)x;
}

/* end-of-round update of one row (spec 12.1, P4c-1): the coordinator of the worker, and
 * every other coordinator when it recomputes a SYNC row (P4-3c), run this same code */
/* P6-11 / P6-12 (user, A): the attacker keeps its own b with the public rules (op_score), in the
 * worst case (every round it attacked is caught), starting from 1.0 at the first work round
 * (honest through the boot, P6-1; reward streak taken as 0, which only makes it more careful) */
static void p6_round_plan(uint32_t r)
{
	float pen = P[PK_PENALTY] / 1000.0f, low = P[PK_BAD_ROUND_B] / 1000.0f;
	if (S.attack != ATTACK_UNDER && S.attack != ATTACK_ONOFF4) return;
	if (!A.est_r) { A.best = 1.0f; A.bstreak = 0; }
	else if (r > A.est_r) op_score(0, A.rnd_on ? 2 : 1, &A.best, &A.bstreak);
	A.est_r = r;
	if (S.my_role != ROLE_WORKER) { A.rnd_on = 0; return; }
	if (S.attack == ATTACK_UNDER) { A.rnd_on = A.best - pen >= low; return; }
	if (A.n_on >= 1 && A.n_on < 4) { A.rnd_on = 1; A.n_on++; }             /* inside a burst of 4 */
	else if (A.n_on >= 4) { A.rnd_on = 0; A.n_on = 0; }                    /* burst over: good again */
	else if (A.best >= 1.0f) { A.rnd_on = 1; A.n_on = 1; }                 /* back to 1.0: next burst */
	else A.rnd_on = 0;
}

static void op_row_update(int x, int oc, int ot, float *bc, float *bt, float *tr, int *sc, int *st, uint8_t *nb, uint8_t *hi, uint16_t *hb, uint16_t *hn)
{
	float alpha = P[PK_ALPHA] / 1000.0f, b;
	op_score(x, oc, bc, sc);
	op_score(x, ot, bt, st);
	b = *bc < *bt ? *bc : *bt;
	*tr = alpha * b + (1.0f - alpha) * *tr;
	if (b < P[PK_BAD_ROUND_B] / 1000.0f) { if (*nb < 255) (*nb)++; *hb = (uint16_t)(*hb << 1 | 1); } else { *nb = 0; *hb = (uint16_t)(*hb << 1); }
	if (*tr > P[PK_PROMOTION_TRUST] / 1000.0f) { if (*hi < 255) (*hi)++; } else *hi = 0;
	*hn = (uint16_t)(*hn << 1 | (oc == 2 || ot == 2));                      /* P6-21 */
}

/* P6-25 (user, A; F = 2.5, user): time allowed for n items of worker x from the capability
 * measured at the boot: F x n x slow_ref_us / cpu (the boot CPU index, 1 = fastest); 0 = no limit.
 * Calibrated 2026-12-16 on 5280 honest rows (11 runs): response max x cpu / items median 9.8 ms,
 * p99 1.63x, max 2.01x; delay_limit min 3.83x */
static uint64_t op_slow_limit_us(int x, int n, uint32_t f)
{
	if (!P[PK_SLOW_FACTOR] || !f || !P[PK_SLOW_REF_US] || x < 0 || S.cpu_med[x] <= 0.0f || n <= 0) return 0;
	return (uint64_t)((float)f / 1000.0f * (float)n * (float)P[PK_SLOW_REF_US] / S.cpu_med[x]);
}

/* P6-23 (user, A1, variant 2): exclusion with the cross-cluster audit; the same code for my own
 * rows and for the rows of a SYNC I recompute. Rule met (bad rounds P6-20 or negatives P6-21):
 * the row stays active, accused from round R (its coordinator sends the request to the
 * coordinator of the next cluster); at R + 2 the auditor's verdict (in its SYNC of R + 1)
 * decides: passed -> both histories cleared, still active; confirmed or none -> DEACTIVATED */
static uint8_t op_excl(int x, uint32_t R, uint16_t *hb, uint16_t *hn, uint32_t *ar, int log, int caught)
{
	int rule = bad_excluded(*hb) || neg_excluded(*hn) || caught;            /* P6-24: caught by a paired challenge */
	uint8_t res;
	if (!P[PK_PHASE3_AUDIT] || S.nco < 2) { *ar = 0; return rule ? 3 : 1; }
	if (!*ar) { if (rule) *ar = R; return 1; }
	if (R < *ar + 2) return 1;
	if (O.av_as[x] == *ar && O.av_pass[x]) { *hb = 0; *hn = 0; res = 1; } else res = 3;
	*ar = 0;
	if (log && O.ndec < 8) { O.adec[O.ndec].x = S.id[x]; O.adec[O.ndec].res = res; O.ndec++; }
	return res;
}

/* one result of a task item is in (or timed out): decide the task when possible */
static void op_eval_task(int j)
{
	int ia = O.tk[j].ia, ib = O.tk[j].ib, ic = O.tk[j].ic, k;
	uint8_t st_a = O.it[ia].st, st_b = O.it[ib].st;
	if (O.tk[j].st != TK_OPEN) return;
	if (st_a == IT_SENT || st_b == IT_SENT) return;                       /* still waiting */
	if (ic < 0) {
		int oka = st_a == IT_ANS, okb = st_b == IT_ANS;
		if (oka && okb && O.it[ia].rlen == O.it[ib].rlen && memcmp(O.it[ia].res, O.it[ib].res, O.it[ia].rlen) == 0 &&
		    O.tk[j].pch && !(O.it[ia].rlen == O.tk[j].pelen && memcmp(O.it[ia].res, O.tk[j].pexp, O.tk[j].pelen) == 0)) {
			/* P6-24: the same wrong answer from both on a paired challenge: both negative, accused now */
			O.tk[j].st = TK_VALID; O.tk[j].self = 1; O.tk[j].acc = 0; O.pch_caught++;
			O.t_neg[O.it[ia].k]++; O.t_neg[O.it[ib].k]++; O.it[ia].wrong = O.it[ib].wrong = 1;
			O.pcaught[O.w[O.it[ia].k]] = 1; O.pcaught[O.w[O.it[ib].k]] = 1;
			return;
		}
		if (oka && okb && O.it[ia].rlen == O.it[ib].rlen && memcmp(O.it[ia].res, O.it[ib].res, O.it[ia].rlen) == 0) {
			O.tk[j].st = TK_VALID; O.tk[j].acc = 3; O.t_valid[O.it[ia].k]++; O.t_valid[O.it[ib].k]++; return;
		}
		if (!oka && st_a == IT_LATE) O.t_neg[O.it[ia].k]++;            /* no answer in time: negative */
		if (!okb && st_b == IT_LATE) O.t_neg[O.it[ib].k]++;
		if (!oka && !okb) { O.tk[j].st = TK_UNRESOLVED; O.unresolved++; return; }
		/* different results or one missing: third worker by the second hash (spec 11.1, 11.2) */
		{
			int rest[OPW], nr = 0;
			for (k = 0; k < O.nw; k++) if (k != O.tk[j].a && k != O.tk[j].b && S.status[O.w[k]] == 1) rest[nr++] = k;
			if (nr) {
				int c = rest[op_hash(S.round, (uint32_t)(j + 1), 1) % (uint64_t)nr];
				ic = op_new_item(c, j, 0);
				if (ic >= 0) {
					O.it[ic].kind = O.it[ia].kind; O.it[ic].size = O.it[ia].size; O.it[ic].seed = O.it[ia].seed;
					O.tk[j].c = c; O.tk[j].ic = ic; O.thirds++;
					op_send_item(ic);
					return;
				}
			}
		}
		/* no third worker: the coordinator computes and decides (spec 11.4) */
		{
			uint8_t mine[40]; int rl = op_compute(O.it[ia].kind, O.it[ia].size, O.it[ia].seed, mine);
			O.selfc++; O.tk[j].self = 1; O.tk[j].st = TK_VALID;
			if (oka) { if (rl == O.it[ia].rlen && memcmp(mine, O.it[ia].res, (size_t)rl) == 0) O.t_valid[O.it[ia].k]++, O.tk[j].acc |= 1; else O.t_neg[O.it[ia].k]++, O.it[ia].wrong = 1; }
			if (okb) { if (rl == O.it[ib].rlen && memcmp(mine, O.it[ib].res, (size_t)rl) == 0) O.t_valid[O.it[ib].k]++, O.tk[j].acc |= 2; else O.t_neg[O.it[ib].k]++, O.it[ib].wrong = 1; }
		}
		return;
	}
	if (O.it[ic].st == IT_SENT) return;
	{
		int idx[3] = { ia, ib, ic }, ok[3], m, n2, agree[3] = { 0, 0, 0 }, best = -1;
		for (m = 0; m < 3; m++) ok[m] = O.it[idx[m]].st == IT_ANS;
		if (O.it[ic].st == IT_LATE) O.t_neg[O.it[ic].k]++;
		for (m = 0; m < 3; m++) for (n2 = 0; n2 < 3; n2++)
			if (m != n2 && ok[m] && ok[n2] && O.it[idx[m]].rlen == O.it[idx[n2]].rlen && memcmp(O.it[idx[m]].res, O.it[idx[n2]].res, O.it[idx[m]].rlen) == 0) agree[m]++;
		for (m = 0; m < 3; m++) if (ok[m] && agree[m] >= 1) { best = m; break; }
		if (best < 0 && !(ok[0] && ok[1] && ok[2])) {
			/* one of the three did not answer and the others differ: the coordinator computes
			 * and decides (spec 11.4). Measured 2026-12-13: treated as "all three different"
			 * it gave no penalty to a saboteur paired with a silent board */
			uint8_t mine[40]; int rl = op_compute(O.it[ia].kind, O.it[ia].size, O.it[ia].seed, mine);
			O.selfc++; O.tk[j].self = 1; O.tk[j].st = TK_VALID;
			for (m = 0; m < 3; m++) if (ok[m]) {
				if (rl == O.it[idx[m]].rlen && memcmp(mine, O.it[idx[m]].res, (size_t)rl) == 0) O.t_valid[O.it[idx[m]].k]++, O.tk[j].acc |= (uint8_t)(1 << m);
				else O.t_neg[O.it[idx[m]].k]++, O.it[idx[m]].wrong = 1;
			}
			return;
		}
		if (best >= 0) {                                                  /* majority (2 vs 1) */
			O.tk[j].st = TK_VALID;
			for (m = 0; m < 3; m++) if (ok[m]) {
				if (O.it[idx[m]].rlen == O.it[idx[best]].rlen && memcmp(O.it[idx[m]].res, O.it[idx[best]].res, O.it[idx[m]].rlen) == 0) O.t_valid[O.it[idx[m]].k]++, O.tk[j].acc |= (uint8_t)(1 << m);
				else O.t_neg[O.it[idx[m]].k]++, O.it[idx[m]].wrong = 1;
			}
		} else {                                                          /* all different: anomaly, no penalty */
			uint8_t mine[40];
			op_compute(O.it[ia].kind, O.it[ia].size, O.it[ia].seed, mine);
			O.selfc++; O.anomalies++; O.tk[j].self = 1; O.tk[j].st = TK_ANOMALY;
		}
	}
}

/* ---- P6-23: cross-cluster audit (user, A1, variant 2) ----------------------------------
 *   - AUDIT (accuser -> coordinator of the next cluster, 2 copies): worker u16 | round of the
 *     accusation u32 | n | n x (len u16 | a signed RESULT of the worker judged wrong);
 *   - a proof is valid when it is a RESULT of this run signed by the worker whose result,
 *     recomputed from the kind | size | seed it carries, is wrong; audit_proofs valid proofs
 *     confirm the exclusion; else audit_items WORKs (flag 0xA1) go to the worker, answered to
 *     the auditor: all correct within timeout_ms -> passed;
 *   - verdicts in the auditor's next SYNC: worker u16 | accuser u16 | round u32 | passed |
 *     valid proofs | correct | sent; a passed audit is a negative outcome of the accuser for
 *     its judges */
static int op_proof_ok(int x, const uint8_t *raw, uint16_t n)
{
	uint8_t mine[40]; const uint8_t *q = raw + TMSG_HDR; uint16_t pl, dl; uint8_t kind; uint32_t size; int rl;
	if (n < TMSG_HDR + 7 + TMSG_SIG || raw[0] != 'T' || raw[1] != '+' || raw[2] != TMSG_VERSION || raw[3] != MT_RESULT) return 0;
	pl = rd16(raw + 4);
	if (TMSG_HDR + pl + TMSG_SIG != n || rd32(raw + 6) != tparams_run_id() || rd16(raw + 10) != S.id[x]) return 0;
	if (q[4] & 1) return 0;
	dl = rd16(q + 5);
	if (dl > 40 || pl != 7u + dl + 13u) return 0;
	kind = q[7 + dl]; size = rd32(q + 8 + dl);
	if (kind < WK_HASH || kind > WK_SEQUENCE || size != task_size(kind)) return 0;
	if (keys_verify(S.id[x], raw, (size_t)(TMSG_HDR + pl), raw + TMSG_HDR + pl) != 0) return 0;
	rl = op_compute(kind, size, rd64(q + 12 + dl), mine);
	return rl > 0 && !(rl == (int)dl && memcmp(mine, q + 7, dl) == 0);
}

static void op_audit_req(int x)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	uint8_t *p = pl, *pn; int aud, k, n = 0, len;
	if (S.my_cluster < 0 || S.nco < 2) return;
	aud = S.coord[(S.my_cluster + 1) % S.nco];
	if (aud < 0 || aud == nidx(S.me)) return;
	p = wr16(p, S.id[x]); p = wr32(p, O.r); pn = p++;
	for (k = 0; k < 2; k++)
		if (O.prf_len[x][k]) { p = wr16(p, O.prf_len[x][k]); memcpy(p, O.prf[x][k], O.prf_len[x][k]); p += O.prf_len[x][k]; n++; }
	*pn = (uint8_t)n;
	len = tmsg_build(out, 0, MT_AUDIT, S.id[aud], O.r, pl, (uint16_t)(p - pl));
	if (len > 0) for (k = 0; k < 2; k++) send_ip(S.ip[aud], out, len);
	if (O.narq < AUMAX) { O.arq[O.narq].x = S.id[x]; O.arq[O.narq].aud = S.id[aud]; O.arq[O.narq].np = (uint8_t)n; O.narq++; }
}

static void op_on_audit(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int x, acc = nidx(m->sender), c, me = nidx(S.me), k, a, n, o = 7, nvalid = 0; uint32_t as;
	(void)t;
	if (m->length < 7 || acc < 0) { O.au_bad++; return; }
	x = nidx(rd16(p)); as = rd32(p + 2);
	if (x < 0 || O.snap[as % 2].r != as || (c = O.snap[as % 2].clu[x]) < 0 || c >= O.snap[as % 2].nco ||
	    O.snap[as % 2].coord[c] != acc || O.snap[as % 2].coord[(c + 1) % O.snap[as % 2].nco] != me) { O.au_bad++; return; }
	for (k = 0; k < O.nau; k++) if (O.au[k].x == x && O.au[k].as == as) return;          /* the second copy */
	if (O.nau >= AUMAX) { O.au_bad++; return; }
	for (k = 0; k < p[6] && o + 2 <= m->length; k++) {
		uint16_t len = rd16(p + o);
		if (o + 2 + len > m->length) break;
		nvalid += op_proof_ok(x, p + o + 2, len); o += 2 + len;
	}
	a = O.nau++;
	memset(&O.au[a], 0, sizeof O.au[a]);
	O.au[a].x = x; O.au[a].acc = acc; O.au[a].as = as; O.au[a].nvalid = nvalid; O.au[a].t0 = now();
	if (P[PK_AUDIT_PROOFS] && nvalid >= (int)P[PK_AUDIT_PROOFS]) { O.au[a].done = 1; return; }   /* confirmed by the proofs */
	n = (int)P[PK_AUDIT_ITEMS]; if (n < 1) n = 1; if (n > 4) n = 4;
	for (k = 0; k < n; k++) {                                              /* expected answers first, then the clock */
		uint8_t in[16], h[32]; int rl;
		wr32(in, S.round); wr16(in + 4, S.id[x]); wr16(in + 6, (uint16_t)(0xA100 + k)); wr64(in + 8, now());
		keys_prf(0, in, sizeof in, h);
		O.au[a].it[k].id = rd32(h); O.au[a].it[k].seed = rd64(h + 8); O.au[a].it[k].kind = (uint8_t)(1 + h[16] % 5);
		O.au[a].it[k].size = task_size(O.au[a].it[k].kind);
		rl = op_compute(O.au[a].it[k].kind, O.au[a].it[k].size, O.au[a].it[k].seed, O.au[a].it[k].exp);
		O.au[a].it[k].elen = (uint8_t)(rl > 0 ? rl : 0); O.au[a].it[k].st = IT_SENT;
	}
	O.au[a].nit = n; O.au[a].t0 = now();
	for (k = 0; k < n; k++) {
		static uint8_t pl[20], out[TMSG_MAX]; uint8_t *q = pl; int len;
		q = wr32(q, O.au[a].it[k].id); *q++ = O.au[a].it[k].kind; q = wr32(q, O.au[a].it[k].size); q = wr64(q, O.au[a].it[k].seed); *q++ = 0xA1;
		len = tmsg_build(out, 0, MT_WORK, S.id[x], S.round, pl, (uint16_t)(q - pl));
		if (len > 0) send_ip(S.ip[x], out, len);
		O.asent[x]++;
	}
}

/* P6-23 bis (user, B): all audit items right -> SELF-REPORT CHECK (flag 0xA1) on the audit
 * items alone: the worker's audit counters for me must equal mine (sent, answered) */
static void op_audit_sr(int a)
{
	static uint8_t pl[8], out[TMSG_MAX];
	uint8_t in[16], h[32], *q = pl; int len, x = O.au[a].x;
	wr32(in, S.round); wr16(in + 4, S.id[x]); wr16(in + 6, 0xA1C4); wr64(in + 8, now());
	keys_prf(0, in, sizeof in, h);
	O.au[a].sr_id = rd32(h); O.au[a].sr = 1; O.au[a].t1 = now();
	q = wr32(q, O.au[a].sr_id); *q++ = K_SELFREPORT; *q++ = 0xA1;
	len = tmsg_build(out, 0, MT_CHECK, S.id[x], S.round, pl, (uint16_t)(q - pl));
	if (len > 0) send_ip(S.ip[x], out, len);
}

/* the SELF-REPORT reply of an audit: 1 if it was one. sr: 2 counters equal, 3 not */
static int op_audit_sr_reply(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int x = nidx(m->sender), a;
	if (x < 0 || m->length < 5) return 0;
	for (a = 0; a < O.nau; a++) {
		if (O.au[a].x != x || O.au[a].sr != 1 || rd32(p) != O.au[a].sr_id || p[4] != K_SELFREPORT) continue;
		O.au[a].sr = m->length == 21 && (t <= O.au[a].t1 || t - O.au[a].t1 <= (uint64_t)P[PK_TIMEOUT_MS] * S.ms) &&
		             rd32(p + 5) == O.asent[x] && rd32(p + 9) == O.ares[x] ? 2 : 3;
		return 1;
	}
	return 0;
}

/* a RESULT for one of my audit items: 1 if it was one */
static int op_audit_result(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int x = nidx(m->sender), a, k; uint16_t dl;
	if (x < 0 || m->length < 7) return 0;
	for (a = 0; a < O.nau; a++) {
		if (O.au[a].x != x || O.au[a].done) continue;
		for (k = 0; k < O.au[a].nit; k++) if (O.au[a].it[k].id == rd32(p) && O.au[a].it[k].st == IT_SENT) break;
		if (k >= O.au[a].nit) continue;
		dl = rd16(p + 5);
		{
			int ok = !(p[4] & 1) && m->length == 7u + dl + 13u && dl == O.au[a].it[k].elen && dl > 0 &&
			         (t <= O.au[a].t0 || t - O.au[a].t0 <= (uint64_t)P[PK_TIMEOUT_MS] * S.ms) &&
			         p[7 + dl] == O.au[a].it[k].kind && rd32(p + 8 + dl) == O.au[a].it[k].size && rd64(p + 12 + dl) == O.au[a].it[k].seed &&
			         memcmp(p + 7, O.au[a].it[k].exp, dl) == 0;
			O.au[a].it[k].st = ok ? IT_ANS : IT_LATE; O.au[a].nok += ok; O.au[a].ndone++; O.ares[x]++; if (t > O.au[a].tl) O.au[a].tl = t;
			if (P[PK_AUDIT_SELFREPORT] && O.au[a].ndone == O.au[a].nit && O.au[a].nok == O.au[a].nit) op_audit_sr(a);
		}
		return 1;
	}
	return 0;
}

/* end of my round as a coordinator: verdicts of the audits closed (all answered, or timeout_ms
 * passed); an open one waits for the next round end */
static void op_audit_close(void)
{
	int a; uint64_t tn = now();
	for (a = 0; a < O.nau; a++) {
		int x = O.au[a].x, pass; uint16_t tv_ms, lim_ms;
		if (!O.au[a].done && O.au[a].ndone < O.au[a].nit && tn - O.au[a].t0 <= (uint64_t)P[PK_TIMEOUT_MS] * S.ms) continue;
		if (O.au[a].sr == 1 && tn - O.au[a].t1 <= (uint64_t)P[PK_TIMEOUT_MS] * S.ms) continue;    /* P6-23 bis: SELF-REPORT pending */
		pass = !O.au[a].done && O.au[a].nit > 0 && O.au[a].nok == O.au[a].nit && (!P[PK_AUDIT_SELFREPORT] || O.au[a].sr == 2);
		{   /* P6-25: the same limit in the direct test, for its items + the worker's whole round queue (class quota + challenge) */
			/* P6-25 bis (user, 1.5): own factor, measured 2026-12-17: honest tests <= 0.48 of the 2.5 limit, weak attackers 0.79 */
			uint64_t lim = op_slow_limit_us(x, O.au[a].nit + op_class_quota(x) + 1, P[PK_SLOW_TEST_FACTOR] ? P[PK_SLOW_TEST_FACTOR] : P[PK_SLOW_FACTOR]);
			uint64_t tus = O.au[a].tl > O.au[a].t0 ? (O.au[a].tl - O.au[a].t0) * 1000000ull / S.cps : 0;
			if (pass && lim && tus > lim) pass = 0;
			tv_ms = (uint16_t)(tus / 1000 > 65535 ? 65535 : tus / 1000); lim_ms = (uint16_t)(lim / 1000 > 65535 ? 65535 : lim / 1000);
		}
		O.av_as[x] = O.au[a].as; O.av_pass[x] = (uint8_t)pass;
		if (pass) O.aud_neg[O.au[a].acc] = 1;
		if (O.nvo < AUMAX) {
			O.vo[O.nvo].x = S.id[x]; O.vo[O.nvo].acc = S.id[O.au[a].acc]; O.vo[O.nvo].as = O.au[a].as; O.vo[O.nvo].pass = (uint8_t)pass;
			O.vo[O.nvo].nvalid = (uint8_t)O.au[a].nvalid; O.vo[O.nvo].nok = (uint8_t)O.au[a].nok; O.vo[O.nvo].nsent = (uint8_t)O.au[a].nit; O.vo[O.nvo].sr = O.au[a].sr; O.vo[O.nvo].t_ms = tv_ms; O.vo[O.nvo].lim_ms = lim_ms; O.nvo++;
		}
		O.au[a] = O.au[--O.nau]; a--;
	}
}

static void op_on_result(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int i, x = nidx(m->sender); uint16_t dl;
	if (p6_onoff_on()) { A.hits_r++; A.hits++; return; }                  /* P6 on-off: every result dropped */
	if (p6_slander_drop(x)) { A.hits_r++; A.hits++; return; }            /* P6-13: the victim's results dropped */
	if (op_audit_result(m, t)) return;                                      /* P6-23: answer to an audit item of mine */
	/* records for the SELF-REPORT: every RESULT of my worker, this round or the previous */
	if (m->length >= 7 && x >= 0 && op_worker_k(x) >= 0 && (m->round == S.round || m->round + 1 == S.round)) {
		if (p[4] & 1) O.ref_c[x]++; else O.res_c[x]++;
	}
	if (m->length < 7 || x < 0 || m->round != S.round) return;
	dl = rd16(p + 5);
	if (m->length != 7u + dl + ((p[4] & 1) ? 0u : 13u) || dl > 40) return;   /* P6-23: an answer ends with kind | size | seed of its WORK */
	for (i = 0; i < O.nit; i++) if (O.it[i].id == rd32(p) && O.w[O.it[i].k] == x) break;
	if (i >= O.nit || O.it[i].st != IT_SENT) return;
	if (!(p[4] & 1) && (p[7 + dl] != O.it[i].kind || rd32(p + 8 + dl) != O.it[i].size || rd64(p + 12 + dl) != O.it[i].seed)) return;   /* not this WORK: as missing */
	if (!(p[4] & 1) && TMSG_HDR + m->length + TMSG_SIG <= PRF_MAX) {
		O.it[i].rawlen = (uint16_t)(TMSG_HDR + m->length + TMSG_SIG); memcpy(O.it[i].raw, m->payload - TMSG_HDR, O.it[i].rawlen);
	}
	O.it[i].t_res = t;
	{ uint32_t us = (uint32_t)((t - O.it[i].t_sent) * 1000000ull / S.cps); if (us > O.rmax_us[O.it[i].k]) O.rmax_us[O.it[i].k] = us; }
	if (t - O.it[i].t_sent > (uint64_t)P[PK_TIMEOUT_MS] * S.ms) O.it[i].st = IT_LATE;
	else if (p[4] & 1) { O.it[i].st = IT_REF; O.refused[O.it[i].k]++; }
	else { O.it[i].st = IT_ANS; O.it[i].rlen = (uint8_t)(dl > 40 ? 40 : dl); memcpy(O.it[i].res, p + 7, O.it[i].rlen); }
	if (O.it[i].isch) {
		int k = O.it[i].k;
		O.ch_st[k] = O.it[i].st == IT_REF ? CH_REFUSED : O.it[i].st == IT_LATE ? CH_MISSING :
		             (O.it[i].rlen == O.ch_elen[k] && memcmp(O.it[i].res, O.ch_exp[k], O.ch_elen[k]) == 0) ? CH_OK : CH_WRONG;
		if (O.ch_st[k] == CH_WRONG) O.it[i].wrong = 1;
	} else if (O.it[i].st == IT_REF) {
		/* a refused task goes to the third worker as if it were missing (no penalty: P4c, spec 10.4) */
		O.it[i].st = IT_LATE; O.t_neg[O.it[i].k]--;                       /* op_eval_task counts LATE as negative: undo */
		op_eval_task(O.it[i].task);
	} else op_eval_task(O.it[i].task);
}

static void op_timeouts(uint64_t t)
{
	int i;
	for (i = 0; i < O.nit; i++) {
		/* t can be older than t_sent (taken at the start of the poll that sent the item):
		 * measured 2026-12-13, without this check every item was marked late at once */
		if (O.it[i].st != IT_SENT || t < O.it[i].t_sent || t - O.it[i].t_sent <= (uint64_t)P[PK_TIMEOUT_MS] * S.ms) continue;
		O.it[i].st = IT_LATE;
		if (O.it[i].isch) O.ch_st[O.it[i].k] = CH_MISSING;
		else op_eval_task(O.it[i].task);
	}
}

/* worker side */
static void op_refuse(uint32_t id, uint32_t r)
{
	static uint8_t pl[8], out[TMSG_MAX];
	uint8_t *p = pl; int len, c = S.coord[S.my_cluster];
	p = wr32(p, id); *p++ = 1; p = wr16(p, 0);                         /* flags bit 0 = refusal, no data */
	len = tmsg_build(out, 0, MT_RESULT, S.id[c], r, pl, (uint16_t)(p - pl));
	if (len > 0) send_ip(S.ip[c], out, len);
	O.refused_n++;
}

static uint8_t op_item_hit(void)
{
	return !O.on || !p6_worker_attack() ? 0 :
	       S.attack == ATTACK_UNDER || S.attack == ATTACK_ONOFF4 ? (uint8_t)A.rnd_on :   /* P6-11/12: the whole round */
	       S.attack == ATTACK_DELAY_LIMIT ? 1 :                   /* P6-15: every item */
	       (uint8_t)p6_draw();                                    /* P6-2: one draw per item received */
}

static void op_on_work(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int x = nidx(m->sender), i, refuse;
	uint64_t est;
	if (m->length == 18 && m->payload[17] == 0xA1 && x >= 0 && S.my_role == ROLE_WORKER && op_is_coord(x) && O.qt - O.qh < OPIT) {
		/* P6-23: audit item of another coordinator: no refusal, not in my SELF-REPORT counters, answer to it */
		int k;
		for (k = 0; k < 4 && O.aq[k].used; k++) ;
		if (k == 4) return;
		O.aq[k].used = 1; O.aq[k].id = rd32(p); O.aq[k].to = x; O.arx[x]++;
		O.q[O.qt % OPIT].hit = op_item_hit(); O.q[O.qt % OPIT].t = t;
		O.q[O.qt % OPIT].id = rd32(p); O.q[O.qt % OPIT].r = m->round; O.q[O.qt % OPIT].kind = p[4]; O.q[O.qt % OPIT].size = rd32(p + 5); O.q[O.qt % OPIT].seed = rd64(p + 9);
		O.qt++;
		return;
	}
	if (m->length != 17 || x < 0 || S.my_role != ROLE_WORKER || S.coord[S.my_cluster] != x) { O.work_bad++; return; }
	/* P4-2b: refuse at once if it would not finish within 80% of the timeout */
	est = (now() - t) * 1000000ull / S.cps + O.est_us[p[4] & 7];
	for (i = O.qh; i < O.qt; i++) est += O.est_us[O.q[i % OPIT].kind & 7];
	refuse = O.qt - O.qh >= OPIT || est > (uint64_t)P[PK_TIMEOUT_MS] * 800u;
	if (refuse) O.refused_est++;
	if (S.attack == ATTACK_REFUSE_ALL || (S.attack == ATTACK_REFUSE_THIRD && O.items_rx % 3 == 2)) refuse = 1;   /* test hooks */
	O.items_rx++;
	{
		uint8_t hit = op_item_hit();
		if (refuse) { op_refuse(rd32(p), m->round); return; }
		O.q[O.qt % OPIT].hit = hit; O.q[O.qt % OPIT].t = t;
	}
	O.q[O.qt % OPIT].id = rd32(p); O.q[O.qt % OPIT].r = m->round; O.q[O.qt % OPIT].kind = p[4]; O.q[O.qt % OPIT].size = rd32(p + 5); O.q[O.qt % OPIT].seed = rd64(p + 9);
	if (p6_col_partner() >= 0) p6_col_tell(p6_col_hash(p[4], rd32(p + 5), rd64(p + 9)));   /* P6-14 */
	O.qt++;
}

static void op_send_result(uint32_t id, uint32_t r, const uint8_t *res, int rl)
{
	static uint8_t pl[64], out[TMSG_MAX];
	uint8_t *p = pl; int len, k, to = S.coord[S.my_cluster], aud = 0;
	p = wr32(p, id); *p++ = 0; p = wr16(p, (uint16_t)rl); memcpy(p, res, (size_t)rl); p += rl;
	for (k = 0; k < OPIT && O.q[k].id != id; k++) ;                       /* P6-23: kind | size | seed of the WORK answered */
	*p++ = k < OPIT ? O.q[k].kind : 0; p = wr32(p, k < OPIT ? O.q[k].size : 0); p = wr64(p, k < OPIT ? O.q[k].seed : 0);
	for (k = 0; k < 4; k++) if (O.aq[k].used && O.aq[k].id == id) { to = O.aq[k].to; O.aq[k].used = 0; aud = 1; break; }
	len = tmsg_build(out, 0, MT_RESULT, S.id[to], r, pl, (uint16_t)(p - pl));
	if (len > 0) { send_ip(S.ip[to], out, len); if (!aud) p6_rp_keep(S.ip[to], out, len); }
	if (!aud) O.items_done++; else O.adone[to]++;
}

/* P6 delay: send the answers held whose time has come */
static void p6_send_due(uint64_t t)
{
	int k;
	for (k = 0; k < OPIT; k++)
		if (A.def[k].used && t >= A.def[k].due) { A.def[k].used = 0; op_send_result(A.def[k].id, A.def[k].r, A.def[k].res, A.def[k].rl); }
}

static int op_worker_job(void)
{
	uint8_t res[40]; int rl = -1, i, valid; uint64_t t0;
	if (S.attack == ATTACK_DELAY || S.attack == ATTACK_DELAY_LIMIT || S.attack == ATTACK_COLLUSION) p6_send_due(now());
	p6_rp_due(now());
	if (O.qh >= O.qt) return 0;
	i = O.qh % OPIT; O.qh++;
	t0 = now();
	valid = O.q[i].kind >= WK_HASH && O.q[i].kind <= WK_SEQUENCE && O.q[i].size == task_size(O.q[i].kind);
	if (O.q[i].hit && S.attack == ATTACK_FREELOAD && valid) {             /* P6 freeloader: no computation, random bytes */
		int k; rl = wk_result_len(O.q[i].kind);
		for (k = 0; k < rl; k++) res[k] = (uint8_t)p6_rand();
	} else if (valid && wk_generate(O.q[i].kind, O.q[i].size, O.q[i].seed) == 0) rl = wk_compute(O.q[i].kind, O.q[i].size, res);
	if (S.attack == ATTACK_SILENT) return 1;                               /* test hook: never answers */
	if (rl <= 0 || rl > 40) rl = 0;
	if (S.attack == ATTACK_BAD_P2_ANSWERS && rl) res[0] ^= 0xFF;           /* test hook: wrong results (tasks and challenges) */
	if (O.q[i].hit) A.hits_r++, A.hits++;
	if (O.q[i].hit && (S.attack == ATTACK_SABOTAGE || S.attack == ATTACK_UNDER || S.attack == ATTACK_ONOFF4) && rl) {                 /* P6 sabotage: real result, then one byte changed */
		uint32_t d = p6_rand();
		res[d % (uint32_t)rl] ^= (uint8_t)(1u + (d >> 8) % 255u);
	}
	if (p6_col_partner() >= 0) {                                          /* P6-14 collusion */
		uint64_t h = p6_col_hash(O.q[i].kind, O.q[i].size, O.q[i].seed);
		int k;
		if (p6_col_seen(h, now())) { p6_col_corrupt(res, rl, O.q[i].t); op_send_result(O.q[i].id, O.q[i].r, res, rl); }
		else {
			for (k = 0; k < OPIT && A.def[k].used; k++) ;
			if (k < OPIT) {
				A.def[k].used = 1; A.def[k].due = O.q[i].t + (uint64_t)P[PK_TIMEOUT_MS] * 9u / 10u * S.ms; A.def[k].h = h; A.def[k].t = O.q[i].t;
				A.def[k].id = O.q[i].id; A.def[k].r = O.q[i].r; A.def[k].rl = (uint8_t)rl; memcpy(A.def[k].res, res, (size_t)rl);
			} else op_send_result(O.q[i].id, O.q[i].r, res, rl);
		}
	} else if (O.q[i].hit && (S.attack == ATTACK_DELAY || S.attack == ATTACK_DELAY_LIMIT)) {   /* P6 delay: timeout + 100 ms; P6-15: 90 % of it */
		int k;
		for (k = 0; k < OPIT && A.def[k].used; k++) ;
		if (k < OPIT) {
			uint64_t hold = S.attack == ATTACK_DELAY ? (uint64_t)P[PK_TIMEOUT_MS] + 100u : (uint64_t)P[PK_TIMEOUT_MS] * 9u / 10u;
			A.def[k].used = 1; A.def[k].due = O.q[i].t + hold * S.ms;
			A.def[k].id = O.q[i].id; A.def[k].r = O.q[i].r; A.def[k].rl = (uint8_t)rl; memcpy(A.def[k].res, res, (size_t)rl);
		}
	} else op_send_result(O.q[i].id, O.q[i].r, res, rl);
	{
		uint32_t us = (uint32_t)((now() - t0) * 1000000ull / S.cps);
		if (us > O.proc_max_us) O.proc_max_us = us;
		if (us > O.est_us[O.q[i].kind & 7]) O.est_us[O.q[i].kind & 7] = us;      /* P4-2b estimate */
	}
	return 1;
}

static void op_on_hb(const tmsg *m, uint64_t t)
{
	int x = nidx(m->sender);
	if (x < 0) return;
	if (S.my_role == ROLE_COORD && op_worker_k(x) >= 0) { O.hb_last[x] = t; O.hb_rx[x]++; O.hbrx_c[x]++; O.hb_missed[x] = 0; }
	else if (S.my_role == ROLE_WORKER && S.coord[S.my_cluster] == x) {
		O.coord_hb_last = t; O.coord_hb_rx++; O.coord_missed = 0;
		if (O.on && m->round > O.r && m->round <= O.r + P[PK_MAX_ROUND_JUMP] && t < op_t(O.r + 1)) op_align(t);   /* P5h: follow the coordinator */
		if (m->length >= 5 && m->payload[4] == ST_FAILED && !O.js) {      /* P5e: I am FAILED -> ask to be admitted again */
			S.my_role = ROLE_NONE; O.js = 1; O.js_next = t; O.js_nreq = 0;
		}
	}
}

static uint32_t op_echo_bytes(void) { return P[PK_ECHO_BYTES] > ECHO_MAX ? ECHO_MAX : P[PK_ECHO_BYTES]; }

/* coordinator: CHECK to worker k (P4-2a) */
static void op_send_check(int k, uint8_t kind)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	uint8_t in[16], h[32], *p = pl; int len, x = O.w[k];
	wr32(in, S.round); wr16(in + 4, S.id[x]); wr16(in + 6, 0xC4EC); wr64(in + 8, now());
	keys_prf(0, in, sizeof in, h);
	O.ck_id[k] = rd32(h); O.ck_seed[k] = rd64(h + 8); O.ck_kind = kind;
	p = wr32(p, O.ck_id[k]); *p++ = kind;
	if (kind == K_ECHO) { uint32_t n = op_echo_bytes(); echo_fill(p, n, O.ck_seed[k]); p += n; }
	len = tmsg_build(out, 0, MT_CHECK, S.id[x], S.round, pl, (uint16_t)(p - pl));
	O.ck_t[k] = now(); O.ck_st[k] = CK_SENT;
	if (len > 0) send_ip(S.ip[x], out, len);
}

/* worker: answer the CHECK of my coordinator; it counts as its HB */
static void op_on_check(const tmsg *m, uint64_t t)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	const uint8_t *p = m->payload; uint8_t *q = pl, k; int x = nidx(m->sender), c = S.coord[S.my_cluster], len;
	int aud = m->length == 6 && p[4] == K_SELFREPORT && p[5] == 0xA1 && x >= 0 && x != c && op_is_coord(x);   /* P6-23 bis: an auditor's */
	uint32_t rx = aud ? O.arx[x] : O.items_rx, done = aud ? O.adone[x] : O.items_done;
	if (m->length < 5 || x < 0 || (x != c && !aud)) return;
	if (!aud) { O.coord_hb_last = t; O.coord_hb_rx++; O.coord_missed = 0; }
	if (S.attack == ATTACK_SILENT) return;                               /* test hook: never answers */
	k = p[4];
	q = wr32(q, rd32(p)); *q++ = k;
	if (k == K_ECHO && m->length - 5u <= ECHO_MAX) {
		uint16_t n = (uint16_t)(m->length - 5);
		memcpy(q, p + 5, n);
		if (S.attack == ATTACK_BAD_P2_ANSWERS && n) q[0] ^= 0xFF;          /* test hook: corrupts ECHO too */
		q += n;
	} else if (k == K_TIMESTAMP) q = wr64(q, S.attack == ATTACK_OLD_CLOCK && ts_first ? ts_first : now());
	else if (k == K_SELFREPORT) {
		int lie = S.attack == ATTACK_LIAR || (S.attack == ATTACK_LIAR_P6 && O.on);
		if (S.attack == ATTACK_LIAR_P6 && O.on) A.hits_r++, A.hits++;     /* P6-16: one lie per SELF-REPORT */
		q = wr32(q, rx); q = wr32(q, done + (lie ? 2u : 0u));
		q = wr32(q, aud ? 0u : O.refused_n); q = wr32(q, aud ? 0u : O.hb_tx);
	} else return;
	len = tmsg_build(out, 0, MT_CHECK_REPLY, S.id[aud ? x : c], m->round, pl, (uint16_t)(q - pl));
	if (len > 0 && aud) send_ip(S.ip[x], out, len);
	else if (len > 0) { send_ip(S.ip[c], out, len); O.ck_rx++; p6_rp_keep(S.ip[c], out, len); }
}

/* coordinator: judge a CHECK_REPLY */
static void op_on_check_reply(const tmsg *m, uint64_t t)
{
	static uint8_t exp[ECHO_MAX];
	const uint8_t *p = m->payload; int x = nidx(m->sender), k = x < 0 ? -1 : op_worker_k(x); uint8_t why = 0;
	if (op_audit_sr_reply(m, t)) return;                                   /* P6-23 bis */
	if (k < 0 || m->length < 5 || m->round != S.round || O.ck_st[k] != CK_SENT || rd32(p) != O.ck_id[k] || p[4] != O.ck_kind) return;
	O.ck_rtt_us[k] = t > O.ck_t[k] ? (uint32_t)((t - O.ck_t[k]) * 1000000ull / S.cps) : 0;
	if (t > O.ck_t[k] && t - O.ck_t[k] > (uint64_t)P[PK_TIMEOUT_MS] * S.ms) { O.ck_st[k] = CK_MISSING; return; }
	if (O.ck_kind == K_ECHO) {
		uint32_t n = op_echo_bytes();
		if (m->length != 5 + n) why |= CKW_DATA;
		else { echo_fill(exp, n, O.ck_seed[k]); if (memcmp(exp, p + 5, n) != 0) why |= CKW_DATA; }
	} else if (O.ck_kind == K_TIMESTAMP) {
		if (m->length != 13 || !S.announced[x] || !S.ann_hz[x] || t <= S.ann_arr[x]) why |= CKW_DATA;
		else {
			uint64_t ts = rd64(p + 5), last = O.ts_last[x] > S.ann_ts[x] ? O.ts_last[x] : S.ann_ts[x];
			double sx = (double)(int64_t)(ts - S.ann_ts[x]) / ((double)S.ann_hz[x] / 2.0);
			double so = (double)(t - S.ann_arr[x]) / (double)S.cps, err = sx / so - 1.0;
			if (ts <= last) why |= CKW_NOT_INCREASING;
			if ((err < 0 ? -err : err) * 1000.0 > (double)P[PK_TS_RATE_TOLERANCE]) why |= CKW_RATE;
			O.ck_val[k] = err > 2000.0 ? 2000000000 : err < -2000.0 ? -2000000000 : (int32_t)(err * 1e6);   /* ppm */
			if (ts > O.ts_last[x]) O.ts_last[x] = ts;
		}
	} else if (O.ck_kind == K_SELFREPORT) {
		if (m->length != 21) why |= CKW_DATA;
		else {
			uint32_t rx = rd32(p + 5), done = rd32(p + 9), ref = rd32(p + 13), hb = rd32(p + 17);
			if (rx != O.sent_c[x]) why |= CKW_DATA;
			if (done != O.res_c[x]) why |= CKW_DONE;
			if (ref != O.ref_c[x]) why |= CKW_REFUSED;
			if (hb > O.hbrx_c[x] + 1 || hb + 1 < O.hbrx_c[x]) why |= CKW_HB;
			O.ck_val[k] = (int32_t)(done - O.res_c[x]);
		}
	}
	O.ck_why[k] = why;
	O.ck_st[k] = why ? CK_FAIL : CK_OK;
}

/* spec 14.2 (P5e): hb_missed_fail HB missed in a row, or a JOIN_REQ from a worker I still
 * count as active (it restarted) -> FAILED, trust - hb_fail_penalty once per failure; no work
 * until it is admitted again (P5f) */
static void op_fail(int x)
{
	if (S.status[x] != 1) return;
	S.trust[x] -= P[PK_HB_FAIL_PENALTY] / 1000.0f; if (S.trust[x] < 0.0f) S.trust[x] = 0.0f;
	S.status[x] = ST_FAILED; O.fail_now[x] = 1;
	if (O.n_failed < 255) O.n_failed++;
}

static void op_send_hb(uint64_t t, int idx)
{
	static uint8_t pl[20], out[TMSG_MAX];
	uint8_t *p = pl; int len, k;
	uint64_t lim = (uint64_t)(P[PK_HB_MS] + P[PK_HB_TOLERANCE_MS]) * S.ms;
	O.hb_seq++;
	p = wr32(p, O.hb_seq);
	if (S.my_role == ROLE_WORKER) {
		int c = S.coord[S.my_cluster];
		p = wr32(p, O.items_rx); p = wr32(p, O.items_done); p = wr32(p, O.refused_n); p = wr32(p, O.hb_tx + 1);
		len = tmsg_build(out, 0, MT_HB, S.id[c], S.round, pl, (uint16_t)(p - pl));
		if (len > 0) { send_ip(S.ip[c], out, len); O.hb_tx++; }
		if (O.coord_hb_last && t - O.coord_hb_last > lim && O.coord_missed < 255) O.coord_missed++;
	} else if (S.my_role == ROLE_COORD) {
		for (k = 0; k < O.nw; k++) {
			int x = O.w[k];
			if (idx == 3 && S.status[x] == 1) op_send_check(k, (uint8_t)(K_ECHO + (O.r - (S.boot_last + 1)) % 3));   /* P4-2a: replaces the 4th HB */
			else {
				pl[4] = S.status[x];                                      /* P5e: the worker learns it is FAILED */
				len = tmsg_build(out, 0, MT_HB, S.id[x], S.round, pl, 5);
				if (len > 0) send_ip(S.ip[x], out, len);
			}
			if (O.hb_last[x] && t - O.hb_last[x] > lim && O.hb_missed[x] < 255) O.hb_missed[x]++;
			if (O.hb_missed[x] >= P[PK_HB_MISSED_FAIL] && !S.banned[x]) op_fail(x);   /* banned: deactivated next round, not FAILED */
		}
		/* FAILED members of my cluster that are not workers of this round: HB marked FAILED */
		for (k = 0; k < S.n; k++)
			if (S.status[k] == ST_FAILED && S.clu[k] == S.my_cluster && k != nidx(S.me) && op_worker_k(k) < 0) {
				pl[4] = ST_FAILED;
				len = tmsg_build(out, 0, MT_HB, S.id[k], S.round, pl, 5);
				if (len > 0) send_ip(S.ip[k], out, len);
			}
		O.hb_tx++;
		/* P4-3a: PEER_HB to the other coordinators */
		for (k = 0; k < S.nco; k++) {
			int y = S.coord[k];
			if (S.id[y] == S.me) continue;
			len = tmsg_build(out, 0, MT_PEER_HB, S.id[y], S.attack == ATTACK_ROUND_AHEAD ? S.round + 1 : S.round, pl, 4);
			if (len > 0) send_ip(S.ip[y], out, len);
			if (O.peer_last[y] && t - O.peer_last[y] > lim && O.peer_missed[y] < 255) O.peer_missed[y]++;
		}
	}
}

/* ---- P4-3 functions ---- */
static void op_on_peer_hb(const tmsg *m, uint64_t t)
{
	int x = nidx(m->sender);
	(void)m;
	if (!op_is_coord(x)) return;
	O.peer_last[x] = t; if (O.peer_rx[x] < 255) O.peer_rx[x]++; O.peer_missed[x] = 0;
	O.peer_round[x] = m->round; O.peer_round_t[x] = t;
}

static void op_send_peer_challenges(void)
{
	static uint8_t pl[32], out[TMSG_MAX];
	int c, me = nidx(S.me), ys[OPC], ny = 0, i;
	uint8_t kinds[OPC]; uint32_t sizes[OPC]; uint64_t seeds[OPC];
	for (c = 0; c < S.nco && c < OPC; c++) {
		uint8_t in[16], h[32]; int y = S.coord[c], rl;
		if (y == me) continue;
		wr32(in, S.round); wr16(in + 4, S.id[y]); wr16(in + 6, 0x9EE7); wr64(in + 8, now());
		keys_prf(0, in, sizeof in, h);
		O.pc_id[y] = rd32(h); seeds[ny] = rd64(h + 8); kinds[ny] = (uint8_t)(1 + h[16] % 5); sizes[ny] = task_size(kinds[ny]);
		rl = op_compute(kinds[ny], sizes[ny], seeds[ny], O.pc_exp[y]);          /* answer known before sending */
		O.pc_elen[y] = (uint8_t)(rl > 0 ? rl : 0);
		ys[ny++] = y;
	}
	for (i = 0; i < ny; i++) {
		uint8_t *p = pl; int len, y = ys[i];
		p = wr32(p, O.pc_id[y]); *p++ = kinds[i]; p = wr32(p, sizes[i]); p = wr64(p, seeds[i]);
		len = tmsg_build(out, 0, MT_PEER_CHALLENGE, S.id[y], S.round, pl, (uint16_t)(p - pl));
		O.pc_t[y] = now(); O.pc_st[y] = PC_SENT; O.pc_rtt_us[y] = 0;
		if (len > 0) send_ip(S.ip[y], out, len);
	}
}

static void op_on_peer_challenge(const tmsg *m, uint64_t t)
{
	static uint8_t pl[64], out[TMSG_MAX];
	const uint8_t *p = m->payload; uint8_t res[40], *q = pl; int x = nidx(m->sender), rl, len;
	(void)t;
	if (m->length != 17 || !op_is_coord(x)) return;
	rl = (p[4] >= WK_HASH && p[4] <= WK_SEQUENCE && rd32(p + 5) == task_size(p[4])) ? op_compute(p[4], rd32(p + 5), rd64(p + 9), res) : -1;
	if (rl <= 0) rl = 0;
	if (S.attack == ATTACK_BAD_PEER_ANSWER && rl) res[0] ^= 0xFF;           /* test hook */
	q = wr32(q, rd32(p)); q = wr16(q, (uint16_t)rl); memcpy(q, res, (size_t)rl); q += rl;
	len = tmsg_build(out, 0, MT_PEER_ANSWER, S.id[x], m->round, pl, (uint16_t)(q - pl));
	if (len > 0) send_ip(S.ip[x], out, len);
}

static void op_on_peer_answer(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int x = nidx(m->sender); uint16_t dl;
	if (m->length < 6 || x < 0 || O.pc_st[x] != PC_SENT || rd32(p) != O.pc_id[x] || m->round != S.round) return;
	dl = rd16(p + 4);
	if (m->length != 6u + dl) return;
	O.pc_rtt_us[x] = t > O.pc_t[x] ? (uint32_t)((t - O.pc_t[x]) * 1000000ull / S.cps) : 0;
	if (t > O.pc_t[x] && t - O.pc_t[x] > (uint64_t)P[PK_TIMEOUT_MS] * S.ms) { O.pc_st[x] = PC_MISSING; return; }
	O.pc_st[x] = (dl == O.pc_elen[x] && dl && memcmp(p + 6, O.pc_exp[x], dl) == 0) ? PC_OK : PC_WRONG;
}

/* judges (P4-3b): one outcome per round for each other coordinator */
static void op_judge_round(void)
{
	int c, me = nidx(S.me);
	for (c = 0; c < S.nco && c < OPC; c++) {
		int y = S.coord[c], neg; float alpha = P[PK_ALPHA] / 1000.0f;
		if (y == me) continue;
		if (O.pc_st[y] == PC_SENT) O.pc_st[y] = PC_MISSING;
		if (!O.jinit[y]) {
			O.jinit[y] = 1; O.jb[y] = S.b_ch[y] < S.b_task[y] ? S.b_ch[y] : S.b_task[y];
			O.jtr[y] = S.trust[y]; O.jstreak[y] = S.streak[y];
		}
		neg = O.pc_st[y] == PC_WRONG || O.pc_st[y] == PC_MISSING || O.sync_st[y] == SY_FAIL || O.sync_st[y] == SY_MISSING ||
		      O.aud_neg[y];                                                 /* P6-23: an accusation of y cancelled by an audit */
		O.jout[y] = neg ? 2 : 1;
		op_score(y, O.jout[y], &O.jb[y], &O.jstreak[y]);                    /* one score per judge (P4-3b) */
		O.jtr[y] = alpha * O.jb[y] + (1.0f - alpha) * O.jtr[y];
	}
}

static void op_send_sync(void)
{
	static uint8_t pl[SYNC_MAX], out[TMSG_MAX];
	uint8_t *p = pl, *pn; int k, j, c, cnt = 0, len, me = nidx(S.me);
	*p++ = 1; p = wr32(p, O.r); *p++ = (uint8_t)S.my_cluster; *p++ = (uint8_t)O.nw;
	for (k = 0; k < O.nw; k++) {
		int x = O.w[k];
		p = wr16(p, S.id[x]); *p++ = (uint8_t)O.quota[k]; *p++ = (uint8_t)(O.t_items[k] > 255 ? 255 : O.t_items[k]);
		*p++ = (uint8_t)(O.refused[k] > 255 ? 255 : O.refused[k]); *p++ = O.out_t[k]; *p++ = O.out_c[k];
		p = wrf(p, S.b_ch[x]); p = wrf(p, S.b_task[x]); p = wrf(p, S.trust[x]);
		*p++ = S.nbad[x]; *p++ = O.high[x]; *p++ = (uint8_t)(S.status[x] | (O.fail_now[x] ? 0x80 : 0) | (O.pcaught[x] ? 0x40 : 0));   /* P6-24: bit 6 */
		*p++ = (uint8_t)(S.streak[x] > 255 ? 255 : S.streak[x]); *p++ = (uint8_t)(O.streak_t[x] > 255 ? 255 : O.streak_t[x]);
		p = wr16(p, O.last_neg[x]); p = wr16(p, S.hbad[x]); p = wr16(p, S.hneg[x]);   /* P6-20, P6-21 */
	}
	*p++ = (uint8_t)O.ntk;
	for (j = 0; j < O.ntk; j++) {
		uint16_t a = S.id[O.w[O.tk[j].a]], b = S.id[O.w[O.tk[j].b]];
		if (S.attack == ATTACK_FALSE_SYNC && j == 0 && O.nw >= 3) {             /* test hook: another worker in the first pair */
			int k2;
			for (k2 = 0; k2 < O.nw; k2++) if (k2 != O.tk[0].a && k2 != O.tk[0].b) { b = S.id[O.w[k2]]; break; }
		}
		p = wr16(p, a); p = wr16(p, b);
	}
	pn = p++;
	for (c = 0; c < S.nco && c < OPC; c++) {
		int y = S.coord[c]; float tr = O.jtr[y], bb = O.jb[y];
		if (y == me || !O.jinit[y]) continue;
		if (S.attack == ATTACK_LYING_JUDGE || p6_onoff_on()) tr = bb = 0.0f;   /* test hook; P6-6 on-off */
		p = wr16(p, S.id[y]); p = wrf(p, tr); p = wrf(p, bb); cnt++;
	}
	*pn = (uint8_t)cnt;
	if (O.cand_valid) memcpy(p, O.cand_hash, 8); else memset(p, 0, 8);
	p += 8;
	*p++ = (uint8_t)O.nvo;                                                  /* P6-23: audit verdicts */
	for (k = 0; k < O.nvo; k++) {
		p = wr16(p, O.vo[k].x); p = wr16(p, O.vo[k].acc); p = wr32(p, O.vo[k].as);
		*p++ = O.vo[k].pass; *p++ = O.vo[k].nvalid; *p++ = O.vo[k].nok; *p++ = O.vo[k].nsent;
	}
	len = tmsg_build(out, 0, MT_SYNC, TMSG_DEST_ALL, O.r, pl, (uint16_t)(p - pl));
	if (len <= 0) return;
	for (c = 0; c < S.nco && c < OPC; c++) if (S.coord[c] != me) send_ip(S.ip[S.coord[c]], out, len);
	/* the coordinator promoted for the next round gets it too (its copy of the table is not current).
	 * Measured 2026-12-13: with the rows of the announcement only, the promoted 18 missed the round
	 * before the change and did not know that 28 and 33 had been excluded */
	for (c = 0; c < S.nco && c < OPC; c++)
		if (O.chg_ready[c]) { int nn = nidx(rd16(O.chg_apl[c] + 8)); if (nn >= 0 && nn != me && !op_is_coord(nn)) send_ip(S.ip[nn], out, len); }
}

static void op_on_sync(const tmsg *m, uint64_t t)
{
	int x = nidx(m->sender);
	(void)t;
	if (x < 0 || m->length > SYNC_MAX) return;
	if (m->round + 1 < O.r || (m->round + 1 == O.r && O.dl_done)) { O.sync_late++; return; }
	memcpy(O.sync_pl[x], m->payload, m->length); O.sync_len[x] = m->length; O.sync_r[x] = m->round; O.sync_have[x] = 1;
}

/* SYNC of coordinator j for round r (P4-3c); fresh = 0: the first one after my promotion,
 * applied without checks (my copy of those rows is not current) */
static void op_check_sync(int j, uint32_t r)
{
	const uint8_t *p = O.sync_pl[j]; uint16_t len = O.sync_len[j];
	int o, c, nw, k, x, ntk, nj, ne = 0, fresh = O.sync_fresh[j], exp[MAXN], ids[OPW], q[OPW], ta[OPTK], tb[OPTK], nt;
	uint8_t why = 0;
	if (len < 7 || p[0] != 1 || rd32(p + 1) != r || O.snap[r % 2].r != r) { why = SYW_FORM; goto done; }
	c = p[5]; nw = p[6]; o = 7;
	if (c >= O.snap[r % 2].nco || O.snap[r % 2].coord[c] != j || nw > OPW || len < o + nw * SYROW + 1) { why = SYW_FORM; goto done; }
	for (x = 0; x < S.n; x++) if (O.snap[r % 2].status[x] == 1 && O.snap[r % 2].clu[x] == c && x != j) exp[ne++] = x;
	for (k = 0; k < nw; k++) {
		ids[k] = nidx(rd16(p + o + SYROW * k)); q[k] = p[o + SYROW * k + 2];
		if (ids[k] < 0) { why = SYW_FORM; goto done; }
		if (fresh && (k >= ne || exp[k] != ids[k])) why |= SYW_WORKERS;
	}
	if (fresh && ne != nw) why |= SYW_WORKERS;
	if (why & SYW_WORKERS) goto done;
	for (k = 0; k < nw; k++) {
		const uint8_t *w = p + o + SYROW * k; int oc = w[6], ot = w[5];
		x = ids[k];
		if (fresh) {
			float bc = S.b_ch[x], bt = S.b_task[x], tr = S.trust[x]; int sc = S.streak[x], st = O.streak_t[x];
			uint8_t nb = S.nbad[x], hi = O.high[x]; uint16_t hb = S.hbad[x], hn = S.hneg[x], ln = (oc == 2 || ot == 2) ? (uint16_t)r : O.last_neg[x];
			uint8_t stat = 1; uint32_t ar = O.acr[x];
			if (w[2] != op_quota(x)) why |= SYW_QUOTA;
			if ((w[21] & 0x3F) == ST_FAILED || (w[21] & 0x80)) {   /* FAILED in round r: penalty before the update (bit 7: also when excluded in r) */
				tr -= P[PK_HB_FAIL_PENALTY] / 1000.0f; if (tr < 0.0f) tr = 0.0f; stat = ST_FAILED;
			}
			op_row_update(x, oc, ot, &bc, &bt, &tr, &sc, &st, &nb, &hi, &hb, &hn);
			if (op_excl(x, r, &hb, &hn, &ar, 0, (w[21] & 0x40) != 0) == 3) stat = 3;   /* P6-23; P6-24 bit 6 */
			if (rd32(w + 7) != fbits(bc) || rd32(w + 11) != fbits(bt) || rd32(w + 15) != fbits(tr) || w[19] != nb || w[20] != hi ||
			    w[22] != (sc > 255 ? 255 : sc) || w[23] != (st > 255 ? 255 : st) || rd16(w + 24) != ln || rd16(w + 26) != hb || rd16(w + 28) != hn) why |= SYW_ROW;
			if ((w[21] & 0x3F) != stat) why |= SYW_STATUS;
			S.b_ch[x] = bc; S.b_task[x] = bt; S.trust[x] = tr; S.streak[x] = sc; O.streak_t[x] = st; S.nbad[x] = nb; O.high[x] = hi;
			O.last_neg[x] = ln; S.hbad[x] = hb; S.hneg[x] = hn; S.status[x] = stat; O.acr[x] = ar;
		} else {
			S.b_ch[x] = rdf(w + 7); S.b_task[x] = rdf(w + 11); S.trust[x] = rdf(w + 15);
			S.nbad[x] = w[19]; O.high[x] = w[20]; S.status[x] = w[21] & 0x3F; S.streak[x] = w[22]; O.streak_t[x] = w[23]; O.last_neg[x] = rd16(w + 24); S.hbad[x] = rd16(w + 26); S.hneg[x] = rd16(w + 28);
		}
		O.w_items[x][r % OPWIN] = w[3]; O.w_ref[x][r % OPWIN] = w[4];
		if (S.banned[x] && !O.ban_pend[x]) S.status[x] = 3;    /* P5j: a ban already applied stays (the row of the ban round still says 1) */
		if (S.status[x] == 3 || S.status[x] == ST_FAILED) O.snap[(r + 1) % 2].status[x] = S.status[x];   /* not a worker in r+1 */
	}
	o += nw * SYROW;
	if (!fresh)                    /* members of cluster c not listed were excluded before: my copy did not know */
		for (x = 0; x < S.n; x++) {
			int listed = 0;
			if (S.clu[x] != c || x == j || x == S.coord[c] || S.status[x] != 1) continue;
			for (k = 0; k < nw; k++) if (ids[k] == x) listed = 1;
			if (!listed) { S.status[x] = 3; O.snap[(r + 1) % 2].status[x] = 3; }
		}
	ntk = p[o++];
	if (ntk > OPTK || len < o + 4 * ntk + 1) { why |= SYW_FORM; goto done; }
	nt = op_pairs(q, nw, r, S.id[j], ta, tb, OPTK);
	if (nt != ntk) why |= SYW_PAIRS;
	for (k = 0; k < ntk && k < nt; k++)
		if (rd16(p + o + 4 * k) != S.id[ids[ta[k]]] || rd16(p + o + 4 * k + 2) != S.id[ids[tb[k]]]) why |= SYW_PAIRS;
	o += 4 * ntk;
	nj = p[o++];
	if (len < o + 10 * nj + 8) { why |= SYW_FORM; goto done; }
	for (k = 0; k < nj; k++) {
		int y = nidx(rd16(p + o + 10 * k));
		if (y < 0) continue;
		O.jt_recv[j][y] = rdf(p + o + 10 * k + 2); O.jb_recv[j][y] = rdf(p + o + 10 * k + 6); O.jt_have[j][y] = 1;
	}
	o += 10 * nj;
	{
		static const uint8_t zero[8];
		if (O.cand_valid && memcmp(p + o, zero, 8) != 0) { O.cand_compared++; if (memcmp(p + o, O.cand_hash, 8) != 0) O.cand_mismatch++; }
	}
	o += 8;
	if (len >= o + 1) {                                                     /* P6-23: verdicts of j, only as the auditor of the worker's cluster */
		int nv = p[o++];
		for (k = 0; k < nv && len >= o + 12; k++, o += 12) {
			int xv = nidx(rd16(p + o)), av = nidx(rd16(p + o + 2));
			if (xv < 0 || S.clu[xv] < 0 || S.nco < 2 || S.coord[(S.clu[xv] + 1) % S.nco] != j) continue;
			O.av_as[xv] = rd32(p + o + 4); O.av_pass[xv] = p[o + 8];
			if (p[o + 8] && av >= 0) O.aud_neg[av] = 1;
		}
	}
done:
	if (!fresh && !why) { O.sync_st[j] = SY_UNCHECKED; O.sync_unchecked++; O.sync_fresh[j] = 1; }
	else O.sync_st[j] = why ? SY_FAIL : SY_OK;
	O.sync_why[j] = why;
}

static float op_median(float *v, int n)
{
	int i, j;
	for (i = 1; i < n; i++) for (j = i; j > 0 && v[j - 1] > v[j]; j--) { float t = v[j]; v[j] = v[j - 1]; v[j - 1] = t; }
	if (n == 2) return v[1];                       /* two judges: the higher (one liar alone never demotes) */
	return n ? v[n / 2] : 0.0f;
}

static void op_store_change(int j, const uint8_t *p, uint16_t len)
{
	int c = p[5], s2, same = 0;
	if (c >= OPC || len > CHG_MAX) return;
	memcpy(O.chg_pl[j][c], p, len); O.chg_len[j][c] = len; O.chg_have[j][c] = 1;
	for (s2 = 0; s2 < S.n; s2++)
		if (O.chg_have[s2][c] && O.chg_len[s2][c] == len && memcmp(O.chg_pl[s2][c], p, len) == 0) same++;
	if (same >= 2 && !O.chg_ready[c]) {                                    /* P4-3e: 2 identical from current coordinators */
		O.chg_ready[c] = 1; O.chg_eff[c] = rd32(p + 1); memcpy(O.chg_apl[c], p, len); O.chg_alen[c] = len;
	}
}

static void op_on_change(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int j = nidx(m->sender), c;
	(void)t;
	if (!op_is_coord(j) || m->length < 12 || m->length > CHG_MAX) { O.chg_bad++; return; }
	c = p[5];
	if (c >= S.nco || c >= OPC || nidx(rd16(p + 6)) != S.coord[c] || j == S.coord[c]) { O.chg_bad++; return; }
	op_store_change(j, p, m->length);
}

static void op_apply_change(int c)
{
	const uint8_t *p = O.chg_apl[c]; uint16_t len = O.chg_alen[c];
	int D = nidx(rd16(p + 6)), N = nidx(rd16(p + 8)), me = nidx(S.me), o = 11, k, nco2, nr, x;
	int ys[OPC]; float yt[OPC], yb[OPC]; uint8_t listed[MAXN];
	memset(listed, 0, sizeof listed);
	O.chg_ready[c] = 0; O.chg_sent[c] = 0;
	for (x = 0; x < S.n; x++) O.chg_have[x][c] = 0;
	if (D < 0 || N < 0 || len < o + 1) return;
	nco2 = p[o++];
	for (k = 0; k < nco2 && k < OPC && o + 10 <= len; k++, o += 10) { ys[k] = nidx(rd16(p + o)); yt[k] = rdf(p + o + 2); yb[k] = rdf(p + o + 6); }
	if (o >= len) return;
	nr = p[o++];
	S.coord[c] = N; S.clu[N] = (int8_t)c; S.clu[D] = (int8_t)c; S.status[N] = 1;
	for (k = 0; k < nr && o + CHROW <= len; k++, o += CHROW) {
		const uint8_t *w = p + o; int i;
		if ((x = nidx(rd16(w))) < 0) continue;
		S.b_ch[x] = rdf(w + 2); S.b_task[x] = rdf(w + 6); S.trust[x] = rdf(w + 10);
		S.streak[x] = w[14]; O.streak_t[x] = w[15]; S.nbad[x] = w[16]; O.high[x] = w[17]; O.last_neg[x] = rd16(w + 18);
		for (i = 0; i < OPWIN; i++) { O.w_items[x][i] = w[20 + i]; O.w_ref[x][i] = w[30 + i]; }
		S.hbad[x] = rd16(w + 40); S.hneg[x] = rd16(w + 42);                    /* P6-20, P6-21 */
		S.status[x] = 1; S.clu[x] = (int8_t)c; listed[x] = 1;
	}
	for (x = 0; x < S.n; x++) if (S.clu[x] == c && x != N && S.status[x] == 1 && !listed[x]) S.status[x] = 3;   /* excluded before */
	if (S.banned[D]) S.status[D] = 3;      /* dev choice 6: a coordinator whose source is banned leaves as a dead one, deactivated */
	for (k = 0; k < nco2 && k < OPC; k++) if (ys[k] >= 0) { O.med_t[ys[k]] = yt[k]; O.med_b[ys[k]] = yb[k]; }
	if (O.n_applied < 4) { O.chg_log[O.n_applied].r = (uint16_t)O.r; O.chg_log[O.n_applied].c = (uint8_t)c; O.chg_log[O.n_applied].old = S.id[D]; O.chg_log[O.n_applied].nw = S.id[N]; }
	O.n_applied++;
	for (x = 0; x < S.n; x++) { O.jt_have[D][x] = 0; O.jt_have[x][D] = 0; O.jt_have[x][N] = 0; }
	O.jinit[N] = 0; O.jinit[D] = 0;
	if (me == N) {
		S.my_role = ROLE_COORD; S.my_cluster = c;
		memset(O.sync_fresh, 0, sizeof O.sync_fresh);
		memset(O.jinit, 0, sizeof O.jinit);
		for (k = 0; k < nco2 && k < OPC; k++) if (ys[k] >= 0 && ys[k] != me) { O.jinit[ys[k]] = 1; O.jtr[ys[k]] = yt[k]; O.jb[ys[k]] = yb[k]; O.jstreak[ys[k]] = 0; }
		for (x = 0; x < S.n; x++) { O.sent_c[x] = O.res_c[x] = O.ref_c[x] = O.hbrx_c[x] = 0; O.ts_last[x] = 0; O.hb_last[x] = 0; O.hb_missed[x] = 0; }
		O.qh = O.qt;
		O.nwait = 1; O.wait_d = D;
	} else if (me == D || (S.my_role == ROLE_WORKER && S.my_cluster == c)) {
		/* new coordinator: the SELF-REPORT counters restart with it */
		S.my_role = ROLE_WORKER; S.my_cluster = c;
		O.items_rx = O.items_done = O.refused_n = O.hb_tx = 0; O.qh = O.qt; O.coord_hb_last = 0; O.coord_missed = 0;
		if (me == D) memset(O.jinit, 0, sizeof O.jinit);
	}
}

/* deadline sync_deadline_ms into round O.r: SYNCs of round O.r - 1, medians, candidates, demotions */
static void op_deadline(void)
{
	static uint8_t pl[CHG_MAX], out[TMSG_MAX];
	uint32_t rp = O.r - 1, first = S.boot_last + 1;
	int me = nidx(S.me), c, x, k, cand[MAXN], nc = 0, ci = 0, used[MAXN], newc[OPC];
	float cc = P[PK_CANDIDATE_CAPABILITY] / 1000.0f;
	/* 1. SYNCs of round rp, if I was a coordinator in rp */
	if (O.r > first && O.snap[rp % 2].r == rp) {
		int was = 0;
		for (c = 0; c < O.snap[rp % 2].nco; c++) if (O.snap[rp % 2].coord[c] == me) was = 1;
		for (c = 0; was && c < O.snap[rp % 2].nco; c++) {
			int j = O.snap[rp % 2].coord[c];
			if (j == me) continue;
			if (O.sync_have[j] && O.sync_r[j] == rp) op_check_sync(j, rp);
			else { O.sync_st[j] = SY_MISSING; O.sync_why[j] = 0; }
			O.sync_have[j] = 0;
		}
	}
	/* 2. medians of the judges (P4-3b) */
	for (c = 0; c < S.nco && c < OPC; c++) {
		int y = S.coord[c], n = 0, k2; float vt[OPC], vb[OPC];
		for (k2 = 0; k2 < S.nco && k2 < OPC; k2++) {
			int jj = S.coord[k2];
			if (jj == y) continue;
			if (jj == me) { if (O.jinit[y]) { vt[n] = O.jtr[y]; vb[n] = O.jb[y]; n++; } }
			else if (O.jt_have[jj][y]) { vt[n] = O.jt_recv[jj][y]; vb[n] = O.jb_recv[jj][y]; n++; }
		}
		O.med_n[y] = (uint8_t)n;
		if (n) { O.med_t[y] = op_median(vt, n); O.med_b[y] = op_median(vb, n); S.trust[y] = O.med_t[y]; }
	}
	/* 3. candidate list (P4-3d) */
	for (x = 0; x < S.n; x++)
		if (S.status[x] == 1 && S.clu[x] >= 0 && !op_is_coord(x) && S.cap[x] >= cc && O.high[x] >= P[PK_PROMOTION_ROUNDS] &&
		    (O.last_neg[x] == 0 || O.last_neg[x] + P[PK_CANDIDATE_CLEAN_ROUNDS] <= rp)) cand[nc++] = x;
	p3_sort(cand, nc, 0);
	{
		uint8_t buf[2 * MAXN], h[32];
		for (k = 0; k < nc; k++) wr16(buf + 2 * k, S.id[cand[k]]);
		sha256(buf, (size_t)(2 * nc), h);
		int ok = 1;
		for (c = 0; c < S.nco && c < OPC; c++) if (S.coord[c] != me && !O.sync_fresh[S.coord[c]]) ok = 0;   /* table not complete yet */
		memcpy(O.cand_hash, h, 8); O.cand_valid = (uint8_t)ok; O.ncand = nc;
		for (k = 0; k < 4; k++) O.cand_first[k] = k < nc ? S.id[cand[k]] : 0;
	}
	/* 4. demotions (P4-3e): every coordinator plans all of them in cluster order (same
	 * choices everywhere), and announces those that are not its own */
	memset(used, 0, sizeof used);
	for (c = 0; c < S.nco && c < OPC; c++) {
		int y = S.coord[c], N = -1;
		newc[c] = -1;
		/* spec 14.1 (P5g): a coordinator I miss hb_missed_fail PEER_HBs in a row from is dead for me;
		 * the change is applied when 2 coordinators announce it (majority of the other 3) */
		if (O.chg_ready[c]) continue;                                    /* every coordinator plans every change (same choices) */
		if (y != me && O.peer_missed[y] >= P[PK_HB_MISSED_FAIL]) O.dead_seen++;
		else if (O.med_n[y] < 2 || O.med_t[y] >= P[PK_DEMOTION_TRUST] / 1000.0f) continue;
		/* decision P5g (user, C; spec 14.1), same rule for death and demotion: (1) the best
		 * candidate of the same cluster, (2) the first of the candidate list, (3) the best of the
		 * other clusters, (4) the best of its own cluster */
		for (k = 0; k < nc && N < 0; k++) if (!used[cand[k]] && S.clu[cand[k]] == c) N = cand[k];
		for (k = 0; k < nc && N < 0; k++) if (!used[cand[k]]) N = cand[k];
		for (ci = 0; ci < 2 && N < 0; ci++) {
			int v[MAXN], nv = 0;
			for (x = 0; x < S.n; x++)
				if (S.status[x] == 1 && S.clu[x] >= 0 && !op_is_coord(x) && !used[x] && (ci == 0 ? S.clu[x] != c : S.clu[x] == c && x != y)) v[nv++] = x;
			p3_sort(v, nv, 0);
			if (nv) N = v[0];
		}
		if (N < 0) continue;
		used[N] = 1; newc[c] = N;
	}
	for (c = 0; c < S.nco && c < OPC; c++) {
		int y = S.coord[c], N = newc[c], len, nr = 0; uint8_t *p = pl, *pn;
		if (N < 0 || y == me || O.chg_sent[c]) continue;
		*p++ = 2; p = wr32(p, O.r + 1); *p++ = (uint8_t)c; p = wr16(p, S.id[y]); p = wr16(p, S.id[N]); *p++ = (uint8_t)S.clu[N];
		*p++ = (uint8_t)S.nco;
		for (k = 0; k < S.nco && k < OPC; k++) {
			int z = k == c ? N : S.coord[k];
			float zt = k == c ? S.trust[N] : O.med_t[z], zb = k == c ? (S.b_ch[N] < S.b_task[N] ? S.b_ch[N] : S.b_task[N]) : O.med_b[z];
			if (k != c && z == me) { zt = O.med_t[me]; zb = O.med_b[me]; }
			p = wr16(p, S.id[z]); p = wrf(p, zt); p = wrf(p, zb);
		}
		pn = p++;
		for (x = 0; x < S.n; x++) {
			int i;
			if (!((S.status[x] == 1 && S.clu[x] == c && x != N) || x == y)) continue;
			if (p + CHROW > pl + CHG_MAX) break;
			p = wr16(p, S.id[x]);
			if (x == y) {                                                  /* the demoted coordinator: judges' medians */
				p = wrf(p, O.med_b[y]); p = wrf(p, O.med_b[y]); p = wrf(p, O.med_t[y]);
				*p++ = 0; *p++ = 0; *p++ = 0; *p++ = 0; p = wr16(p, (uint16_t)O.r);
				memset(p, 0, 2 * OPWIN); p += 2 * OPWIN; p = wr16(p, 0); p = wr16(p, 0);
			} else {
				p = wrf(p, S.b_ch[x]); p = wrf(p, S.b_task[x]); p = wrf(p, S.trust[x]);
				*p++ = (uint8_t)(S.streak[x] > 255 ? 255 : S.streak[x]); *p++ = (uint8_t)(O.streak_t[x] > 255 ? 255 : O.streak_t[x]);
				*p++ = S.nbad[x]; *p++ = O.high[x]; p = wr16(p, O.last_neg[x]);
				for (i = 0; i < OPWIN; i++) *p++ = O.w_items[x][i];
				for (i = 0; i < OPWIN; i++) *p++ = O.w_ref[x][i];
				p = wr16(p, S.hbad[x]); p = wr16(p, S.hneg[x]);                /* P6-20, P6-21 */
			}
			nr++;
		}
		*pn = (uint8_t)nr;
		len = tmsg_build(out, 0, MT_ROLE_ANNOUNCE, TMSG_DEST_ALL, S.round, pl, (uint16_t)(p - pl));
		if (len > 0) { send_all(out, len, (int)P[PK_CONTROL_COPIES]); O.n_ann++; O.chg_sent[c] = 1; op_store_change(me, pl, (uint16_t)(p - pl)); }
	}
}

static void op_end_round(void)
{
	static uint8_t ext[TMSG_MAX_PAYLOAD];
	uint8_t *e = ext; int k, j;
	if (S.my_role == ROLE_COORD) {
		op_timeouts(~0ull >> 1);                                          /* close what is still open */
		for (j = 0; j < O.ntk; j++) if (O.tk[j].st == TK_OPEN) { O.tk[j].st = TK_UNRESOLVED; O.unresolved++; }
		for (k = 0; k < O.nw; k++) {
			int x = O.w[k], wi = (int)(O.r % OPWIN);
			if (O.ck_st[k] == CK_SENT) O.ck_st[k] = CK_MISSING;
			/* P4-2c: refusal window, 20% rule */
			O.w_items[x][wi] = (uint8_t)(O.t_items[k] > 255 ? 255 : O.t_items[k]); O.w_ref[x][wi] = (uint8_t)(O.refused[k] > 255 ? 255 : O.refused[k]);
			O.win_items[k] = O.win_ref[k] = 0;
			for (j = 0; j < OPWIN; j++) { O.win_items[k] += O.w_items[x][j]; O.win_ref[k] += O.w_ref[x][j]; }
			O.ref_over[k] = O.refused[k] > 0 && 1000u * O.win_ref[k] > P[PK_REFUSAL_FRACTION] * O.win_items[k];
			/* P4c-1: one outcome per score per round */
			{                                                                 /* P6-25: slow round = negative (counts in the P6-21 window) */
				uint64_t lim = op_slow_limit_us(x, O.t_items[k], P[PK_SLOW_FACTOR]);
				O.slow[k] = lim && O.rmax_us[k] > lim;
				if (O.slow[k] && O.nslow < 255) O.nslow++;
			}
			O.out_t[k] = (O.t_neg[k] > 0 || O.ref_over[k] || O.slow[k]) ? 2 : O.t_valid[k] > 0 ? 1 : 0;
			O.out_c[k] = (O.ch_st[k] == CH_WRONG || O.ch_st[k] == CH_MISSING || O.ck_st[k] == CK_FAIL || O.ck_st[k] == CK_MISSING) ? 2 : 1;
			op_row_update(x, O.out_c[k], O.out_t[k], &S.b_ch[x], &S.b_task[x], &S.trust[x], &S.streak[x], &O.streak_t[x], &S.nbad[x], &O.high[x], &S.hbad[x], &S.hneg[x]);
			if (O.out_t[k] == 2 || O.out_c[k] == 2) O.last_neg[x] = (uint16_t)O.r;
			{                                                                 /* P6-23: proofs of this round (wrong signed answers) */
				int i2;
				for (i2 = 0; i2 < O.nit; i2++)
					if (O.it[i2].k == k && O.it[i2].wrong && O.it[i2].rawlen) {
						int s2 = O.prf_n[x] % 2;
						memcpy(O.prf[x][s2], O.it[i2].raw, O.it[i2].rawlen); O.prf_len[x][s2] = O.it[i2].rawlen; O.prf_n[x]++;
					}
			}
			if (op_excl(x, O.r, &S.hbad[x], &S.hneg[x], &O.acr[x], 1, O.pcaught[x]) == 3) S.status[x] = 3;   /* DEACTIVATED (P3a, spec 12.1; P6-23 audit) */
			if (O.acr[x] == O.r) op_audit_req(x);
		}
		op_audit_close();                                                 /* P6-23 */
		op_judge_round();
		memset(O.aud_neg, 0, sizeof O.aud_neg);
		op_send_sync();
	}
	*e++ = 19; *e++ = (uint8_t)S.my_role; *e++ = (uint8_t)(S.my_cluster < 0 ? 0xFF : S.my_cluster);
	e = wr32(e, O.items_rx); e = wr32(e, O.items_done); e = wr32(e, O.work_bad); e = wr32(e, O.hb_tx);
	e = wr16(e, O.coord_hb_rx); *e++ = O.coord_missed; e = wr32(e, O.proc_max_us);
	e = wr32(e, O.refused_n); e = wr32(e, O.refused_est); e = wr16(e, O.ck_rx);
	if (S.my_role == ROLE_COORD) {
		*e++ = (uint8_t)O.nw;
		for (k = 0; k < O.nw; k++) {
			int x = O.w[k];
			e = wr16(e, S.id[x]); *e++ = (uint8_t)O.quota[k]; *e++ = (uint8_t)O.t_items[k];
			*e++ = (uint8_t)O.t_valid[k]; *e++ = (uint8_t)O.t_neg[k]; *e++ = O.ch_st[k]; *e++ = (uint8_t)O.refused[k];
			*e++ = O.out_t[k]; *e++ = O.out_c[k];
			e = wr16(e, (uint16_t)(S.b_ch[x] * 1000.0f + 0.5f)); e = wr16(e, (uint16_t)(S.b_task[x] * 1000.0f + 0.5f));
			e = wr16(e, (uint16_t)(S.trust[x] * 1000.0f + 0.5f)); *e++ = S.nbad[x]; *e++ = O.high[x]; *e++ = S.status[x];
			e = wr16(e, O.hb_rx[x]); *e++ = O.hb_missed[x]; e = wr32(e, O.rmax_us[k]);
			*e++ = O.ck_kind; *e++ = O.ck_st[k]; *e++ = O.ck_why[k]; e = wr32(e, (uint32_t)O.ck_val[k]); e = wr32(e, O.ck_rtt_us[k]);
			e = wr16(e, O.win_items[k]); e = wr16(e, O.win_ref[k]); *e++ = O.ref_over[k];
		}
		*e++ = (uint8_t)O.ntk;
		for (j = 0; j < O.ntk; j++) {
			e = wr16(e, S.id[O.w[O.tk[j].a]]); e = wr16(e, S.id[O.w[O.tk[j].b]]);
			e = wr16(e, O.tk[j].c >= 0 ? S.id[O.w[O.tk[j].c]] : 0); *e++ = O.tk[j].st; *e++ = (uint8_t)(O.tk[j].self | O.tk[j].acc << 1);   /* ver 12: bits 1-3 acc */
		}
		*e++ = (uint8_t)O.thirds; *e++ = (uint8_t)O.selfc; *e++ = (uint8_t)O.anomalies; *e++ = (uint8_t)O.unresolved;
		e = wr32(e, O.t_assign_us);
		for (k = 0; k < O.nw; k++) O.hb_rx[O.w[k]] = 0;
		/* P4-3: one entry per coordinator (own included: its median as the others judge it) */
		*e++ = (uint8_t)S.nco;
		for (k = 0; k < S.nco; k++) {
			int y = S.coord[k];
			e = wr16(e, S.id[y]); *e++ = O.pc_st[y]; e = wr32(e, O.pc_rtt_us[y]); *e++ = O.sync_st[y]; *e++ = O.sync_why[y];
			*e++ = O.jout[y]; e = wr16(e, op_milli(O.jb[y])); e = wr16(e, op_milli(O.jtr[y]));
			e = wr16(e, op_milli(O.med_t[y])); *e++ = O.med_n[y]; *e++ = O.peer_rx[y]; *e++ = O.peer_missed[y];
			O.peer_rx[y] = 0;
		}
		*e++ = O.cand_valid ? (uint8_t)O.ncand : 0xFF;
		for (k = 0; k < 4; k++) e = wr16(e, k < O.ncand ? O.cand_first[k] : 0);
		memcpy(e, O.cand_hash, 8); e += 8;
		e = wr16(e, (uint16_t)O.cand_compared); e = wr16(e, (uint16_t)O.cand_mismatch);
		*e++ = (uint8_t)O.n_ann; e = wr16(e, (uint16_t)O.sync_unchecked); e = wr16(e, (uint16_t)O.sync_late); e = wr16(e, (uint16_t)O.chg_bad);
	} else *e++ = 0;
	/* P4-3e: changes of coordinator applied by this board (last 4) */
	e = wr32(e, O.wait_us);
	*e++ = (uint8_t)O.n_applied;
	for (k = 0; k < O.n_applied && k < 4; k++) {
		e = wr16(e, O.chg_log[k].r); *e++ = O.chg_log[k].c; e = wr16(e, O.chg_log[k].old); e = wr16(e, O.chg_log[k].nw);
	}
	/* ver 7 (P5e, P5f): FAILED this round, admissions decided, join state of this board */
	*e++ = O.n_failed; e = wr16(e, O.join_rx); e = wr16(e, O.join_ignored);
	*e++ = (uint8_t)O.nalog;
	for (k = 0; k < O.nalog; k++) { e = wr16(e, O.alog[k].id); e = wr16(e, O.alog[k].resp); *e++ = O.alog[k].valid; *e++ = O.alog[k].pass; *e++ = O.alog[k].mine; }
	*e++ = (uint8_t)O.js; e = wr16(e, O.js_resp); e = wr16(e, (uint16_t)O.js_eff); *e++ = O.js_valid; e = wr16(e, (uint16_t)O.js_nreq);
	/* ver 8 (P5h, 14.1): early round closes this round and their total, single coordinator ahead ignored, deaths seen at the deadline */
	*e++ = O.align_n; e = wr32(e, O.align_us); e = wr16(e, O.ahead_ignored); *e++ = O.dead_seen;
	/* ver 9 (P5i): the late board's capability, as measured by the coordinator that answered it */
	e = wr16(e, O.lj_id); *e++ = O.lj_cap; e = wr16(e, O.lj_cpu); e = wr32(e, O.lj_bw); *e++ = O.lj_ncpu; *e++ = O.lj_nbw;
	e = wr16(e, O.lj_cpu_mine); *e++ = O.lj_refused;                    /* ver 11 (dev choice 3) */
	/* ver 10 (P5j): bans seen since the boot (requested ID, ID bound to the source, round, matched by IP / MAC),
	 * messages dropped from banned sources, messages whose source differs from the sender's PARAMS IP or MAC */
	*e++ = (uint8_t)S.nban;
	for (k = 0; k < S.nban; k++) { e = wr16(e, S.bev[k].req); e = wr16(e, S.bev[k].bound); e = wr32(e, S.bev[k].round); *e++ = S.bev[k].by_ip; *e++ = S.bev[k].by_mac; }
	e = wr32(e, S.ban_drops); e = wr32(e, S.src_mismatch);
	/* ver 12 (P6): own attack code, items hit this round and since the start of the work, on-off first attack round */
	*e++ = (uint8_t)S.attack; e = wr16(e, (uint16_t)A.hits_r); e = wr32(e, A.hits); e = wr32(e, S.attack == ATTACK_COLLUSION ? A.col_lag_ms : A.onoff_r);
	/* ver 13 (P6-17): as coordinator, the drops of each worker's messages by round window,
	 * duplicate and anti-replay window (since the run start, only workers with any); replay copies
	 * not sent (ring full or too big) */
	{
		uint8_t *pn = e++, cnt = 0; int k2; uint32_t dd[3];
		if (S.my_role == ROLE_COORD)
			for (k2 = 0; k2 < O.nw && e - ext < (int)sizeof ext - 40; k2++) {
				tmsg_drops_from(S.id[O.w[k2]], dd);
				if (!dd[0] && !dd[1] && !dd[2]) continue;
				e = wr16(e, S.id[O.w[k2]]); e = wr32(e, dd[0]); e = wr32(e, dd[1]); e = wr32(e, dd[2]); cnt++;
			}
		*pn = cnt;
		e = wr32(e, rp_lost);
	}
	/* ver 14 (P6-20): window in use and each worker's bad-round history (bit 0 = this round) */
	*e++ = (uint8_t)P[PK_BAD_ROUNDS_WINDOW]; *e++ = (uint8_t)O.nw;
	for (k = 0; k < O.nw; k++) { e = wr16(e, S.id[O.w[k]]); e = wr16(e, S.hbad[O.w[k]]); }
	/* ver 15 (P6-21): negative-outcome window in use (exclude, rounds) and each worker's history */
	*e++ = (uint8_t)P[PK_NEG_EXCLUDE]; *e++ = (uint8_t)P[PK_NEG_WINDOW]; *e++ = (uint8_t)O.nw;
	for (k = 0; k < O.nw; k++) { e = wr16(e, S.id[O.w[k]]); e = wr16(e, S.hneg[O.w[k]]); }
	/* ver 16 (P6-23): audit on, requests sent (worker, auditor, proofs), verdicts given as the
	 * auditor (worker, accuser, round, passed, valid proofs, correct, sent), decisions applied to
	 * my rows (worker, 1 cancelled / 3 excluded), requests refused since the start */
	*e++ = (uint8_t)P[PK_PHASE3_AUDIT]; *e++ = (uint8_t)O.narq;
	for (k = 0; k < O.narq; k++) { e = wr16(e, O.arq[k].x); e = wr16(e, O.arq[k].aud); *e++ = O.arq[k].np; }
	*e++ = (uint8_t)O.nvo;
	for (k = 0; k < O.nvo; k++) {
		e = wr16(e, O.vo[k].x); e = wr16(e, O.vo[k].acc); e = wr32(e, O.vo[k].as);
		*e++ = O.vo[k].pass; *e++ = O.vo[k].nvalid; *e++ = O.vo[k].nok; *e++ = O.vo[k].nsent; *e++ = O.vo[k].sr;   /* ver 17 */
		e = wr16(e, O.vo[k].t_ms); e = wr16(e, O.vo[k].lim_ms);                                                     /* ver 19 */
	}
	*e++ = (uint8_t)O.ndec;
	for (k = 0; k < O.ndec; k++) { e = wr16(e, O.adec[k].x); *e++ = O.adec[k].res; }
	e = wr16(e, O.au_bad);
	*e++ = O.pch_n; *e++ = O.pch_caught;                                  /* ver 18, P6-24 */
	*e++ = S.my_role == ROLE_COORD ? O.nslow : 0;                         /* ver 19, P6-25: slow workers | ids */
	for (k = 0; k < O.nw && S.my_role == ROLE_COORD; k++) if (O.slow[k]) e = wr16(e, S.id[O.w[k]]);
	O.narq = O.nvo = O.ndec = 0;
	A.hits_r = 0;
	tparams_log_send_ext(S.round, (uint8_t)S.my_role, ext, (uint16_t)(e - ext));
	O.coord_hb_rx = 0; O.proc_max_us = 0;
}

static void op_apply_change(int c);

/* promoted: the SYNCs of the previous round from every coordinator of that round are in.
 * Measured 2026-12-13: waiting for the previous coordinator's only, the promoted 19 started
 * before 18's arrived and judged 18's next SYNCs against a stale copy */
static int op_all_syncs_in(void)
{
	uint32_t rp = O.r - 1; int c, me = nidx(S.me);
	for (c = 0; c < S.nco && c < OPC; c++) {
		int j = O.snap[rp % 2].coord[c];
		if (O.snap[rp % 2].r != rp) return 0;
		if (j != me && !(O.sync_have[j] && O.sync_r[j] == rp)) return 0;
	}
	return O.sync_have[O.wait_d] && O.sync_r[O.wait_d] == rp;
}

/* close the current round now: the round clock moves earlier by what was left of it */
static void op_align(uint64_t t)
{
	uint64_t d = op_t(O.r + 1) - t;
	S.t_r1 -= d;
	if (O.align_n < 255) O.align_n++;
	O.align_us += (uint32_t)(d * 1000000ull / S.cps);
}

static void op_begin_round(uint32_t r)
{
	int c, x;
	S.round = r;
	tmsg_set_round(1, r, P[PK_MAX_ROUND_JUMP], P[PK_MAX_ROUND_BEHIND]);
	O.r = r;
	for (c = 0; c < S.nco && c < OPC; c++) if (O.chg_ready[c] && O.chg_eff[c] <= r) op_apply_change(c);
	for (x = 0; x < S.n; x++)                                                 /* P5j: source banned */
		if (O.ban_pend[x]) {
			O.ban_pend[x] = 0;
			if (op_is_coord(x)) continue;          /* a coordinator: its PEER_HBs are dropped, it is replaced as a dead one (dev choice 6) */
			S.status[x] = 3; O.snap[r % 2].status[x] = 3;
		}
	if (keys_n_own() >= 2 && ((S.attack == ATTACK_SECOND_ID && S.attack_param == r) ||          /* test hook: second ID in the run */
	    (p6_worker_attack() && (S.attack_param >> 8 & 0xFFFF) && r == S.boot_last + (S.attack_param >> 8 & 0xFFFF)))) {   /* P6-9: malicious, work round k */
		static uint8_t pl[16], out[TMSG_MAX]; int len;
		wr64(pl, now()); wr32(pl + 8, declared_hz());
		len = tmsg_build(out, 1, MT_JOIN_REQ, TMSG_DEST_ALL, S.round, pl, 12);
		if (len > 0) send_all(out, len, 1);
	}
	for (c = 0; c < O.npend; c++)                                             /* P5f: admissions */
		if (O.pend[c].eff <= r) {
			x = O.pend[c].x;
			S.status[x] = 1; S.clu[x] = (int8_t)O.pend[c].c;
			O.hb_missed[x] = 0; O.hb_last[x] = 0; O.sent_c[x] = O.res_c[x] = O.ref_c[x] = O.hbrx_c[x] = 0; O.ts_last[x] = 0;
			O.pend[c] = O.pend[--O.npend]; c--;
		}
	if (O.js == 3 && r >= O.join_first) {                                     /* I am admitted: worker from this round */
		S.my_role = ROLE_WORKER; O.js = 0;
		O.items_rx = O.items_done = O.refused_n = O.hb_tx = 0; O.qh = O.qt; O.coord_hb_last = 0; O.coord_missed = 0;
	}
	O.n_failed = 0; O.nalog = 0; memset(O.fail_now, 0, sizeof O.fail_now); memset(O.pcaught, 0, sizeof O.pcaught); O.align_n = 0; O.align_us = 0; O.dead_seen = 0;
	/* snapshot of who coordinates whom in round r (for the SYNC check at the next deadline) */
	O.snap[r % 2].r = r; O.snap[r % 2].nco = S.nco;
	for (c = 0; c < S.nco && c < OPC; c++) O.snap[r % 2].coord[c] = S.coord[c];
	for (x = 0; x < S.n; x++) { O.snap[r % 2].clu[x] = S.clu[x]; O.snap[r % 2].status[x] = S.status[x]; }
	memset(O.pc_st, 0, sizeof O.pc_st); memset(O.sync_st, 0, sizeof O.sync_st); memset(O.sync_why, 0, sizeof O.sync_why);
	O.dl_done = O.pc_done = 0;
	if (S.attack == ATTACK_ONOFF && S.my_role == ROLE_COORD && !A.onoff_r) A.onoff_r = r + 1;   /* P6-6: attacks from the next round */
	p6_round_plan(r);                                                         /* P6-11 / P6-12 */
	p6_slander_pick(r);                                                       /* P6-13 */
	if (S.my_role == ROLE_COORD && !O.nwait) op_begin_coord();
}

static void op_poll(uint64_t t)
{
	uint32_t first = S.boot_last + 1;
	if (O.join_first > first) first = O.join_first;                          /* P5f: a joiner starts at its effective round */
	if (O.done) return;
	if (!O.on) {
		if (t < op_t(first)) return;
		O.on = 1; O.last = S.boot_last + P[PK_OP_ROUNDS];
		memset(O.sync_fresh, 1, sizeof O.sync_fresh);   /* all boards hold the same table after the election */
		O.t_next_hb = op_t(first) + (uint64_t)(S.me % 50) * S.ms;     /* HB spread over 50 ms by ID */
		op_begin_round(first);
	}
	/* P5h (user, B; spec 13.4): a coordinator closes its round early only when at least 2 of
	 * the other coordinators show a higher round in a PEER_HB of the last 2 s; one alone is
	 * ignored and counted. A worker follows its coordinator's HB (op_on_hb). */
	if (S.my_role == ROLE_COORD && t < op_t(O.r + 1)) {
		int k, ahead = 0;
		for (k = 0; k < S.nco; k++) {
			int y = S.coord[k];
			if (y != nidx(S.me) && O.peer_round_t[y] && t - O.peer_round_t[y] < 2000ull * S.ms && O.peer_round[y] > O.r &&
			    O.peer_round[y] <= O.r + P[PK_MAX_ROUND_JUMP]) ahead++;
		}
		if (ahead >= 2) op_align(t);
		else if (ahead == 1 && t - O.t_ahead > 1000ull * S.ms) { O.t_ahead = t; if (O.ahead_ignored < 65535) O.ahead_ignored++; }
	}
	if (t >= op_t(O.r + 1)) {
		op_end_round();
		if (O.r >= O.last) { O.done = 1; return; }
		op_begin_round(O.r + 1);
	}
	if (S.my_role == ROLE_COORD && O.nwait && (op_all_syncs_in() || t >= op_t(O.r) + (uint64_t)P[PK_TIMEOUT_MS] * S.ms)) {
		/* promoted: the SYNCs of the round before (unchecked: my copy was not current), then the first WORKs */
		int x;
		O.nwait = 0; O.wait_us = (uint32_t)((t - op_t(O.r)) * 1000000ull / S.cps);
		for (x = 0; x < S.n; x++)
			if (O.sync_have[x] && O.sync_r[x] + 1 == O.r) { O.sync_fresh[x] = 0; op_check_sync(x, O.r - 1); O.sync_have[x] = 0; }
		for (x = 0; x < S.n; x++) O.snap[O.r % 2].status[x] = S.status[x];
		op_begin_coord();
	}
	if (S.my_role == ROLE_COORD && !O.nwait) {
		op_timeouts(t);
		if (!O.dl_done && t >= op_t(O.r) + (uint64_t)P[PK_SYNC_DEADLINE_MS] * S.ms) { O.dl_done = 1; op_deadline(); }
		if (!O.pc_done && t >= op_t(O.r) + (uint64_t)P[PK_PEER_CHALLENGE_MS] * S.ms) { O.pc_done = 1; op_send_peer_challenges(); }
	}
	if ((S.my_role == ROLE_COORD || S.my_role == ROLE_WORKER) && t >= O.t_next_hb) {
		uint64_t ts = O.t_next_hb, hb = (uint64_t)P[PK_HB_MS] * S.ms;
		O.t_next_hb += hb;
		op_send_hb(t, ts >= op_t(O.r) ? (int)((ts - op_t(O.r)) / hb) : -1);
	}
}

/* ---- block P5: FAILED workers and (re)admission (spec 14.2-14.4; P5e, P5f) ----------
 *   - JOIN_REQ (broadcast, exempt from the round window): ts u64 | hz u32 (as ANNOUNCE:
 *     reference of the TIMESTAMP and SELF-REPORT checks). Sent every adm_slot_ms until the
 *     first challenge, by a board restarted by the PC (START with payload 1) or by a worker
 *     whose coordinator's HB says FAILED;
 *   - the coordinator of its cluster answers (a node in no cluster: the coordinator with
 *     fewest workers, lowest ID): 10 ADM_CHALLENGEs in broadcast, one per adm_slot_ms, the
 *     kinds of the boot admission (7k), seeds per 7j, round = current; the board answers each
 *     at once (ADM_ANSWER, broadcast); every coordinator records arrival times and results
 *     and judges them with the boot rules (judge of one node);
 *   - the answering coordinator sends ADMITTED ver 2: 2 | id u16 | pass u8 | valid u8 |
 *     cluster u8 | effective round u32 | ms since the start of the current round u16 | nco u8 |
 *     nco x coordinator u16. pass = valid >= adm_pass_valid; the values of the table are kept
 *     (spec 14.3); every coordinator applies it at the effective round and logs its own count;
 *     the board learns the round, its timing and the coordinators from it. */
static uint8_t jn_kind(int x, int s)
{
	static const uint8_t K[NSLOT] = { WK_HASH, WK_SEQUENCE, WK_RANGE, WK_MATVEC, K_ECHO, K_TIMESTAMP, K_SELFREPORT, 0, 0, 0 };
	int i = (s + S.id[x]) % NSLOT;
	return i < 7 ? K[i] : COMPUTE[(S.id[x] + i - 7) % 4];
}

static void jn_send_req(void)
{
	static uint8_t pl[16], out[TMSG_MAX];
	int len;
	wr64(pl, now()); wr32(pl + 8, declared_hz());
	len = tmsg_build(out, 0, MT_JOIN_REQ, TMSG_DEST_ALL, S.round, pl, 12);
	if (len > 0) send_all(out, len, 1);
	O.js_nreq++;
}

/* P5f, P5i: a late board of PARAMS (flag LATE) enters every board's table at its first message
 * (JOIN_REQ, its ADM_CHALLENGE or ADMITTED), appended: same index everywhere (one late board) */
static void jn_add(uint16_t id)
{
	int i;
	if (nidx(id) >= 0 || S.n >= MAXN) return;
	for (i = 0; i < tparams_n_nodes(); i++) {
		const tp_node *nd = tparams_node(i);
		if (nd->id != id || !(nd->flags & TP_FLAG_LATE)) continue;
		S.id[S.n] = id; S.ip[S.n] = nd->ip; S.status[S.n] = 0; S.clu[S.n] = -1; S.late[S.n] = 1;
		S.trust[S.n] = 0; S.b_ch[S.n] = S.b_task[S.n] = 0; S.cap[S.n] = 0;
		S.n++;
		return;
	}
}

/* P5i: the late board sends cap_transfer_bytes 3 times to the coordinator that answers it (the
 * boot transfer, decision P2c): "TD" packets with round byte 0xFF, paced at its own link speed */
static void jn_send_xfer(int k)
{
	static uint8_t pkt[TMSG_MAX];
	int x = nidx(O.js_resp), i, n; uint32_t bytes = P[PK_CAP_TRANSFER_BYTES], per = P[PK_XFER_PKT_BYTES], off;
	uint8_t in[8], h[32];
	if (x < 0 || per + 16 > TMSG_MAX || per == 0) return;
	if (bytes > XFER_MAX) bytes = XFER_MAX;
	wr32(in, 0xFFFFFFFFu); wr16(in + 4, (uint16_t)k); wr16(in + 6, S.id[x]);
	keys_prf(0, in, sizeof in, h);
	echo_fill(xbuf, bytes, rd64(h));
	n = (int)((bytes + per - 1) / per);
	for (i = 0, off = 0; i < n; i++, off += per) {
		uint32_t dl = bytes - off < per ? bytes - off : per;
		pkt[0] = 'T'; pkt[1] = 'D'; wr32(pkt + 2, tparams_run_id()); wr16(pkt + 6, S.me);
		pkt[8] = 0xFF; pkt[9] = (uint8_t)k; pkt[10] = (uint8_t)i; pkt[11] = (uint8_t)n;
		wr32(pkt + 12, fnv32(xbuf + off, dl));
		memcpy(pkt + 16, xbuf + off, dl);
		send_ip(S.ip[x], pkt, (int)(16 + dl));
	}
}

static void jn_xfer_rx(const uint8_t *rx, uint16_t n, uint64_t t)
{
	int k = rx[9];
	if (!O.ja.active || O.ja.resp != nidx(S.me) || nidx(rd16(rx + 6)) != O.ja.x || k >= 3) return;
	if (!O.jx[k].started) { O.jx[k].started = 1; O.jx[k].n = rx[11]; O.jx[k].next = 0; }
	if (O.jx[k].broken) return;
	if (rx[10] != O.jx[k].next || rx[11] != O.jx[k].n) { O.jx[k].broken = 1; return; }
	if (fnv32(rx + 16, n - 16u) != rd32(rx + 12)) { O.jx[k].broken = 1; return; }
	if (rx[10] == 0) O.jx[k].t_first = t; else O.jx[k].bytes_after_first += n - 12u;
	O.jx[k].t_last = t; O.jx[k].next++; O.jx[k].got++;
}

/* P5i: capability of the late board x, by the coordinator that answers it: CPU per compute
 * kind = time of the answer minus the network time (the fastest TIMESTAMP / SELF-REPORT round
 * trip), compared with the best median of that kind at the boot (P2f-1); bandwidth = median of
 * the 3 transfers / best of the boot; capability as at the boot (weights, 2 decimals) */
static float jn_cpu(int x, int *nall_out)
{
	float smp[NSLOT], kmed, nk[5];
	uint64_t net = 0; int s, kk, n5 = 0, nall = 0;
	for (s = 0; s < NSLOT; s++) {
		rec_t *r = &S.r[x][s];
		if ((r->kind == K_TIMESTAMP || r->kind == K_SELFREPORT) && r->have_a && r->t_a > r->t_c && (!net || r->t_a - r->t_c < net)) net = r->t_a - r->t_c;
	}
	for (kk = WK_HASH; kk <= WK_SEQUENCE; kk++) {
		int nt = 0;
		for (s = 0; s < NSLOT; s++) {
			rec_t *r = &S.r[x][s];
			if (r->kind != kk || !r->valid || !r->have_a || r->t_a <= r->t_c + net) continue;
			smp[nt++] = (float)((r->t_a - r->t_c - net) * 1000000ull / S.cps);
		}
		nall += nt;
		kmed = medianf(smp, nt);
		if (nt && kmed > 0 && S.cpu_best[kk] > 0) nk[n5++] = S.cpu_best[kk] / kmed;
	}
	*nall_out = nall;
	return medianf(nk, n5);
}

static void jn_capability(int x)
{
	float bw[3], c, b = 0, w = P[PK_CAP_WEIGHT_CPU] / 1000.0f;
	int s, nb = 0, nall = 0;
	c = jn_cpu(x, &nall);
	for (s = 0; s < 3; s++)
		if (O.jx[s].started && !O.jx[s].broken && O.jx[s].got == O.jx[s].n && O.jx[s].t_last > O.jx[s].t_first)
			bw[nb++] = (float)O.jx[s].bytes_after_first * 8000.0f / (float)((O.jx[s].t_last - O.jx[s].t_first) * 1000000ull / S.cps);
	if (nb && S.bw_best > 0) b = medianf(bw, nb) / S.bw_best;
	O.lj_id = S.id[x]; O.lj_ncpu = (uint8_t)nall; O.lj_nbw = (uint8_t)nb;
	O.lj_cpu = (uint16_t)(c * 1000.0f + 0.5f); O.lj_bw = nb ? (uint32_t)medianf(bw, nb) : 0;
	O.lj_cap = (uint8_t)((w * c + (1.0f - w) * b) * 100.0f + 0.5f);
}

/* the values of a late board, at its ADMITTED: spec 14.4 trust 0.5 (trust_init), b = valid/10 */
static void jn_late_values(int x, uint8_t valid, uint8_t cap100)
{
	if (!S.late[x]) return;
	S.late[x] = 0;
	S.cap[x] = cap100 / 100.0f;
	S.trust[x] = P[PK_TRUST_INIT] / 1000.0f;
	S.b_ch[x] = S.b_task[x] = valid / 10.0f;
}

/* board restarted by the PC (PARAMS then START with payload 1): knows only PARAMS */
static void jn_start(uint64_t t)
{
	int i;
	memset(&S, 0, sizeof S);
	S.boot_last = P[PK_BOOT_ROUNDS]; tmsg_set_boot_last(S.boot_last);
	op_reset();
	S.me = keys_own_id(0);
	S.cps = hw_cps(); S.ms = (uint32_t)(S.cps / 1000);
	S.t0 = t;
	S.attack = (uint32_t)tparams_own_attack(&S.attack_param);
	for (i = 0; i < tparams_n_nodes() && S.n < MAXN; i++) {
		const tp_node *nd = tparams_node(i);
		if (!(nd->flags & TP_FLAG_PROTOCOL) && nd->id != S.me) continue;
		S.id[S.n] = nd->id; S.ip[S.n] = nd->ip; S.status[S.n] = 1; S.clu[S.n] = -1; S.n++;
	}
	S.my_role = ROLE_NONE; S.my_cluster = -1;
	S.phase = PH_CLUSTER; S.p3_logged = 1;
	tmsg_set_round(1, 0, 0xFFFFFF, 0xFFFFFF);          /* round unknown: anything until ADMITTED */
	O.js = 1; O.js_next = t;
}

static int jn_fewest(void)
{
	int c, best = -1, bn = 0;
	for (c = 0; c < S.nco; c++) {
		int x, n = 0;
		for (x = 0; x < S.n; x++) if (S.status[x] == 1 && S.clu[x] == c && x != S.coord[c]) n++;
		if (best < 0 || n < bn || (n == bn && S.id[S.coord[c]] < S.id[S.coord[best]])) { best = c; bn = n; }
	}
	return best;
}

static void jn_on_req(const tmsg *m, uint64_t t)
{
	int x = nidx(m->sender), s, c;
	O.join_rx++;
	if (x < 0 || m->length < 12 || S.status[x] == 3 || op_is_coord(x) || !O.on || O.nwait) { O.join_ignored++; return; }
	if (O.ja.active) { if (O.ja.x != x) O.join_ignored++; return; }       /* one admission at a time; it repeats */
	for (s = 0; s < O.npend; s++) if (O.pend[s].x == x) return;           /* already admitted, waiting */
	if (S.status[x] == 1 && S.clu[x] == S.my_cluster) op_fail(x);          /* it restarted: a failure (P5e) */
	c = S.clu[x] >= 0 && S.clu[x] < S.nco ? S.clu[x] : jn_fewest();
	if (c < 0) { O.join_ignored++; return; }
	memset(&O.ja, 0, sizeof O.ja); memset(O.jx, 0, sizeof O.jx);
	O.ja.active = 1; O.ja.x = x; O.ja.resp = S.coord[c]; O.ja.sent = -1;
	O.ja.t0 = t + (uint64_t)P[PK_ADM_SLOT_MS] * S.ms;
	S.announced[x] = 1; S.ann_ts[x] = rd64(m->payload); S.ann_hz[x] = rd32(m->payload + 8); S.ann_arr[x] = t;
	memset(S.r[x], 0, sizeof S.r[x]); S.echo_alen[x] = 0;
	for (s = 0; s < NSLOT; s++) { S.kind[x][s] = jn_kind(x, s); S.chall[x][s] = S.id[O.ja.resp]; }
	if (S.jobs_head == S.jobs_tail) S.jobs_head = S.jobs_tail = 0;
}

static void jn_send_challenge(int s)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	int x = O.ja.x, len; uint8_t in[12], h[32], sd[24], k = S.kind[x][s], *p = pl; uint32_t size = task_size(k); uint64_t seed;
	wr32(in, (uint32_t)(x * NSLOT + s)); wr64(in + 4, now());
	keys_prf(0, in, sizeof in, h);
	wr64(sd, tparams_seed()); wr32(sd + 8, S.round); wr16(sd + 12, S.me); wr16(sd + 14, S.id[x]); wr64(sd + 16, rd64(h));
	sha256(sd, sizeof sd, h);
	seed = rd64(h);
	p = wr16(p, S.id[x]); *p++ = (uint8_t)s; *p++ = k; p = wr32(p, size); p = wr64(p, seed);
	if (k == K_ECHO) { echo_fill(p, size, seed); p += size; }
	len = tmsg_build(out, 0, MT_ADM_CHALLENGE, TMSG_DEST_ALL, S.round, pl, (uint16_t)(p - pl));
	if (len > 0) send_all_last(out, len, 1, S.id[x]);                     /* P1d: the board gets it last */
	{
		rec_t *r = &S.r[x][s];
		r->have_c = 1; r->from = S.me; r->kind = k; r->size = size; r->seed = seed; r->t_c = now();
		if (k == K_ECHO) echo_fill(S.echo_c[x], size, seed);
		if (k < K_ECHO && S.jobs_tail < MAXN * NSLOT) { S.job[S.jobs_tail][0] = (uint16_t)x; S.job[S.jobs_tail][1] = (uint16_t)s; S.jobs_tail++; }
	}
}

static void jn_on_challenge(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int x, s; uint8_t k; uint32_t size; uint64_t seed; rec_t *r;
	if (m->length < 16 || (x = nidx(rd16(p))) < 0) return;
	s = p[2]; k = p[3]; size = rd32(p + 4); seed = rd64(p + 8);
	if (s >= NSLOT || (k == K_ECHO && m->length != 16 + size)) return;
	if (S.id[x] == S.me) {                                                    /* my admission: answer at once */
		if (O.js != 1 && O.js != 2) return;
		O.js = 2; O.js_resp = m->sender;
		S.adm_round = m->round;
		if (!S.round) S.round = m->round;
		answer_own(s, k, size, seed, p + 16, t);
		if (s == NSLOT - 1 && !O.jx_t0) { O.jx_t0 = t + 300ull * S.ms; O.jx_sent = -1; }   /* P5i: transfers 300 ms apart */
		return;
	}
	if (S.my_role != ROLE_COORD || !O.ja.active || x != O.ja.x || m->sender != S.id[O.ja.resp]) return;
	if (k != S.kind[x][s] || size != task_size(k)) return;
	r = &S.r[x][s];
	if (r->have_c) return;
	r->have_c = 1; r->from = m->sender; r->kind = k; r->size = size; r->seed = seed; r->t_c = t;
	if (k == K_ECHO) memcpy(S.echo_c[x], p + 16, size);
	else if (k < K_ECHO && S.jobs_tail < MAXN * NSLOT) { S.job[S.jobs_tail][0] = (uint16_t)x; S.job[S.jobs_tail][1] = (uint16_t)s; S.jobs_tail++; }
}

static void jn_on_answer(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int x = nidx(m->sender), s; rec_t *r; uint16_t dl;
	if (!O.ja.active || x != O.ja.x || m->length < 4) return;
	s = p[0]; dl = rd16(p + 2);
	if (s >= NSLOT || p[1] != S.kind[x][s] || m->length != 4u + dl) return;
	r = &S.r[x][s];
	if (r->have_a) return;
	r->have_a = 1; r->t_a = t;
	if (p[1] < K_ECHO) { r->rlen = dl > sizeof r->res ? sizeof r->res : (uint8_t)dl; memcpy(r->res, p + 4, r->rlen); }
	else if (p[1] == K_ECHO) { S.echo_alen[x] = dl > ECHO_MAX ? ECHO_MAX : dl; memcpy(S.echo_a[x], p + 4, S.echo_alen[x]); }
	else if (p[1] == K_TIMESTAMP && dl >= 8) r->ts = rd64(p + 4);
	else if (p[1] == K_SELFREPORT && dl >= 6) r->sr_hz = rd32(p + 4);
}

static int jn_judge(int x)
{
	int s, v = 0;
	judge_one(x);
	for (s = 0; s < NSLOT; s++) v += S.r[x][s].valid;
	return v;
}

static void jn_log(int x, int resp, uint8_t valid, uint8_t pass, uint8_t mine)
{
	if (O.nalog >= 2) return;
	O.alog[O.nalog].id = S.id[x]; O.alog[O.nalog].resp = S.id[resp]; O.alog[O.nalog].valid = valid;
	O.alog[O.nalog].pass = pass; O.alog[O.nalog].mine = mine; O.nalog++;
}

static void jn_on_admitted(const tmsg *m, uint64_t t)
{
	const uint8_t *p = m->payload; int x, k, c, nco; uint32_t eff;
	if (m->length < 15 || p[0] != 2 || (x = nidx(rd16(p + 1))) < 0) return;
	c = p[5]; eff = rd32(p + 6); nco = p[12];
	if (m->length < 13 + 2 * nco) return;
	if (S.id[x] != S.me && m->length >= 13 + 2 * nco + 10 && p[13 + 2 * nco]) {   /* P5i: a late board, measured by the sender */
		const uint8_t *q = p + 13 + 2 * nco;
		if (c < S.nco && m->sender == S.id[S.coord[c]]) {
			int ok = 1;
			O.lj_id = S.id[x]; O.lj_cap = q[1]; O.lj_cpu = rd16(q + 2); O.lj_bw = rd32(q + 4); O.lj_ncpu = q[8]; O.lj_nbw = q[9];
			if (S.my_role == ROLE_COORD && O.ja.active && O.ja.x == x) {          /* dev choice 3: my own CPU measure */
				int na2; float mine;
				if (!O.ja.judged) { O.ja.valid = (uint8_t)jn_judge(x); O.ja.judged = 1; }
				mine = jn_cpu(x, &na2);
				O.lj_cpu_mine = (uint16_t)(mine * 1000.0f + 0.5f);
				if (P[PK_LATE_CPU_TOL] && (O.lj_cpu_mine > O.lj_cpu ? O.lj_cpu_mine - O.lj_cpu : O.lj_cpu - O.lj_cpu_mine) > P[PK_LATE_CPU_TOL]) {
					ok = 0; if (O.lj_refused < 255) O.lj_refused++;
				}
			}
			if (!ok) return;                                                  /* refused: not adopted, not admitted by me */
			if (p[3]) jn_late_values(x, p[4], q[1]);
		}
	}
	if (S.id[x] == S.me) {                                                    /* my admission */
		uint64_t t_start;
		if (O.js != 2 || m->sender != O.js_resp) return;
		O.js_valid = p[4];
		if (!p[3]) { O.js = 4; return; }                                        /* refused: stays out */
		if (nco > OPC) return;
		for (k = 0; k < nco; k++) { int y = nidx(rd16(p + 13 + 2 * k)); if (y < 0) return; S.coord[k] = y; S.clu[y] = (int8_t)k; }
		S.nco = nco; S.my_cluster = c; S.clu[nidx(S.me)] = (int8_t)c;
		t_start = t - (uint64_t)rd16(p + 10) * S.ms;                          /* start of round m->round on my clock */
		if (!O.on) S.t_r1 = t_start - (uint64_t)m->round * P[PK_ROUND_MS] * S.ms;   /* op_t(r) = t_round(r + 1) */
		if (m->length >= 13 + 2 * nco + 11) { S.boot_last = p[13 + 2 * nco + 10]; tmsg_set_boot_last(S.boot_last); }
		O.join_first = eff; O.js_eff = eff; O.js = 3;
		if (!O.on) O.t_next_hb = op_t(eff) + (uint64_t)(S.me % 50) * S.ms;
		return;
	}
	if (S.my_role != ROLE_COORD || c >= S.nco || m->sender != S.id[S.coord[c]]) return;    /* from the coordinator of that cluster */
	for (k = 0; k < O.npend; k++) if (O.pend[k].x == x) return;
	{
		uint8_t mine = 0xFF;                                                  /* 0xFF: I did not see this admission */
		if (O.ja.active && O.ja.x == x) { if (!O.ja.judged) { O.ja.valid = (uint8_t)jn_judge(x); O.ja.judged = 1; } mine = O.ja.valid; O.ja.active = 0; }
		jn_log(x, nidx(m->sender), p[4], p[3], mine);
	}
	if (p[3] && O.npend < 4) { O.pend[O.npend].x = x; O.pend[O.npend].c = c; O.pend[O.npend].eff = eff; O.npend++; }
}

static void jn_poll(uint64_t t)
{
	uint64_t slot = (uint64_t)P[PK_ADM_SLOT_MS] * S.ms;
	if ((O.js == 1 || O.js == 2) && O.js_nreq < 60 && t >= O.js_next) {       /* joiner: JOIN_REQ until the first challenge */
		O.js_next = t + slot;
		if (O.js == 1) jn_send_req();
	}
	if (O.jx_t0 && O.js == 2 && t >= O.jx_t0) {                              /* joiner: P5i transfers */
		int k = (int)((t - O.jx_t0) / (300ull * S.ms));
		if (k < 3 && k > O.jx_sent) { O.jx_sent = k; jn_send_xfer(k); }
	}
	if (S.my_role != ROLE_COORD || !O.ja.active) return;
	if (t >= O.ja.t0 && O.ja.resp == nidx(S.me)) {
		int s = (int)((t - O.ja.t0) / slot);
		if (s < NSLOT && s > O.ja.sent) { O.ja.sent = s; jn_send_challenge(s); }
	}
	/* judged after the last slot + timeout + 1 s for the recomputations */
	if (t >= O.ja.t0 + NSLOT * slot + (uint64_t)P[PK_TIMEOUT_MS] * S.ms + 1000ull * S.ms && !O.ja.judged) {
		int x = O.ja.x;
		O.ja.valid = (uint8_t)jn_judge(x); O.ja.judged = 1;
		if (O.ja.resp == nidx(S.me)) {
			static uint8_t pl[48], out[TMSG_MAX];
			uint8_t *p = pl; int k, len, pass = O.ja.valid >= P[PK_ADM_PASS_VALID], c = S.clu[x] >= 0 ? S.clu[x] : S.my_cluster;
			uint32_t into = (uint32_t)((t - op_t(O.r)) / S.ms), eff = O.r + (into + 1500 < P[PK_ROUND_MS] ? 1 : 2);
			if (S.late[x]) jn_capability(x);
			*p++ = 2; p = wr16(p, S.id[x]); *p++ = (uint8_t)pass; *p++ = O.ja.valid; *p++ = (uint8_t)c;
			p = wr32(p, eff); p = wr16(p, (uint16_t)into); *p++ = (uint8_t)S.nco;
			for (k = 0; k < S.nco; k++) p = wr16(p, S.id[S.coord[k]]);
			/* P5i tail: late flag | cap x100 | CPU_norm x1000 u16 | bandwidth kbit/s u32 | CPU samples | transfers */
			*p++ = S.late[x]; *p++ = S.late[x] ? O.lj_cap : 0; p = wr16(p, S.late[x] ? O.lj_cpu : 0); p = wr32(p, S.late[x] ? O.lj_bw : 0);
			*p++ = S.late[x] ? O.lj_ncpu : 0; *p++ = S.late[x] ? O.lj_nbw : 0;
			*p++ = (uint8_t)S.boot_last;                                      /* P5k: the joiner's work rounds */
			if (pass) jn_late_values(x, O.ja.valid, O.lj_cap);
			len = tmsg_build(out, 0, MT_ADMITTED, TMSG_DEST_ALL, S.round, pl, (uint16_t)(p - pl));
			if (len > 0) send_all(out, len, (int)P[PK_CONTROL_COPIES]);
			jn_log(x, O.ja.resp, O.ja.valid, (uint8_t)pass, O.ja.valid);
			if (pass && O.npend < 4) { O.pend[O.npend].x = x; O.pend[O.npend].c = c; O.pend[O.npend].eff = eff; O.npend++; }
			O.ja.active = 0;
		}
	}
	if (t >= O.ja.t0 + NSLOT * slot + 10000ull * S.ms) O.ja.active = 0;   /* no ADMITTED from the answering coordinator */
}

/* ---- main loop ------------------------------------------------------- */
static int pick(int prio_only)
{
	int i, best_p = -1, best_n = -1;
	int waitable = tparams_status() == TP_OK && (S.phase == PH_IDLE || S.phase == PH_ANNOUNCE);
	for (i = 0; i < RQ; i++) {
		const uint8_t *d;
		int prio;
		if (!rq[i].used) continue;
		d = rq[i].d;
		if (rq[i].n < TMSG_HDR) { if (best_p < 0 || rq[i].seq < rq[best_p].seq) best_p = i; continue; }   /* the parser counts it */
		/* an ANNOUNCE that arrives before our own START waits (START reaches the boards
		 * a few ms apart): measured 2026-12-11, without this the later boards missed
		 * the ANNOUNCE of the earlier ones */
		/* (only while a run is really on its way to that phase; otherwise the parser decides) */
		if (waitable && d[3] == MT_ANNOUNCE && S.phase == PH_IDLE) continue;
		/* admission messages wait until the participant list is closed */
		if (waitable && (d[3] == MT_ADM_CHALLENGE || d[3] == MT_ADM_ANSWER || d[3] == MT_JUDGEMENT || d[3] == MT_ADMITTED)) continue;
		/* a JUDGEMENT of a round whose JUDGEMENT I have not sent yet waits (boards a few ms ahead) */
		if (S.phase == PH_BOOT && d[3] == MT_JUDGEMENT && rq[i].n >= TMSG_HDR && rd32(d + 14) > (uint32_t)S.p2_judged) continue;
		/* priority: decided on a header/payload peek only; the message is used only after its signature check */
		prio = d[3] == MT_PARAMS || d[3] == MT_START ||
		       (d[3] == MT_ADM_CHALLENGE && rq[i].n >= TMSG_HDR + 2 && rd16(d + TMSG_HDR) == S.me);
		if (prio) { if (best_p < 0 || rq[i].seq < rq[best_p].seq) best_p = i; }
		else if (best_n < 0 || rq[i].seq < rq[best_n].seq) best_n = i;
	}
	if (best_p >= 0) return best_p;
	return prio_only ? -1 : best_n;
}

void proto_poll(void)
{
	uint64_t t = now();
	int i, guard = 0;

	if (S.phase == PH_ANNOUNCE && t >= S.t0 + (uint64_t)P[PK_ANNOUNCE_MS] * S.ms) close_list();
	if (S.phase == PH_ADMISSION) {
		int s = (int)((t - S.t_adm) / ((uint64_t)P[PK_ADM_SLOT_MS] * S.ms));
		uint64_t slot_end = S.t_adm + (uint64_t)NSLOT * P[PK_ADM_SLOT_MS] * S.ms;
		if (s < NSLOT && s > S.sent_slot) { S.sent_slot = s; send_challenges(s); }
		if (s < NSLOT && !S.own_answered[s] &&
		    t - (S.t_adm + (uint64_t)s * P[PK_ADM_SLOT_MS] * S.ms) < (uint64_t)P[PK_ADM_GUARD_MS] * S.ms) guard = 1;
		if (!S.t_backlog_ms && S.jobs_head == S.jobs_tail && t >= slot_end + (uint64_t)P[PK_TIMEOUT_MS] * S.ms)
			S.t_backlog_ms = (uint32_t)((t - S.t0) / S.ms);
		if (!S.judged && ((S.t_backlog_ms && rq_len == 0) || t >= S.t_adm + (uint64_t)P[PK_ADM_JUDGE_DEADLINE_MS] * S.ms))
			send_judgement();
		if (S.judged && t >= S.t_adm + (uint64_t)P[PK_ADMISSION_MS] * S.ms) decide_and_log();
	}

	if (S.phase == PH_BOOT) guard = p2_poll(t);
	if (S.phase == PH_ELECT || S.phase == PH_CLUSTER) p3_poll(t);
	if (S.phase == PH_CLUSTER && S.p3_logged) { jn_poll(t); if (O.on || O.js == 0 || O.js == 3) op_poll(t); }

	/* one unit of work */
	i = pick(guard);
	if (i >= 0) {
		tmsg m;
		uint64_t ta = rq[i].t;
		cur_ip = rq[i].ip; memcpy(cur_mac, rq[i].mac, 6);
		if (tmsg_parse(rq[i].d, rq[i].n, &m) == 0) on_msg(&m, ta);
		rq[i].used = 0; rq_len--;
		return;
	}
	if (!guard && S.phase == PH_BOOT && p2_job()) return;
	if (S.phase == PH_CLUSTER && S.my_role == ROLE_WORKER && op_worker_job()) return;
	if (!guard && S.jobs_head < S.jobs_tail) {               /* recompute one challenge of somebody else */
		int x = S.job[S.jobs_head][0], s = S.job[S.jobs_head][1];
		rec_t *r = &S.r[x][s];
		int rl;
		uint64_t t0 = now();
		S.jobs_head++;
		if (wk_generate(r->kind, r->size, r->seed) == 0 && (rl = wk_compute(r->kind, r->size, r->exp)) > 0) {
			r->erlen = (uint8_t)rl; r->recomputed = 1; S.n_recomputed++;
		}
		if (now() - t0 > S.job_max) S.job_max = now() - t0;     /* own job duration, used by P2i */
	}
}

void proto_status(proto_status_t *st)
{
	int x;
	memset(st, 0, sizeof *st);
	st->phase = (uint8_t)S.phase; st->n_participants = (uint8_t)S.n;
	for (x = 0; x < S.n; x++) { if (S.status[x] == 1) st->admitted++; if (S.status[x] == 2) st->rejected++; }
	st->rq_len = rq_len; st->rq_drops = rq_drops; st->recompute_left = (uint32_t)(S.jobs_tail - S.jobs_head);
	st->judgements = S.judgements;
}
