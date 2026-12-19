/* See traced_params.h. */
#include <string.h>
#include "lwip/etharp.h"
#include "lwip/udp.h"
#include "lwip/pbuf.h"
#include "xtime_l.h"
#include "sha256.h"
#include "traced_params.h"
#include "traced_keys.h"
#include "traced_peer.h"

uint32_t P[PK_COUNT];

static struct {
	int status, started, own_cls, n_arp;
	uint32_t run_id, rejected;
	uint8_t hash[32];
	uint64_t seed, t_start;
	uint32_t pc_ip; uint8_t pc_mac[6]; uint16_t log_port;
	uint8_t cls_div[3]; uint16_t cls_eth[3];
	int n; tp_node nodes[TP_MAX_NODES];
} T;

static uint32_t rd32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t rd16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint64_t rd64(const uint8_t *p) { return ((uint64_t)rd32(p) << 32) | rd32(p + 4); }
static uint8_t *wr32(uint8_t *p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = (uint8_t)v; return p + 4; }
static uint8_t *wr64(uint8_t *p, uint64_t v) { return wr32(wr32(p, (uint32_t)(v >> 32)), (uint32_t)v); }

static void add_arp(uint32_t ip, const uint8_t *mac)
{
	ip4_addr_t a; struct eth_addr e;
	a.addr = PP_HTONL(ip);
	memcpy(e.addr, mac, 6);
	if (etharp_add_static_entry(&a, &e) == ERR_OK) T.n_arp++;
}

static void on_params(const tmsg *m)
{
	const uint8_t *p = m->payload, *end = m->payload + m->length;
	uint32_t newP[PK_COUNT];
	tp_node nn[TP_MAX_NODES];
	int nkv, i, n, own = -1;
	uint16_t me = keys_own_id(0);
	uint64_t seed; uint32_t pc_ip; uint8_t pc_mac[6]; uint16_t log_port; uint8_t div[3]; uint16_t eth[3];

#define NEED(k) do { if (p + (k) > end) goto bad; } while (0)
	NEED(2);
	if (p[0] != 1) goto bad;
	nkv = p[1]; p += 2;
	memset(newP, 0, sizeof newP);
	NEED(5 * nkv);
	for (i = 0; i < nkv; i++, p += 5) if (p[0] > 0 && p[0] < PK_COUNT) newP[p[0]] = rd32(p + 1);
	NEED(8 + 4 + 6 + 2 + 1);
	seed = rd64(p); pc_ip = rd32(p + 8); memcpy(pc_mac, p + 12, 6); log_port = rd16(p + 18); p += 20;
	if (*p++ != 3) goto bad;
	NEED(9);
	for (i = 0; i < 3; i++, p += 3) { div[i] = p[0]; eth[i] = rd16(p + 1); }
	NEED(1);
	n = *p++;
	if (n > TP_MAX_NODES) goto bad;
	NEED(21 * n);
	for (i = 0; i < n; i++, p += 21) {
		nn[i].id = rd16(p); nn[i].ip = rd32(p + 2); memcpy(nn[i].mac, p + 6, 6);
		nn[i].cls = p[12]; nn[i].flags = p[13]; nn[i].epoch = rd16(p + 14);
		nn[i].attack = p[16]; nn[i].attack_param = rd32(p + 17);
		if (nn[i].cls > 2) goto bad;
		if (nn[i].id == me) own = i;
	}
	if (own < 0) { T.rejected++; T.status = TP_NOT_LISTED; return; }
	if (nn[own].epoch != tmsg_epoch() || !tmsg_epoch_valid()) { T.rejected++; T.status = TP_WRONG_EPOCH; return; }
	if (T.status == TP_OK && T.run_id == m->run_id) return;   /* same run again (a copy with a new nonce): nothing to do */

	/* accepted: from now on this is the run */
	memcpy(P, newP, sizeof P);
	memcpy(T.nodes, nn, sizeof(tp_node) * n); T.n = n;
	T.seed = seed; T.pc_ip = pc_ip; memcpy(T.pc_mac, pc_mac, 6); T.log_port = log_port;
	memcpy(T.cls_div, div, 3); memcpy(T.cls_eth, eth, sizeof eth);
	T.run_id = m->run_id; T.started = 0; T.own_cls = nn[own].cls;
	sha256(m->payload, m->length, T.hash);
	tmsg_set_run(m->run_id, me);
	tmsg_set_round(0, 0, P[PK_MAX_ROUND_JUMP], P[PK_MAX_ROUND_BEHIND]);
	T.n_arp = 0;                                    /* static ARP from PARAMS (decision 8j) */
	add_arp(pc_ip, pc_mac);
	for (i = 0; i < n; i++) if (nn[i].id != me) add_arp(nn[i].ip, nn[i].mac);
	traced_peer_schedule_hw(div[T.own_cls], eth[T.own_cls]);   /* own class (decision 8f) */
	T.status = TP_OK;
	return;
bad:
	T.rejected++; T.status = TP_BAD_FORMAT;
#undef NEED
}

void tparams_on_msg(const tmsg *m)
{
	if (m->type == MT_PARAMS) on_params(m);
	else if (m->type == MT_START && T.status == TP_OK && m->run_id == T.run_id && !T.started) {
		XTime t; XTime_GetTime(&t);
		T.started = 1; T.t_start = (uint64_t)t;
		tmsg_set_round(1, 0, P[PK_MAX_ROUND_JUMP], P[PK_MAX_ROUND_BEHIND]);
	}
}

int tparams_status(void) { return T.status; }
int tparams_started(void) { return T.started; }
const uint8_t *tparams_hash(void) { return T.hash; }
int tparams_n_nodes(void) { return T.n; }
const tp_node *tparams_node(int i) { return &T.nodes[i]; }
int tparams_own_class(void) { return T.own_cls; }
uint64_t tparams_seed(void) { return T.seed; }
int tparams_own_flags(void)
{
	int i;
	for (i = 0; i < T.n; i++) if (T.nodes[i].id == keys_own_id(0)) return T.nodes[i].flags;
	return 0;
}
int tparams_own_attack(uint32_t *param)
{
	int i;
	for (i = 0; i < T.n; i++) if (T.nodes[i].id == keys_own_id(0)) { if (param) *param = T.nodes[i].attack_param; return T.nodes[i].attack; }
	return 0;
}
int tparams_static_arp(void) { return T.n_arp; }
uint32_t tparams_rejected(void) { return T.rejected; }
uint32_t tparams_run_id(void) { return T.run_id; }

/* LOG line (decision 8l). Payload:
 * params_hash 32 | fw_build 20 (__DATE__ __TIME__) | round u32 | role u8 | t_local u64 | boot_epoch u16
 * | accepted u32 | DROP_COUNT u8 | dropped u32[DROP_COUNT] | n_entries u8 (node rows: added with the protocol) */
int tparams_log_send(uint32_t round, uint8_t role) { return tparams_log_send_ext(round, role, 0, 0); }

int tparams_log_send_ext(uint32_t round, uint8_t role, const uint8_t *ext, uint16_t ext_len)
{
	static uint8_t pl[TMSG_MAX_PAYLOAD], out[TMSG_MAX];
	static const char build[] = __DATE__ " " __TIME__;
	const tmsg_stats *st = tmsg_get_stats();
	uint8_t *p = pl;
	uint32_t acc = 0;
	XTime t;
	int k, len;
	ip_addr_t dst;
	if (T.status != TP_OK) return -1;
	memcpy(p, T.hash, 32); p += 32;
	memset(p, 0, 20); memcpy(p, build, sizeof build - 1 > 20 ? 20 : sizeof build - 1); p += 20;
	p = wr32(p, round); *p++ = role;
	XTime_GetTime(&t); p = wr64(p, (uint64_t)t);
	*p++ = (uint8_t)(tmsg_epoch() >> 8); *p++ = (uint8_t)tmsg_epoch();
	for (k = 0; k < MT_COUNT; k++) acc += st->accepted[k];
	p = wr32(p, acc);
	*p++ = DROP_COUNT; for (k = 0; k < DROP_COUNT; k++) p = wr32(p, st->dropped[k]);
	if (ext && ext_len && (size_t)(p - pl) + ext_len <= TMSG_MAX_PAYLOAD) { memcpy(p, ext, ext_len); p += ext_len; }
	else *p++ = 0;
	len = tmsg_build(out, 0, MT_LOG, TMSG_PC_ID, round, pl, (uint16_t)(p - pl));
	if (len < 0) return -1;
	IP4_ADDR(ip_2_ip4(&dst), (T.pc_ip >> 24) & 0xFF, (T.pc_ip >> 16) & 0xFF, (T.pc_ip >> 8) & 0xFF, T.pc_ip & 0xFF);
	return traced_peer_send(&dst, T.log_port, out, (uint16_t)len) == 0 ? 0 : -1;
}
