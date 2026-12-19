#ifndef TRACED_MSG_H
#define TRACED_MSG_H
/* TRACED messages: common header, signing and parser (decisions 8a-8d, 8i, 8k).
 *
 * magic "T+" | version u8 | type u8 | length u16 | run_id u32 | sender u16 |
 * dest u16 | round u32 | nonce u64 | payload[length] | Ed25519 signature 64
 * (big-endian; the signature covers everything before it).
 * nonce = boot_epoch u16 << 48 | counter u48 (boot_epoch written via JTAG
 * by deploy.tcl, decision 8d). dest 0xFFFF = all participants (sent as
 * identical unicast copies, decision 8i). */
#include <stdint.h>
#include <stddef.h>
#include "lwip/ip_addr.h"

#define TMSG_VERSION     1
#define TMSG_HDR         26
#define TMSG_SIG         64
#define TMSG_MAX_PAYLOAD 1380
#define TMSG_MAX         (TMSG_HDR + TMSG_MAX_PAYLOAD + TMSG_SIG)
#define TMSG_DEST_ALL    0xFFFF
#define TMSG_PC_ID       0          /* node_id of the PC key (decision 8g) */
#define TMSG_MAX_ID      255
#define TMSG_WIN         256        /* anti-replay window per sender (decision 8b-rev) */

/* message types: spec sec. 5.2 (TEST only for the parser test) */
enum {
	MT_PARAMS = 1, MT_START, MT_ANNOUNCE, MT_JOIN_REQ, MT_ADM_CHALLENGE, MT_ADM_ANSWER,
	MT_JUDGEMENT, MT_ADMITTED, MT_REJECTED, MT_ELECTION_LIST, MT_HB, MT_PEER_HB, MT_WORK,
	MT_RESULT, MT_CHECK, MT_CHECK_REPLY, MT_PEER_CHALLENGE, MT_PEER_ANSWER, MT_SYNC,
	MT_SYNC_REQ, MT_ROLE_ANNOUNCE, MT_LOG, MT_TEST, MT_XFER_END, MT_AUDIT, MT_COUNT
};

/* drop reasons, in the order of the checks (decision 8b) */
enum {
	DROP_MALFORMED, DROP_RUN, DROP_DEST, DROP_TYPE, DROP_SENDER, DROP_ROUND,
	DROP_DUPLICATE, DROP_REPLAY, DROP_BAD_SIG, DROP_COUNT
};

typedef struct {
	uint8_t  type;
	uint16_t length;
	uint32_t run_id;
	uint16_t sender, dest;
	uint32_t round;
	uint64_t nonce;
	const uint8_t *payload;
} tmsg;

typedef struct {
	uint32_t accepted[MT_COUNT];
	uint32_t dropped[DROP_COUNT];
	uint32_t t_drop_max;     /* ticks, longest parse of a packet dropped before the signature */
	uint32_t t_ok_min, t_ok_max;   /* ticks, parse of an accepted packet (includes the verify) */
	uint64_t t_first_ok, t_last_ok;   /* timer value at the end of the first / last accepted parse */
} tmsg_stats;

/* state the parser checks against (set from PARAMS / START / the round counter) */
void     tmsg_set_run(uint32_t run_id, uint16_t my_id);
void     tmsg_set_round(int started, uint32_t round, uint32_t max_jump, uint32_t max_behind);
void     tmsg_set_boot_last(uint32_t r);    /* P5k: last all-against-all round (boot_rounds, more if the election is repeated) */
uint16_t tmsg_epoch(void);          /* boot epoch read at boot, 0 if none was written */
int      tmsg_epoch_valid(void);

/* build a signed message in out (at least TMSG_MAX bytes); returns its length or -1 */
int  tmsg_build(uint8_t *out, int key, uint8_t type, uint16_t dest, uint32_t round,
                const uint8_t *payload, uint16_t len);
/* P6-17: drops of this sender by round window, duplicate, anti-replay window (since boot) */
void tmsg_drops_from(uint16_t id, uint32_t out[3]);
/* parse and check rx: 0 = accepted (m filled), else DROP_* + 1 */
int  tmsg_parse(const uint8_t *rx, uint16_t n, tmsg *m);
/* receiver-side role check, hook for the protocol (accepts everything until roles exist) */
int  tmsg_role_ok(uint8_t type, uint16_t sender);

const tmsg_stats *tmsg_get_stats(void);
void tmsg_forget(uint16_t id);       /* anti-replay state of one sender ID dropped (an ID not in PARAMS, new run) */
void tmsg_reset_stats(void);         /* counters and the per-sender nonce table */
void tmsg_init(void);

#endif
