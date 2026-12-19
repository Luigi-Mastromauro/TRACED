#ifndef TRACED_PROTO_H
#define TRACED_PROTO_H
/* TRACED protocol. Block P1: round 0 = ANNOUNCE and public admission
 * (spec sec. 9.1, 9.2; decisions P1a, P1b, P1c, 7a, 7j, 7k). */
#include <stdint.h>

/* a TRACED packet received (not yet checked): queued with its arrival time */
void proto_rx(const uint8_t *pkt, uint16_t n, uint64_t t_arrival);
/* "TD" capability transfer packet (decision P2c), with its arrival time */
void proto_xfer_rx(const uint8_t *pkt, uint16_t n, uint64_t t_arrival);
/* main loop: timers + at most one unit of work (one message or one recomputation) */
void proto_poll(void);

/* status for the PC (PROTO_STATUS) */
typedef struct {
	uint8_t phase, n_participants, admitted, rejected;
	uint32_t rq_len, rq_drops, recompute_left, judgements;
} proto_status_t;
void proto_status(proto_status_t *s);

#endif
