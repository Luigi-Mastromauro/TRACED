#ifndef TRACED_PEER_H
#define TRACED_PEER_H

#include <stdint.h>
#include "lwip/udp.h"
#include "traced_config.h"

#define TRACED_PEER_PORT TRACED_MEASURE_PORT

enum { PCMD_PEER_RTT = 5, PCMD_BLAST = 6, PCMD_SINK = 7, PCMD_HB_SEND = 8, PCMD_HB_READ = 9, PCMD_SET_HW = 10,
       PCMD_KEYS_INFO = 11, PCMD_SIGTEST_SEND = 12, PCMD_SIGTEST_STATS = 13,
       PCMD_CHAL_RUN = 14, PCMD_CHAL_READ = 15,
       PCMD_MSG_SETUP = 16, PCMD_MSG_STATS = 17, PCMD_MSG_SEND = 18,
       PCMD_PARAMS_STATUS = 19, PCMD_LOG_NOW = 20, PCMD_LOAD_STATS = 21, PCMD_PROTO_STATUS = 22 };

void traced_peer_init(struct udp_pcb *shared_pcb);
/* returns 1 if the packet was a board-to-board measurement packet */
int  traced_peer_rx(const uint8_t *rx, uint16_t n, const ip_addr_t *addr, u16_t port);
/* returns 0 = reply now (o..*end), -1 = reply later, >0 = error status */
int32_t traced_hw_last_eth(void);
int  traced_peer_cmd(int cmd, const uint8_t *b, int blen, uint8_t *o, uint8_t **end,
                     const uint8_t *hdr, const ip_addr_t *addr, u16_t port);
void traced_peer_poll(void);
/* apply a CPU divisor / Ethernet speed 20 ms from now (0 = leave) */
void traced_peer_schedule_hw(int div, int eth);
int  traced_peer_send(const ip_addr_t *dst, u16_t port, const uint8_t *data, uint16_t len);

#endif
