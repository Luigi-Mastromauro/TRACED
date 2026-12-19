#ifndef TRACED_NET_H
#define TRACED_NET_H
#include <stdint.h>
#include "lwip/netif.h"
void traced_rx_refill(struct netif *netif);
unsigned long traced_rx_refills(void);
/* Ethernet controller counters (accumulated; the registers clear on read) */
void traced_net_stats_update(void);
void traced_net_counters(uint32_t *frames, uint32_t *reserr, uint32_t *overrun, unsigned long *resets);
void traced_net_processed(void);   /* one frame handed to lwIP */
void traced_rx_watch(void);        /* main loop: Rx hang watch (see traced_net.c) */
/* arrival time (global timer) of the frame being processed, taken in the Rx interrupt */
uint64_t traced_rx_arrival(void);
/* P5j (decision 3): source of the frame being processed: IP (host order) and MAC from its Ethernet header */
void traced_rx_set_src(uint32_t ip, const uint8_t *mac);
void traced_rx_src(uint32_t *ip, uint8_t mac[6]);
#endif
