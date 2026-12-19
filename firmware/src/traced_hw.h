#ifndef TRACED_HW_H
#define TRACED_HW_H
#include <stdint.h>
#include "lwip/netif.h"

/* Real hardware configuration of a board (point 5: board classes).
 * CPU: divisor of ARM_CLK_CTRL (ARM PLL 1333.3 MHz / div; div 2 = 666 MHz,
 *      the reset value). The global timer runs at CPU/2, so its ticks per
 *      second change with the divisor: hw_cps() gives the real value.
 * Ethernet: speed advertised by the PHY (Marvell 88E1518) and set in the
 *      GEM: 1000, 100 or 10 Mbit/s, full and half duplex advertised. */
uint32_t hw_cpu_div(void);
uint64_t hw_cpu_hz(void);
uint64_t hw_cps(void);
int      hw_set_cpu_div(uint32_t div);              /* 0 ok, <0 refused */
uint32_t hw_eth_speed(void);                         /* speed set in the GEM */
int      hw_set_eth(struct netif *netif, uint32_t speed); /* negotiated speed or <0 */
uint32_t hw_phy_status(void);
extern volatile int hw_eth_managed;                        /* last PHY reg 17 read */
#endif
