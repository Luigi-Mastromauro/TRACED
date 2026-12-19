#ifndef TRACED_PLATFORM_H
#define TRACED_PLATFORM_H

/* Link status is checked every ETH_LINK_DETECT_INTERVAL ticks of 250 ms
 * (value from the Xilinx lwIP example). */
#define ETH_LINK_DETECT_INTERVAL 4

void init_platform(void);
void cleanup_platform(void);
void platform_enable_interrupts(void);

#endif
