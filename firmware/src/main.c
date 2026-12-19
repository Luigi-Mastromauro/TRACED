/*
 * TRACED node firmware: clean base.
 *
 * Brings up the board and the network, nothing else:
 *   1. reads the board identity from the DIP switches (Settings_Registers
 *      register 8, as on the lab cluster);
 *   2. sets IP 10.0.0.<sw> and MAC 00:0a:35:00:00:<sw> (same convention as
 *      the lab cluster; the "source" rule of TRACED is decision point 3);
 *   3. starts lwIP (raw API) on the Zynq GEM and polls it forever.
 *   4. starts the measurement service (traced_measure.c, step 4b).
 */

#include "xparameters.h"
#include "xil_io.h"
#include "xil_printf.h"
#include "netif/xadapter.h"
#include "lwip/init.h"
#include "lwip/ip_addr.h"
#include "lwip/inet.h"
#include "platform.h"
#include "platform_config.h"
#include "cluster.h"
#include "traced_config.h"
#include "traced_measure.h"
#include "traced_peer.h"
#include "traced_net.h"
#include "traced_keys.h"
#include "traced_msg.h"
#include "traced_proto.h"

u32_t sw;                       /* board identity from the DIP switches */
static struct netif board_netif;
struct netif *node_netif = &board_netif;

int main(void)
{
	unsigned char mac[6] = { 0x00, 0x0a, 0x35, 0x00, 0x00, 0x00 };
	ip_addr_t ip, mask, gw;

	sw = read_setting_reg(SWITCHES) & 0xFF;
	mac[5] = (unsigned char)sw;

	init_platform();
	lwip_init();

	IP4_ADDR(&ip, 10, 0, 0, sw);
	inet_aton(TRACED_NETMASK, &mask);
	inet_aton(TRACED_GATEWAY, &gw);

	if (!xemac_add(node_netif, &ip, &mask, &gw, mac, PLATFORM_EMAC_BASEADDR)) {
		xil_printf("TRACED+: cannot add network interface\r\n");
		return -1;
	}
	netif_set_default(node_netif);
	netif_set_up(node_netif);
	platform_enable_interrupts();

#ifdef TRACED_UART_DEBUG
	xil_printf("TRACED+ base: board sw=%d ip=10.0.0.%d\r\n", (int)sw, (int)sw);
#endif

	keys_init((uint16_t)sw);
	/* keys and boot epoch loaded by deploy.tcl via JTAG (traced_keys.h, traced_msg.h) */
	tmsg_init();
	if (traced_measure_start() != 0)
		xil_printf("TRACED+: measurement service not started\r\n");

	while (1) {
		/* process every queued frame, not one per loop: with one per loop a
		 * burst keeps the pbuf pool empty for a long time */
		while (xemacif_input(node_netif) > 0)
			traced_net_processed();
		traced_rx_refill(node_netif);
		traced_rx_watch();
		proto_poll();          /* TRACED protocol (traced_proto.c) */
		traced_peer_poll();
	}

	cleanup_platform();
	return 0;
}
