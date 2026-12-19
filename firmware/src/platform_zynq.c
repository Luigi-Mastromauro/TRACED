/*
 * TRACED platform layer for the Zynq-7000 (Zedboard).
 *
 * Derived from the Xilinx lwIP example platform_zynq.c used by the lab's
 * cluster-sample-project (Copyright (C) 2009 - 2018 Xilinx, Inc., BSD-style
 * licence, see the original file). Cleaned for TRACED:
 *   - removed lwIP TCP timers and DHCP (TRACED uses UDP only, static IP);
 *   - kept the SCU private timer tick (250 ms) for the two Ethernet
 *     housekeeping tasks the Xilinx driver needs:
 *       * SI #692601 workaround: reset the EmacPs Rx path if it stalls
 *         under heavy Rx traffic (checked every RESET_RX_CNTR_LIMIT ticks);
 *       * periodic PHY link-status detection.
 * TRACED protocol timers (heartbeat, round) are NOT here: they get their
 * own timer when the protocol modules are written.
 */

#include "xparameters.h"
#include "xparameters_ps.h"
#include "xil_cache.h"
#include "xil_exception.h"
#include "xscugic.h"
#include "xscutimer.h"
#include "xil_printf.h"
#include "netif/xadapter.h"
#include "platform.h"
#include "traced_hw.h"
#include "platform_config.h"

#define INTC_DEVICE_ID      XPAR_SCUGIC_SINGLE_DEVICE_ID
#define TIMER_DEVICE_ID     XPAR_SCUTIMER_DEVICE_ID
#define INTC_BASE_ADDR      XPAR_SCUGIC_0_CPU_BASEADDR
#define INTC_DIST_BASE_ADDR XPAR_SCUGIC_0_DIST_BASEADDR
#define TIMER_IRPT_INTR     XPAR_SCUTIMER_INTR

/* 250 ms tick: the SCU private timer runs at CPU_CLK/2, so CPU_CLK/8 = 250 ms
 * (same value as the Xilinx example). */
#define TIMER_LOAD_VALUE    (XPAR_CPU_CORTEXA9_0_CPU_CLK_FREQ_HZ / 8)
#define RESET_RX_CNTR_LIMIT 400   /* ticks (Xilinx example value) */

static XScuTimer TimerInstance;
static int ResetRxCntr = 0;

extern struct netif *node_netif;

static void timer_callback(XScuTimer *timer)
{
	static int detect_link = 0;

	detect_link++;
	ResetRxCntr++;

	if (ResetRxCntr >= RESET_RX_CNTR_LIMIT) {
		xemacpsif_resetrx_on_no_rxdata(node_netif);
		ResetRxCntr = 0;
	}
	if (detect_link == ETH_LINK_DETECT_INTERVAL) {
		if (!hw_eth_managed)      /* see traced_hw.c */
			eth_link_detect(node_netif);
		detect_link = 0;
	}
	XScuTimer_ClearInterruptStatus(timer);
}

static void platform_setup_timer(void)
{
	XScuTimer_Config *cfg = XScuTimer_LookupConfig(TIMER_DEVICE_ID);

	if (XScuTimer_CfgInitialize(&TimerInstance, cfg, cfg->BaseAddr) != XST_SUCCESS) {
		xil_printf("platform: scutimer init failed\r\n");
		return;
	}
	if (XScuTimer_SelfTest(&TimerInstance) != XST_SUCCESS) {
		xil_printf("platform: scutimer self test failed\r\n");
		return;
	}
	XScuTimer_EnableAutoReload(&TimerInstance);
	XScuTimer_LoadTimer(&TimerInstance, TIMER_LOAD_VALUE);
}

static void platform_setup_interrupts(void)
{
	Xil_ExceptionInit();
	XScuGic_DeviceInitialize(INTC_DEVICE_ID);
	Xil_ExceptionRegisterHandler(XIL_EXCEPTION_ID_IRQ_INT,
			(Xil_ExceptionHandler)XScuGic_DeviceInterruptHandler,
			(void *)INTC_DEVICE_ID);
	XScuGic_RegisterHandler(INTC_BASE_ADDR, TIMER_IRPT_INTR,
			(Xil_ExceptionHandler)timer_callback, (void *)&TimerInstance);
	XScuGic_EnableIntr(INTC_DIST_BASE_ADDR, TIMER_IRPT_INTR);
}

void platform_enable_interrupts(void)
{
	Xil_ExceptionEnableMask(XIL_EXCEPTION_IRQ);
	XScuTimer_EnableInterrupt(&TimerInstance);
	XScuTimer_Start(&TimerInstance);
}

void init_platform(void)
{
	platform_setup_timer();
	platform_setup_interrupts();
}

void cleanup_platform(void)
{
	Xil_ICacheDisable();
	Xil_DCacheDisable();
}
