/*
 * Rx-ring refill for the Xilinx lwIP 2.0.2 EmacPs port (BSP lwip202 v1.2).
 *
 * Problem observed on board 14 (2026-12-09): during a burst of 5000 frames
 * the PBUF_POOL ran out; the driver refills the Rx descriptors only inside
 * the Rx interrupt (setup_rx_bds in emacps_recv_handler) and gives up when
 * no pbuf is free. With no descriptor owned by the hardware no frame is
 * received, so no Rx interrupt comes and the ring is never refilled: the
 * board stays deaf while the CPU keeps running (seen with JTAG: main loop in
 * xemacpsif_input).
 *
 * Fix (in TRACED code, the BSP is left as generated): the main loop calls
 * traced_rx_refill(), which hands free descriptors back to the hardware
 * as soon as pbufs are available again, with interrupts masked so it does
 * not race with the Rx interrupt. It refills only when a pool pbuf is free,
 * because the driver prints on the UART at every failed allocation.
 */
#include "xil_exception.h"
#include "xpseudo_asm.h"
#include "netif/xadapter.h"
#include "netif/xemacpsif.h"
#include "lwip/pbuf.h"
#include "traced_net.h"
#include "xil_io.h"
#include "xtime_l.h"
#include "xemacps_hw.h"
#include "traced_hw.h"

static unsigned long refills;

void traced_rx_refill(struct netif *netif)
{
	struct xemac_s *xemac = (struct xemac_s *)netif->state;
	xemacpsif_s *x = (xemacpsif_s *)xemac->state;
	XEmacPs_BdRing *rxring = &XEmacPs_GetRxRing(&x->emacps);

	if (XEmacPs_BdRingGetFreeCnt(rxring) > 0) {
		u32 cpsr;
		/* refill only if a pool pbuf is really free: setup_rx_bds() prints
		 * on the UART (about 3 ms per line, seen with JTAG on board 13)
		 * every time pbuf_alloc fails */
		struct pbuf *probe = pbuf_alloc(PBUF_RAW, XEMACPS_MAX_FRAME_SIZE, PBUF_POOL);
		if (!probe)
			return;
		pbuf_free(probe);
		cpsr = mfcpsr();
		Xil_ExceptionDisable();
		if (XEmacPs_BdRingGetFreeCnt(rxring) > 0) {
			setup_rx_bds(x, rxring);
			refills++;
		}
		mtcpsr(cpsr);
	}
}

unsigned long traced_rx_refills(void) { return refills; }

/* ---- Ethernet controller counters and Rx hang watch -------------------
 * Measured 2026-12-11 (board 13, flood of 64 B frames at full rate): the Rx
 * path of the GEM hangs (Xilinx SI #692601, documented in the BSP at
 * resetrx_on_no_rxdata): every Rx descriptor is owned by the hardware, Rx is
 * enabled, yet each frame counts as a resource error and none is received.
 * The Xilinx workaround resets Rx only if the frames_rx register (0x158)
 * stays 0, and that register reads always 0 on these boards: so it runs
 * blindly every 100 s (platform_zynq.c) and the board stayed deaf 2-3 minutes.
 * traced_rx_watch() resets Rx (same method: RXEN off/on) as soon as resource
 * errors grow while no frame reaches lwIP for one 100 ms check. */
#define GEM0 0xE000B000u
static uint32_t acc_frames, acc_reserr, acc_overrun;
static unsigned long processed, rx_resets;

void traced_net_stats_update(void)
{
	uint32_t a;
	for (a = 0x168; a <= 0x180; a += 4) acc_frames += Xil_In32(GEM0 + a);   /* size histogram (clear-on-read) */
	acc_reserr += Xil_In32(GEM0 + XEMACPS_RXRESERRCNT_OFFSET);
	acc_overrun += Xil_In32(GEM0 + XEMACPS_RXORCNT_OFFSET);
}

void traced_net_counters(uint32_t *frames, uint32_t *reserr, uint32_t *overrun, unsigned long *resets)
{
	traced_net_stats_update();
	*frames = acc_frames; *reserr = acc_reserr; *overrun = acc_overrun; *resets = rx_resets;
}

void traced_net_processed(void) { processed++; }

void traced_rx_watch(void)
{
	static uint64_t next;
	static uint32_t last_reserr;
	static unsigned long last_processed;
	XTime t;
	XTime_GetTime(&t);
	if ((uint64_t)t < next) return;
	next = (uint64_t)t + hw_cps() / 10;                 /* every 100 ms */
	traced_net_stats_update();
	if (acc_reserr != last_reserr && processed == last_processed) {
		u32 cpsr = mfcpsr(), r;
		Xil_ExceptionDisable();
		r = Xil_In32(GEM0 + XEMACPS_NWCTRL_OFFSET);
		Xil_Out32(GEM0 + XEMACPS_NWCTRL_OFFSET, r & ~XEMACPS_NWCTRL_RXEN_MASK);
		Xil_Out32(GEM0 + XEMACPS_NWCTRL_OFFSET, r | XEMACPS_NWCTRL_RXEN_MASK);
		mtcpsr(cpsr);
		rx_resets++;
	}
	last_reserr = acc_reserr; last_processed = processed;
}

/* ---- arrival time of every received frame (decision P1a rule 3, BSP patch 6)
 * traced_rx_stamp() runs in the Rx interrupt for every frame put in the
 * driver's receive queue; traced_rx_take() runs when the main loop takes that
 * frame out of the queue (same FIFO order). traced_rx_arrival() is the
 * arrival time of the frame being processed (valid inside the receive callbacks). */
#define TS_N 4096u                     /* = PQ_QUEUE_SIZE of the driver queue */
static uint64_t ts_ring[TS_N];
static volatile uint32_t ts_head, ts_tail;
static uint64_t ts_current;

void traced_rx_stamp(void)
{
	XTime t;
	XTime_GetTime(&t);
	if (ts_head - ts_tail < TS_N) ts_ring[ts_head++ % TS_N] = (uint64_t)t;
}

void traced_rx_take(void)
{
	if (ts_tail != ts_head) ts_current = ts_ring[ts_tail++ % TS_N];
	else { XTime t; XTime_GetTime(&t); ts_current = (uint64_t)t; }
}

uint64_t traced_rx_arrival(void) { return ts_current; }

static uint32_t src_ip; static uint8_t src_mac[6];
void traced_rx_set_src(uint32_t ip, const uint8_t *mac) { src_ip = ip; if (mac) memcpy(src_mac, mac, 6); else memset(src_mac, 0, 6); }
void traced_rx_src(uint32_t *ip, uint8_t mac[6]) { *ip = src_ip; memcpy(mac, src_mac, 6); }

/* ---- transmit errors of the Xilinx driver (BSP patch 7) -------------- */
volatile uint32_t traced_tx_errs[3];   /* 0 BD alloc, 1 pbuf slot busy, 2 BD to hw */
void traced_tx_err(int r) { if (r >= 0 && r < 3) traced_tx_errs[r]++; }
