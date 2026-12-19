/* See traced_hw.h. Register addresses: Zynq-7000 TRM (UG585), SLCR. */
#include "xil_io.h"
#include "xil_exception.h"
#include "xpseudo_asm.h"
#include "xparameters.h"
#include "xtime_l.h"
#include "netif/xadapter.h"
#include "netif/xemacpsif.h"
#include "traced_hw.h"

#define SLCR_LOCK       0xF8000004u
#define SLCR_UNLOCK     0xF8000008u
#define ARM_CLK_CTRL    0xF8000120u
#define GEM0_CLK_CTRL   0xF8000140u
#define SLCR_LOCK_KEY   0x767Bu
#define SLCR_UNLOCK_KEY 0xDF0Du

/* reset configuration (ps7_init): div 2 -> XPAR_CPU_CORTEXA9_CORE_CLOCK_FREQ_HZ */
#define PLL_HZ ((uint64_t)XPAR_CPU_CORTEXA9_CORE_CLOCK_FREQ_HZ * 2u)

static uint32_t phy_addr = 0xFFFFFFFFu;
/* once TRACED sets the Ethernet speed, the periodic lwIP link detection
 * (platform_zynq.c timer ISR) must stop: on link up it renegotiates with all
 * speeds advertised (back to 1000) and it uses MDIO from the ISR */
volatile int hw_eth_managed;
static uint32_t last_phy17;

uint32_t hw_cpu_div(void) { return (Xil_In32(ARM_CLK_CTRL) >> 8) & 0x3Fu; }
uint64_t hw_cpu_hz(void)  { return PLL_HZ / hw_cpu_div(); }
uint64_t hw_cps(void)     { return PLL_HZ / (2u * hw_cpu_div()); }

int hw_set_cpu_div(uint32_t div)
{
	uint32_t v, cpsr;
	if (div < 2 || div > 63) return -1;
	cpsr = mfcpsr();
	Xil_ExceptionDisable();
	Xil_Out32(SLCR_UNLOCK, SLCR_UNLOCK_KEY);
	v = Xil_In32(ARM_CLK_CTRL);
	v = (v & ~(0x3Fu << 8)) | (div << 8);
	Xil_Out32(ARM_CLK_CTRL, v);
	Xil_Out32(SLCR_LOCK, SLCR_LOCK_KEY);
	mtcpsr(cpsr);
	return 0;
}

static XEmacPs *emac_of(struct netif *netif)
{
	struct xemac_s *xemac = (struct xemac_s *)netif->state;
	return &((xemacpsif_s *)xemac->state)->emacps;
}

uint32_t hw_eth_speed(void)
{
	uint32_t cfg = Xil_In32(XPAR_PS7_ETHERNET_0_BASEADDR + XEMACPS_NWCFG_OFFSET);
	if (cfg & XEMACPS_NWCFG_1000_MASK) return 1000;
	if (cfg & XEMACPS_NWCFG_100_MASK) return 100;
	return 10;
}

uint32_t hw_phy_status(void) { return last_phy17; }

static uint16_t rd(XEmacPs *e, uint32_t reg) { u16 v = 0; XEmacPs_PhyRead(e, phy_addr, reg, &v); return v; }
static void wr(XEmacPs *e, uint32_t reg, uint16_t v) { XEmacPs_PhyWrite(e, phy_addr, reg, v); }

static int wait_ticks(uint64_t ticks, XEmacPs *e, int (*done)(XEmacPs *))
{
	XTime t0, t;
	XTime_GetTime(&t0);
	do {
		if (done(e)) return 0;
		XTime_GetTime(&t);
	} while ((uint64_t)(t - t0) < ticks);
	return -1;
}
static int reset_done(XEmacPs *e) { return !(rd(e, 0) & 0x8000u); }
/* reg 1 bit 5: autonegotiation complete; reg 17 (Marvell copper status):
 * bits 15:14 speed, bit 11 speed/duplex resolved, bit 10 real-time link */
static int an_done(XEmacPs *e)
{
	uint16_t s1 = rd(e, 1), s17 = rd(e, 17);
	last_phy17 = s17;
	return (s1 & 0x0020u) && (s17 & 0x0800u) && (s17 & 0x0400u);   /* AN complete, resolved, link up */
}

int hw_set_eth(struct netif *netif, uint32_t speed)
{
	XEmacPs *e = emac_of(netif);
	uint16_t r4, r9, r0, s;
	uint32_t got, div1, v, a;

	if (speed != 1000 && speed != 100 && speed != 10) return -1;
	hw_eth_managed = 1;
	if (phy_addr == 0xFFFFFFFFu) {
		for (a = 0; a < 32; a++) {
			u16 id = 0;
			phy_addr = a;
			XEmacPs_PhyRead(e, a, 2, &id);
			if (id == 0x0141u) break;            /* Marvell OUI */
		}
		if (a == 32) { phy_addr = 0xFFFFFFFFu; return -2; }
	}
	wr(e, 22, 0);                                     /* page 0 */
	r4 = rd(e, 4) & ~0x01E0u;                         /* clear 10H 10F 100H 100F */
	r9 = rd(e, 9) & ~0x0300u;                         /* clear 1000H 1000F */
	if (speed == 1000) { r4 |= 0x01E0u; r9 |= 0x0300u; }
	else if (speed == 100) r4 |= 0x0180u;
	else r4 |= 0x0060u;
	wr(e, 4, r4);
	wr(e, 9, r9);
	r0 = rd(e, 0) | 0x1000u | 0x0200u;                /* AN enable + restart */
	wr(e, 0, r0);
	wr(e, 0, rd(e, 0) | 0x8000u);                     /* soft reset applies the advertisement */
	if (wait_ticks(hw_cps(), e, reset_done)) return -3;
	if (wait_ticks(10u * hw_cps(), e, an_done)) return -4;
	s = last_phy17;
	got = (s >> 14) == 2 ? 1000 : (s >> 14) == 1 ? 100 : 10;

	/* GEM: speed bits and reference clock divisors (BSP values for this board) */
	XEmacPs_SetOperatingSpeed(e, (u16)got);
	div1 = got == 1000 ? XPAR_PS7_ETHERNET_0_ENET_SLCR_1000MBPS_DIV1 :
	       got == 100  ? XPAR_PS7_ETHERNET_0_ENET_SLCR_100MBPS_DIV1 :
	                     XPAR_PS7_ETHERNET_0_ENET_SLCR_10MBPS_DIV1;
	Xil_Out32(SLCR_UNLOCK, SLCR_UNLOCK_KEY);
	v = Xil_In32(GEM0_CLK_CTRL);
	v = (v & 0xFC0FC0FFu) | (div1 << 20) | ((uint32_t)XPAR_PS7_ETHERNET_0_ENET_SLCR_1000MBPS_DIV0 << 8);
	Xil_Out32(GEM0_CLK_CTRL, v);
	Xil_Out32(SLCR_LOCK, SLCR_LOCK_KEY);
	return (int)got;
}
