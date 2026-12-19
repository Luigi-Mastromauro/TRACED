# Patches applied to the generated BSP (by build.tcl, after regenbsp)

The original Xilinx SDK 2018.3 BSP is not touched. build.tcl changes only the generated copy in `ws/traced_bsp` and does it again at every build. If the expected code is not found, the build stops with an error.

## The problem observed (2026-12-09)

- During a burst from 13 to 15, board 15 received about 64 frames and then went deaf. The CPU kept running normally.
- The same had happened to board 14 as a receiver.
- State read with JTAG on board 15:
  - **GEM counters:** RXRES (resource error) = 25502.
  - **Descriptors:** Rx descriptors 41-57 held frames that were never collected, and the DMA pointer was stuck on 49.
  - **`XEmacPs_BdRing` struct:** `HwCnt` = 0xffffb2af (negative) and `FreeCnt` = 19857, with `AllCnt` = 64.

## Cause (read in the source)

- `XEmacPs_BdRingFromHwRx()` (emacps v3.8) walks the ring from `HwHead` as long as it finds the "used" bit. It does not stop at `HwCnt`.
- When the PBUF_POOL is empty, `setup_rx_bds()` leaves descriptors that are not re-armed, with the "used" bit still set.
- At the next interrupt these are counted as received frames. As a result:
  - `HwCnt` goes below zero;
  - pbufs already delivered are read again;
  - the ring breaks.

## Patch 2

- **File:** `xemacpsif_dma.c`, function `emacps_recv_handler()`.
- **Change:** the limit passed to `XEmacPs_BdRingFromHwRx` goes from `XLWIP_CONFIG_N_RX_DESC` to `rxring->HwCnt`.

## Patch 3

- **File:** `xemacpsif_dma.c`, function `setup_rx_bds()`.
- **Change:** removed `printf("unable to alloc pbuf...")`.
- **Why:** it runs inside the ISR at every failed allocation and writes to the UART. With JTAG on board 13 the CPU was found stuck in `XUartPs_SendByte` (about 3 ms per line).

## Outside the BSP

- In `src/traced_net.c`, the main loop re-arms free descriptors as soon as the pool has free pbufs again.
- In `src/main.c`, the main loop processes every queued frame at each pass.

## Rejected hypothesis

- A first patch removed `resetrx_on_no_rxdata()` from the ISR.
- It did not fix the problem: the ring got corrupted anyway.
- It was therefore removed, and the Xilinx code stays as it was.

## Candidate patch 4 (not applied)

- `xemacpsif.c`, `low_level_output()` prints "pack dropped, no space" on the UART when the TX ring is full.
- This is seen when a board on a 100 or 10 Mbit/s link sends without pacing (2026-12-10, board 36).

## Patch 5: static ARP entries (decision 8j, 2026-12-10)

- **What:** `build.tcl` adds `#define ETHARP_SUPPORT_STATIC_ENTRIES 1` to the generated `lwipopts.h`; the lwIP BSP has no option for it. It also sets the BSP option `arp_table_size` to 32 (default 10).
- **Why:** the boards write the IP and MAC of every participant from PARAMS as static ARP entries, so the first packets to a peer are not lost while ARP is pending (measured at point 4).
- **Patched file:** the generated copy only, as for patches 2 and 3.

## Patch 7 (2026-12-11): Tx errors of emacps_sgsend reach the caller
`xemacpsif.c` `_unbuffered_low_level_output` ignored the result of `emacps_sgsend` and always returned ERR_OK.
7a/7b: the failure is returned as ERR_MEM (the protocol sender retries for up to 50 ms).
7c/7e: failures counted (`traced_tx_err`, written in the round-0 LOG).
7d: on "PBUFS not available" the allocated BDs are given back (`XEmacPs_BdRingUnAlloc`); before, they leaked.
Measured: 0 driver errors in the round-0 runs. It was NOT the cause of the lost frames (that was the missing
pacing, decision 7g); kept so that a driver failure can never again be silent.

## Patch 8 (2026-12-12): cache invalidated over every received frame after the DMA
`xemacpsif_dma.c` `emacps_recv_handler` invalidated the data cache over a receive buffer only
when the buffer was given to the DMA (`setup_rx_bds`), never after the DMA wrote the frame.
The Cortex-A9 can fill cache lines speculatively in between; the CPU then reads stale bytes
instead of the frame, and the GEM checksum check (done on the wire data) cannot see it.
Measured before the patch: 4-7 transfer packets per run (of ~19000) failed a per-packet checksum,
and every SHA-256 mismatch of a capability transfer had such a packet
(runs `20261212_154739_p2`, `20261212_154840_p2_attack`). Patch: `Xil_DCacheInvalidateRange`
over the received bytes before the frame is passed up.
