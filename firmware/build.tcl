# TRACED+ firmware build: hardware platform -> new BSP -> app (xsct, SDK 2018.3)
set here [file normalize [file dirname [info script]]]
setws $here/ws
if {[catch {createhw -name hw_platform -hwspec $here/hw/system.hdf}]} { puts "hw exists" }
if {[catch {createbsp -name traced_bsp -hwproject hw_platform -proc ps7_cortexa9_0 -os standalone}]} { puts "bsp exists" }
setlib -bsp traced_bsp -lib lwip202
configbsp -bsp traced_bsp api_mode RAW_API
configbsp -bsp traced_bsp lwip_dhcp false
configbsp -bsp traced_bsp lwip_tcp false
configbsp -bsp traced_bsp tcp_queue_ooseq 0
# ARP table for all participants + the PC (decision 8j): default 10 is too small
configbsp -bsp traced_bsp arp_table_size 32
regenbsp -bsp traced_bsp
# --- TRACED+ BSP patches (see BSP_PATCHES.md): applied to the generated copy
proc traced_patch {file name old new} {
    set fh [open $file r]; set txt [read $fh]; close $fh
    if {[string first $old $txt] >= 0} {
        set txt [string map [list $old $new] $txt]
        set fh [open $file w]; puts -nonewline $fh $txt; close $fh
        puts "TRACED+ BSP $name applied"
    } elseif {[string first "TRACED+ $name" $txt] >= 0} {
        puts "TRACED+ BSP $name already present"
    } else {
        error "TRACED+ BSP $name: expected code not found, BSP version changed?"
    }
}
set dma $here/ws/traced_bsp/ps7_cortexa9_0/libsrc/lwip202_v1_2/src/contrib/ports/xilinx/netif/xemacpsif_dma.c
traced_patch $dma "patch 2" \
    "bd_processed = XEmacPs_BdRingFromHwRx(rxring, XLWIP_CONFIG_N_RX_DESC, &rxbdset);" \
    "/* TRACED+ patch 2: walk only the BDs owned by hardware (HwCnt) */\n\t\tbd_processed = XEmacPs_BdRingFromHwRx(rxring, rxring->HwCnt, &rxbdset);"
traced_patch $dma "patch 3" \
    "\t\t\tprintf(\"unable to alloc pbuf in recv_handler\\r\\n\");\n\t\t\treturn;\n\t\t}\n\t\tstatus = XEmacPs_BdRingAlloc(rxring, 1, &rxbd);" \
    "\t\t\t/* TRACED+ patch 3: no UART printf here (runs in the Rx ISR) */\n\t\t\treturn;\n\t\t}\n\t\tstatus = XEmacPs_BdRingAlloc(rxring, 1, &rxbd);"
# patch 5: static ARP entries from PARAMS (decision 8j); no BSP option exists for it
set opts $here/ws/traced_bsp/ps7_cortexa9_0/libsrc/lwip202_v1_2/src/contrib/ports/xilinx/include/lwipopts.h
traced_patch $opts "patch 5" \
    "#define ARP_QUEUEING 1" \
    "#define ARP_QUEUEING 1\n/* TRACED+ patch 5: static ARP entries (decision 8j) */\n#define ETHARP_SUPPORT_STATIC_ENTRIES 1"
# patch 6: arrival time of every received frame, taken in the Rx interrupt (decision P1a rule 3)
traced_patch $dma "patch 6a" \
    "\t\t\tif (pq_enqueue(xemacpsif->recv_q, (void*)p) < 0) {\n#if LINK_STATS\n\t\t\t\tlwip_stats.link.memerr++;\n\t\t\t\tlwip_stats.link.drop++;\n#endif\n\t\t\t\tpbuf_free(p);\n\t\t\t}" \
    "\t\t\tif (pq_enqueue(xemacpsif->recv_q, (void*)p) < 0) {\n#if LINK_STATS\n\t\t\t\tlwip_stats.link.memerr++;\n\t\t\t\tlwip_stats.link.drop++;\n#endif\n\t\t\t\tpbuf_free(p);\n\t\t\t} else {\n\t\t\t\t{ extern void traced_rx_stamp(void); traced_rx_stamp(); }   /* TRACED+ patch 6a: arrival time */\n\t\t\t}"
# patch 8: invalidate the data cache over a received frame after the DMA wrote it
# (measured 2026-12-12: ~1 in 5000 transfer packets had changed bytes; the cache was
# invalidated only before the buffer was given to the DMA, so a speculative line fill
# could leave stale data that the CPU read instead of the frame)
traced_patch $dma "patch 8" \
    "\t\t\tpbuf_realloc(p, rx_bytes);\n\n\t\t\t/* store it in the receive queue," \
    "\t\t\t/* TRACED+ patch 8: drop stale cache lines over the frame the DMA just wrote */\n\t\t\tXil_DCacheInvalidateRange((UINTPTR)p->payload, (UINTPTR)rx_bytes);\n\t\t\tpbuf_realloc(p, rx_bytes);\n\n\t\t\t/* store it in the receive queue,"
set psif $here/ws/traced_bsp/ps7_cortexa9_0/libsrc/lwip202_v1_2/src/contrib/ports/xilinx/netif/xemacpsif.c
traced_patch $psif "patch 6b" \
    "\tp = (struct pbuf *)pq_dequeue(xemacpsif->recv_q);\n\treturn p;" \
    "\tp = (struct pbuf *)pq_dequeue(xemacpsif->recv_q);\n\t{ extern void traced_rx_take(void); traced_rx_take(); }   /* TRACED+ patch 6b: arrival time of this frame */\n\treturn p;"
# patch 7: transmit errors were silent (measured 2026-12-11, admission round: weak boards handed
# 475-513 frames to the driver with ERR_OK, the GEM sent 334-398). emacps_sgsend failures now reach
# the caller (ERR_MEM, so it can retry) and are counted; on "PBUFS not available" the BDs are given back.
traced_patch $psif "patch 7a" \
    "\t\t_unbuffered_low_level_output(xemacpsif, p);\n\t\terr = ERR_OK;" \
    "\t\terr = _unbuffered_low_level_output(xemacpsif, p);   /* TRACED+ patch 7a: report the failure */"
traced_patch $psif "patch 7b" \
    "\treturn ERR_OK;\n\n}\n\n/*\n * low_level_output():" \
    "\treturn status == XST_SUCCESS ? ERR_OK : ERR_MEM;   /* TRACED+ patch 7b */\n\n}\n\n/*\n * low_level_output():"
traced_patch $dma "patch 7c" \
    "\t\tLWIP_DEBUGF(NETIF_DEBUG, (\"sgsend: Error allocating TxBD\\r\\n\"));\n\t\treturn XST_FAILURE;" \
    "\t\tLWIP_DEBUGF(NETIF_DEBUG, (\"sgsend: Error allocating TxBD\\r\\n\"));\n\t\t{ extern void traced_tx_err(int); traced_tx_err(0); }   /* TRACED+ patch 7c */\n\t\treturn XST_FAILURE;"
traced_patch $dma "patch 7d" \
    "\t\t\tLWIP_DEBUGF(NETIF_DEBUG, (\"PBUFS not available\\r\\n\"));\n\t\t\treturn XST_FAILURE;" \
    "\t\t\tLWIP_DEBUGF(NETIF_DEBUG, (\"PBUFS not available\\r\\n\"));\n\t\t\tXEmacPs_BdRingUnAlloc(txring, n_pbufs, txbdset);   /* TRACED+ patch 7d: give the BDs back */\n\t\t\t{ extern void traced_tx_err(int); traced_tx_err(1); }\n\t\t\treturn XST_FAILURE;"
traced_patch $dma "patch 7e" \
    "\t\tLWIP_DEBUGF(NETIF_DEBUG, (\"sgsend: Error submitting TxBD\\r\\n\"));\n\t\treturn XST_FAILURE;" \
    "\t\tLWIP_DEBUGF(NETIF_DEBUG, (\"sgsend: Error submitting TxBD\\r\\n\"));\n\t\t{ extern void traced_tx_err(int); traced_tx_err(2); }   /* TRACED+ patch 7e */\n\t\treturn XST_FAILURE;"
if {[catch {createapp -name traced_node -hwproject hw_platform -bsp traced_bsp -proc ps7_cortexa9_0 -os standalone -lang C -app {Empty Application}}]} { puts "app exists" }
foreach f [glob $here/src/*] { file copy -force $f $here/ws/traced_node/src/ }
# third-party crypto (downloaded from the official sites, see third_party/)
foreach f [list $here/third_party/monocypher-4.0.2/src/monocypher.c $here/third_party/monocypher-4.0.2/src/monocypher.h \
                $here/third_party/monocypher-4.0.2/src/optional/monocypher-ed25519.c $here/third_party/monocypher-4.0.2/src/optional/monocypher-ed25519.h \
                $here/third_party/tweetnacl.c $here/third_party/tweetnacl.h] { file copy -force $f $here/ws/traced_node/src/ }
# measurements are taken on optimised code (-O2, SDK "Release" configuration)
configapp -app traced_node build-config release
projects -build
