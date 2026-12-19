# TRACED read-only: GEM0 Tx/collision counters of a TRACED board. xsdb gemregs.tcl <board>
set traced_boards {13 15 16 17 18 19 20 21 22 24 25 26 27 28 29 30 31 32 33 34 35 36}
set b [lindex $argv 0]
if {[lsearch -exact $traced_boards $b] < 0} { puts "board $b is not a TRACED+ board"; exit 1 }
source [file join [file dirname [info script]] deploy_cables.tcl]
set c [cable $b]
connect -url tcp:127.0.0.1:3121
targets -set -nocase -filter "name =~ \"ARM*#0\" && jtag_cable_name =~ \"Digilent Zed $c\"" -index 0
configparams force-mem-accesses 1
foreach {name off} {NWCTRL 0x000 NWCFG 0x004 TX_FRAMES 0x108 TX_64 0x11C TX_65_127 0x120 TX_128_255 0x124 TX_256_511 0x128 TX_512_1023 0x12C TX_1024_1518 0x130 TX_PAUSE 0x10C TX_UNDERRUN 0x134 SINGLE_COLL 0x138 MULTI_COLL 0x13C EXCESS_COLL 0x140 LATE_COLL 0x144 DEFERRED 0x148 CARRIER_SENSE 0x14C RX_RESOURCE 0x1A0 RX_OVERRUN 0x1A4 TXSTATUS 0x014 RX_PAUSE 0x164 RX_UNDERSIZE 0x184 RX_OVERSIZE 0x188 RX_JABBER 0x18C RX_FCS_ERR 0x190 RX_LEN_ERR 0x194 RX_SYMBOL_ERR 0x198 RX_ALIGN_ERR 0x19C RX_IP_CSUM 0x1A8 RX_TCP_CSUM 0x1AC RX_UDP_CSUM 0x1B0} {
  puts "$name [format 0x%08x [mrd -force -value [expr {0xE000B000 + $off}]]]"
}
