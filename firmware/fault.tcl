# TRACED real faults through JTAG (decisions P5c, P5d). Only TRACED boards.
#   xsdb fault.tcl <board> stop        crash: stops the ARM core 0 (the board falls silent)
#   xsdb fault.tcl <board> resume      the stopped core 0 continues (a board that froze and comes back
#                                      with its old state: it learns from its coordinator's HB it is FAILED)
#   xsdb fault.tcl <board> net off     lossy link: GEM0 receive disabled (NWCTRL bit 2, RXEN)
#   xsdb fault.tcl <board> net on      GEM0 receive enabled again
# Only the receive side: measured 2026-12-13 on board 34, clearing TXEN too (bit 3) left the
# board mute after TXEN was set again (the transmit queue pointer goes back to the ring base
# while the driver continues further on); RXEN off/on is the method the firmware itself uses
# to reset Rx (traced_rx_watch, Xilinx SI #692601), and the board answers again at once.
#   xsdb fault.tcl <board> net cycle <off_ms> <period_ms> <count>
#                                      off for off_ms every period_ms, count times (one JTAG session)
#   xsdb fault.tcl <board> phy off|on  link down for real: the Ethernet PHY (Marvell, MDIO through GEM0 PHY_MAINT)
#                                      put in power down (reg 0 bit 11) and back; the link LEDs go off and the
#                                      switch sees the port down, the board keeps running. Chosen by the author
#                                      2026-12-14 (A) after cable pulls by hand ended in power-on resets
#   xsdb fault.tcl <board> phy read    prints PHY address, reg 0 and reg 17 (copper status, bit 10 = link)
#   xsdb fault.tcl <board> state       prints whether core 0 runs and NWCTRL
#   xsdb fault.tcl <board> blink [s]   blinks the user LEDs for s seconds (default 30): to find the board in the lab
#   xsdb fault.tcl 0 serve             one JTAG session for a whole run: reads "<board> <op> [args]" lines on
#                                      stdin and runs them at once (measured 2026-12-13: a new xsdb session
#                                      takes 1.6-8 s to start, so the action came seconds after its time)
# The return after a crash is a deploy of that board alone (deploy.sh, new boot epoch).
set traced_boards {13 15 16 17 18 19 20 21 22 24 25 26 27 28 29 30 31 32 33 34 35 36}
source [file join [file dirname [info script]] deploy_cables.tcl]
set NWCTRL 0xE000B000
connect -url tcp:127.0.0.1:3121
configparams force-mem-accesses 1
proc pick {b} {
  global traced_boards
  if {[lsearch -exact $traced_boards $b] < 0} { puts "board $b is not a TRACED+ board"; return 0 }
  set c [cable $b]
  for {set i 0} {$i < 3} {incr i} {
    if {![catch {targets -set -nocase -filter "name =~ \"ARM*#0\" && jtag_cable_name =~ \"Digilent Zed $c\"" -index 0}]} { return 1 }
    after 500
  }
  puts "board $b: no JTAG target"; return 0
}
proc ms {} { return [clock milliseconds] }
proc net {on} {
  global NWCTRL
  set v [mrd -force -value $NWCTRL]
  if {$on} { set v [expr {$v | 0x04}] } else { set v [expr {$v & ~0x04}] }
  mwr -force $NWCTRL $v
  return [format 0x%08x [mrd -force -value $NWCTRL]]
}
# MDIO clause 22 through GEM0: PHY_MAINT 0xE000B034, NWSR 0xE000B008 bit 2 = management idle.
# The firmware uses MDIO only at boot (traced_hw.c, speed setup), so there is no contention in a run.
proc mdio_wait {} {
  for {set i 0} {$i < 200} {incr i} { if {[mrd -force -value 0xE000B008] & 0x4} { return } ; after 1 }
  error "MDIO busy"
}
proc mdio_rd {a r} {
  mdio_wait
  mwr -force 0xE000B034 [expr {0x60020000 | ($a << 23) | ($r << 18)}]
  mdio_wait
  return [expr {[mrd -force -value 0xE000B034] & 0xFFFF}]
}
proc mdio_wr {a r v} {
  mdio_wait
  mwr -force 0xE000B034 [expr {0x50020000 | ($a << 23) | ($r << 18) | ($v & 0xFFFF)}]
  mdio_wait
}
proc phy_addr {} {
  for {set a 0} {$a < 32} {incr a} { if {[mdio_rd $a 2] == 0x0141} { return $a } }
  error "no Marvell PHY"
}
proc phy {what} {
  set a [phy_addr]
  mdio_wr $a 22 0
  set r0 [mdio_rd $a 0]
  if {$what eq "off"} { mdio_wr $a 0 [expr {$r0 | 0x0800}] } \
  elseif {$what eq "on"} { mdio_wr $a 0 [expr {$r0 & ~0x0800}] }
  return [format "addr %d reg0 0x%04x -> 0x%04x reg17 0x%04x" $a $r0 [mdio_rd $a 0] [mdio_rd $a 17]]
}
proc doop {b op argv} {
global NWCTRL
if {![pick $b]} { return }
switch $op {
  stop  { stop; puts "board $b core 0 stopped at [ms] ms" }
  resume { con; puts "board $b core 0 resumed at [ms] ms" }
  net {
    set what [lindex $argv 2]
    if {$what eq "off"} { puts "board $b GEM off [net 0] at [ms] ms" } \
    elseif {$what eq "on"} { puts "board $b GEM on [net 1] at [ms] ms" } \
    elseif {$what eq "cycle"} {
      set off [lindex $argv 3]; set per [lindex $argv 4]; set n [lindex $argv 5]
      for {set i 0} {$i < $n} {incr i} {
        set t0 [ms]
        net 0; set t1 [ms]; after $off; net 1; set t2 [ms]
        puts "board $b cycle $i off [expr {$t1 - $t0}]+[expr {$t2 - $t1}] ms at $t1 ms"
        set rest [expr {$per - ([ms] - $t0)}]
        if {$rest > 0} { after $rest }
      }
    } else { puts "net off|on|cycle" }
  }
  phy {
    set what [lindex $argv 2]
    if {$what in {off on read}} { puts "board $b PHY $what [phy $what] at [ms] ms" } else { puts "phy off|on|read" }
  }
  state { puts "board $b [state] NWCTRL [format 0x%08x [mrd -force -value $NWCTRL]]" }
  blink {
    # identify a board in the lab: user LEDs (settings registers PS_LED 0 and PL_LED 10, cluster.h) on/off every 250 ms
    set secs [lindex $argv 2]; if {$secs eq ""} { set secs 30 }
    set n [expr {$secs * 2}]
    mwr -force 0xE000A204 [expr {[mrd -force -value 0xE000A204] | 0x80}]
    mwr -force 0xE000A208 [expr {[mrd -force -value 0xE000A208] | 0x80}]
    for {set i 0} {$i < $n} {incr i} {
      set v [expr {$i % 2 ? 0x00 : 0xFF}]
      mwr -force 0x43C00000 $v; mwr -force 0x43C00028 $v
      # also the PS LED on MIO 7 (GPIO bank 0, masked write of bit 7)
      mwr -force 0xE000A000 [expr {(((~0x80) & 0xFFFF) << 16) | ($v & 0x80)}]
      after 250
    }
    mwr -force 0x43C00000 0; mwr -force 0x43C00028 0
    puts "board $b blinked $secs s at [ms] ms"
  }
  default { puts "stop | resume | net off|on|cycle | phy off|on|read | state | blink" }
}
}
set b [lindex $argv 0]
set op [lindex $argv 1]
if {$op eq "serve"} {
  puts "ready at [ms] ms"; flush stdout
  while {[gets stdin line] >= 0} {
    set w [split [string trim $line]]
    if {[llength $w] < 2} { continue }
    if {[catch {doop [lindex $w 0] [lindex $w 1] $w} err]} { puts "error $err" }
    puts "done"; flush stdout
  }
} else {
  doop $b $op $argv
}
disconnect
