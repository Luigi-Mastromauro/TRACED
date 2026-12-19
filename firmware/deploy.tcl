# TRACED deploy: xsdb deploy.tcl <board> <elf> [key blob | -] [boot epoch]
# Only TRACED boards are allowed (decision 1b, rev. 2026-12-09): 13, 15-22, 24-36 (14 out: duplicated frames on its network path).
set traced_boards {13 15 16 17 18 19 20 21 22 24 25 26 27 28 29 30 31 32 33 34 35 36}
proc cable {n} {
  switch $n {
    1  {return "210248A49862"}
    2  {return "210248A4995D"}
    3  {return "210248A49B13"}
    4  {return "210248A49B10"}
    5  {return "210248A49A79"}
    6  {return "210248707372"}
    7  {return "210248707367"}
    8  {return "210248707371"}
    9  {return "210248690208"}
    10 {return "210248707374"}
    11 {return "210248A49841"}
    12 {return "210248A49886"}
    13 {return "210248A49920"}
    14 {return "210248A4990A"}
    15 {return "210248A4991E"}
    16 {return "210248A49906"}
    17 {return "210248A4991B"}
    18 {return "210248A49915"}
    19 {return "210248A4988D"}
    20 {return "210248A49C34"}
    21 {return "210248AA59AC"}
    22 {return "210248AA5879"}
    23 {return "210248AA5A37"}
    24 {return "210248AA57B3"}
    25 {return "210248AA5921"}
    26 {return "210248AA58C2"}
    27 {return "210248AA5A43"}
    28 {return "210248AA590E"}
    29 {return "210248AA5924"}
    30 {return "210248AA59B0"}
    31 {return "210248AA58BF"}
    32 {return "210248AA5709"}
    33 {return "210248AA5686"}
    34 {return "210248AA5913"}
    35 {return "210248AA591C"}
    36 {return "210248AA591F"}
    37 {return "210248AA59A6"}
    38 {return "210248AA59B1"}
    39 {return "210248AA590D"}
    40 {return "210248AA5914"}
    default {return ""}
  }
}
if {$argc < 2 || $argc > 4} { puts "usage: xsdb deploy.tcl <board> <elf> \[key blob | -\] \[boot epoch\]"; exit 1 }
set board [lindex $argv 0]
set elf [file normalize [lindex $argv 1]]
set blob ""
if {$argc >= 3 && [lindex $argv 2] ne "-"} { set blob [file normalize [lindex $argv 2]] }
set epoch ""
if {$argc == 4} { set epoch [lindex $argv 3] }
# boot epoch (decision 8d): right after the 4 KB blob region, see src/traced_msg.c
set EPOCH_ADDR 0x1FF01000
# key blob address: KEY_ADDR in src/traced_keys.h, left out of the program in src/lscript.ld
set KEY_ADDR 0x1FF00000
if {[lsearch -exact $traced_boards $board] < 0} { puts "REFUSED: board $board is not a TRACED+ board"; exit 1 }
set hw [file normalize [file join [file dirname [info script]] hw]]
set c [cable $board]
puts "TRACED+ deploy: board $board, cable $c, elf $elf"
connect -url tcp:127.0.0.1:3121
source $hw/ps7_init.tcl
targets -set -nocase -filter "name =~ \"APU*\" && jtag_cable_name =~ \"Digilent Zed $c\"" -index 0
rst -system
after 3000
targets -set -filter "jtag_cable_name =~ \"Digilent Zed $c\" && level==0" -index 1
fpga -file $hw/template_top.bit
targets -set -nocase -filter "name =~ \"APU*\" && jtag_cable_name =~ \"Digilent Zed $c\"" -index 0
loadhw -hw $hw/system.hdf -mem-ranges [list {0x40000000 0xbfffffff}]
configparams force-mem-access 1
ps7_init
ps7_post_config
targets -set -nocase -filter "name =~ \"ARM*#0\" && jtag_cable_name =~ \"Digilent Zed $c\"" -index 0
dow $elf
if {$blob ne ""} {
    dow -data $blob $KEY_ADDR
    puts "TRACED+ deploy: key blob loaded ([file size $blob] bytes)"
} else {
    # no keys: make sure an old blob in memory is not taken as valid
    mwr $KEY_ADDR 0
}
if {$epoch ne ""} {
    mwr $EPOCH_ADDR 0x5445504F
    mwr [expr {$EPOCH_ADDR + 4}] $epoch
    puts "TRACED+ deploy: boot epoch $epoch"
} else {
    mwr $EPOCH_ADDR 0
}
configparams force-mem-access 0
con
puts "TRACED+ deploy: board $board programmed"
exit
