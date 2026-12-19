#!/bin/bash
# TRACED deploy with retry (hw_server sometimes answers "no targets found"
# right after another JTAG session). Usage: deploy.sh <elf> <board> [board...]
# deploy.tcl refuses any board that is not a TRACED board.
# If keys/blob_<board>.bin exists it is loaded with the program (pc/keys.py).
# BLOB=2id loads keys/blob_<board>_2id.bin instead (the second-ID attacker, P5j).
# Every deploy increases the board's boot epoch (decision 8d), kept in
# state/epoch_<board> and logged in state/epoch.log.
here=$(cd "$(dirname "$0")" && pwd); elf=$1; shift
for b in "$@"; do
  ok=0
  for try in 1 2 3; do
    blob="$here/../keys/blob_$b${BLOB:+_$BLOB}.bin"; [ -f "$blob" ] || { [ -n "$BLOB" ] && { echo "board $b: no $blob"; exit 1; }; blob="-"; }
    st="$here/../state"; mkdir -p "$st"
    ep=$(( $(cat "$st/epoch_$b" 2>/dev/null || echo 0) + 1 ))
    if [ $ep -gt 65535 ]; then echo "board $b: boot epoch exhausted"; exit 1; fi
    echo $ep > "$st/epoch_$b"
    # stdin not a terminal: xsdb's rlwrap then runs xsdb directly. Measured 2026-12-16: started from a
    # terminal (tmux), timeout runs it outside the foreground group, rlwrap stops (SIGTTOU) after the
    # board is programmed and every board waited the whole 180 s
    if timeout 180 /opt/Xilinx/Vivado/2018.3/bin/xsdb "$here/deploy.tcl" "$b" "$elf" "$blob" $ep < /dev/null 2>&1 | grep -q "board $b programmed"; then
      echo "$(date '+%F %T') board $b epoch $ep $(basename "$elf")" >> "$st/epoch.log"
      echo "board $b programmed (try $try, boot epoch $ep)"; ok=1; break
    fi
    sleep 5
  done
  [ $ok = 1 ] || { echo "board $b: deploy FAILED"; exit 1; }
done
