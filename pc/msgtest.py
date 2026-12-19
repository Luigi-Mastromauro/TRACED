"""TRACED point 8: test of the message header and parser on the boards.

Part 1, crafted by the PC (the PC holds every seed, so it can build every
case): one packet per parser check, sent to board R; R's drop counters must
grow by exactly the expected reason.
Part 2, board to board: S builds and signs messages with tmsg_build;
  - unicast S -> R;
  - "to all" (dest 0xFFFF): signed once, 2 identical copies to R and R2;
  - S redeployed (new boot epoch): R must accept its new messages;
  - S redeployed with the SAME epoch (what happens without decision 8d): R drops them as replay.
Part 3: key = DIP rule: R2 deployed with the blob of another board.

usage: env/bin/python pc/msgtest.py <S> <R> <R2>
output: measurements/<date>_msgtest<S>-<R>-<R2>/{parser.csv, boards.csv}
"""
import csv, datetime, os, socket, struct, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msg as M
from measure_pair import Board, PORT, warm_up
from explore_hw import info

SETUP, STATS, SEND = 16, 17, 18
RUN = 0x20261210
ROUND = 3
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FW = os.path.join(ROOT, "firmware")
ELF = os.path.join(FW, "ws/traced_node/Release/traced_node.elf")
XSDB = "/opt/Xilinx/Vivado/2018.3/bin/xsdb"
KEY_STATUS = ["OK", "NO_BLOB", "BAD_FORMAT", "BAD_HASH", "OWN_NOT_IN_TABLE", "OWN_MISMATCH", "NOT_MY_ID"]


def setup(x, my_id, reset, started=1, rnd=ROUND, jump=3, behind=1):
    x.call(SETUP, struct.pack(">IHBIIIB", RUN, my_id, started, rnd, jump, behind, reset), timeout=3, retries=3)


def stats(x):
    b = x.call(STATS, timeout=3, retries=3)
    ep, ep_ok, ks, nt = struct.unpack_from(">HBBB", b, 0)
    acc = struct.unpack_from(">%dI" % nt, b, 5)
    off = 5 + 4 * nt
    nd = b[off]
    drops = struct.unpack_from(">%dI" % nd, b, off + 1)
    tdrop, tokmin, tokmax = struct.unpack_from(">III", b, off + 1 + 4 * nd)
    return dict(epoch=ep, epoch_ok=ep_ok, keys=KEY_STATUS[ks], acc=acc, drops=dict(zip(M.DROPS, drops)),
                accepted=sum(acc), tdrop=tdrop, tokmin=tokmin, tokmax=tokmax)


def deploy_sh(b):
    out = subprocess.run([os.path.join(FW, "deploy.sh"), ELF, str(b)], stdout=subprocess.PIPE, universal_newlines=True).stdout
    print(out.strip()); time.sleep(8)


def deploy_raw(b, blob, epoch):
    for _ in range(3):
        out = subprocess.run(["timeout", "180", XSDB, os.path.join(FW, "deploy.tcl"), str(b), ELF, blob, str(epoch)],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True).stdout
        if "board %d programmed" % b in out:
            time.sleep(8); return
        time.sleep(5)
    sys.exit("deploy of %d failed" % b)


def epoch_of(b):
    return int(open(os.path.join(ROOT, "state", "epoch_%d" % b)).read())


def main():
    s, r, r2 = Board(int(sys.argv[1])), Board(int(sys.argv[2])), Board(int(sys.argv[3]))
    out = os.path.join(ROOT, "measurements", "%s_msgtest%d-%d-%d" % (
        datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), s.n, r.n, r2.n))
    os.makedirs(out)
    cps = info(r)["cps"]
    us = lambda t: t * 1e6 / cps
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    send = lambda p: (sock.sendto(p, ("10.0.0.%d" % r.n, PORT)), time.sleep(0.05))

    # ---------- part 1: parser, packets crafted by the PC ----------
    setup(r, r.n, 1)
    k13, k36, kpc = M.signer(s.n), M.signer(r2.n), M.signer(M.PC_ID)
    nonce = [1000]

    def good(**o):
        nonce[0] += 2                    # step 2: the odd values stay free for the window cases
        a = dict(key=k13, mtype=M.T["TEST"], run_id=RUN, sender=s.n, dest=r.n, rnd=ROUND, nonce=nonce[0], payload=b"x" * 40)
        a.update(o)
        return M.build(a.pop("key"), a.pop("mtype"), a.pop("run_id"), a.pop("sender"), a.pop("dest"),
                       a.pop("rnd"), a.pop("nonce"), a.pop("payload"), **a)

    first = good()

    def tampered():
        t = bytearray(good()); t[30] ^= 1        # a payload byte, after signing
        return bytes(t)
    cases = [
        ("valid message", "accepted", lambda: first),
        ("same packet again (copy)", "duplicate", lambda: first),
        ("valid, dest = all (0xFFFF)", "accepted", lambda: good(dest=M.DEST_ALL)),
        ("wrong magic: not a TRACED+ packet, dropped before the parser", "nothing", lambda: good(magic=b"X+")),
        ("wrong version", "malformed", lambda: good(version=2)),
        ("truncated (length field != size)", "malformed", lambda: good()[:-1]),
        ("too short", "malformed", lambda: b"T+\x01"),
        ("other run_id", "run", lambda: good(run_id=RUN + 1)),
        ("dest = another board", "dest", lambda: good(dest=r2.n)),
        ("unknown type 99", "type", lambda: good(mtype=99)),
        ("HB during rounds 1-5 (wrong phase)", "type", lambda: good(mtype=M.T["HB"])),
        ("ANNOUNCE in round 3 (only round 0)", "type", lambda: good(mtype=M.T["ANNOUNCE"])),
        ("PARAMS from a board (PC only)", "type", lambda: good(mtype=M.T["PARAMS"])),
        ("LOG sent to a board", "type", lambda: good(mtype=M.T["LOG"])),
        ("unknown sender 99", "sender", lambda: good(sender=99)),
        ("sender = the receiver itself", "sender", lambda: good(sender=r.n, key=M.signer(r.n))),
        ("round 7 (more than 3 ahead)", "round", lambda: good(rnd=7)),
        ("round 1 (more than 1 behind)", "round", lambda: good(rnd=1)),
        ("round 6 (3 ahead), JUDGEMENT->phase op: type", "type", lambda: good(rnd=6, mtype=M.T["JUDGEMENT"])),
        ("round 5 (2 ahead)", "accepted", lambda: good(rnd=5)),
        ("round 2 (1 behind)", "accepted", lambda: good(rnd=2)),
        ("older nonce inside the window (reordered), validly signed", "accepted", lambda: good(nonce=nonce[0] - 3)),
        ("the same reordered message again", "duplicate", lambda: good(nonce=nonce[0] - 5)),
        ("older nonce beyond the 256 window, validly signed (replay)", "replay", lambda: good(nonce=5)),
        ("tampered after signing", "bad_sig", tampered),
        ("sender 36 signed with 13's key", "bad_sig", lambda: good(sender=r2.n, key=k13)),
        ("forged, huge nonce, bad signature", "bad_sig", lambda: good(nonce=1 << 60, key=k36)),
        ("then valid with normal nonce (not blocked by the forged one)", "accepted", lambda: good()),
        ("PARAMS signed by the PC", "accepted", lambda: good(mtype=M.T["PARAMS"], sender=M.PC_ID, key=kpc, run_id=7)),
        ("PARAMS claiming the PC, signed by 13", "bad_sig", lambda: good(mtype=M.T["PARAMS"], sender=M.PC_ID, key=k13)),
        ("START from the PC", "accepted", lambda: good(mtype=M.T["START"], sender=M.PC_ID, key=kpc)),
    ]
    fails = 0
    with open(os.path.join(out, "parser.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["case", "expected", "observed", "pass"])
        prev = stats(r)
        for name, exp, mk in cases:
            send(mk())
            cur = stats(r)
            obs = [k for k in M.DROPS if cur["drops"][k] > prev["drops"][k]]
            if cur["accepted"] > prev["accepted"]:
                obs.append("accepted")
            ok = obs == ([] if exp == "nothing" else [exp])
            fails += not ok
            w.writerow([name, exp, "+".join(obs) or "nothing", ok]); print("%-62s %-10s %-10s %s" % (name, exp, "+".join(obs), "PASS" if ok else "FAIL"))
            prev = cur
        w.writerow(["parse time of a dropped packet, max (us)", "", "%.1f" % us(cur["tdrop"]), ""])
        w.writerow(["parse time of an accepted packet, min-max (us)", "", "%.1f-%.1f" % (us(cur["tokmin"]), us(cur["tokmax"])), ""])
    print("parser: %d/%d pass; dropped packet parse max %.1f us; accepted %.1f-%.1f us" % (
        len(cases) - fails, len(cases), us(cur["tdrop"]), us(cur["tokmin"]), us(cur["tokmax"])))

    # ---------- part 2: board to board ----------
    rows = []

    def b2b(name, sender_setup=True, n=10, dest=None, copies=1, targets=None):
        if sender_setup:
            setup(s, s.n, 0)
        for t in targets or [r]:
            warm_up(s, t)
        before = {t.n: stats(t) for t in (r, r2)}
        tl = [t.n for t in (targets or [r])]
        body = struct.pack(">BHIHBIHB", M.T["TEST"], dest if dest is not None else r.n, ROUND, n, copies,
                           int(cps * 300e-6), 64, len(tl)) + b"".join(struct.pack(">H", t) for t in tl)
        from loadtest import load_stats
        load_stats(s, 0)
        s.call(SEND, body, timeout=5, retries=1)          # non-blocking sender (load test version)
        for _ in range(100):
            l = load_stats(s, 1)
            if not l["active"]:
                break
            time.sleep(0.1)
        built, sent, smax = l["built"], l["sent"], l["sign_max"]
        time.sleep(0.5)
        es = stats(s)["epoch"]
        for t in (r, r2):
            a = stats(t)
            d = {k: a["drops"][k] - before[t.n]["drops"][k] for k in M.DROPS}
            row = [name, s.n, es, t.n, built, sent, a["accepted"] - before[t.n]["accepted"],
                   d["duplicate"], d["replay"], sum(d.values()) - d["duplicate"] - d["replay"], "%.0f" % us(smax)]
            rows.append(row); print(row)

    setup(r, r.n, 1); setup(r2, r2.n, 1)
    b2b("unicast S->R", n=20)
    b2b("to all, signed once, 2 copies to R and R2", dest=M.DEST_ALL, copies=2, targets=[r, r2])
    print("redeploying S with a new boot epoch"); deploy_sh(s.n)
    b2b("after reboot, new epoch")
    print("redeploying S with the SAME epoch (no decision 8d)")
    deploy_raw(s.n, os.path.join(ROOT, "keys", "blob_%d.bin" % s.n), epoch_of(s.n))
    b2b("after reboot, same epoch")
    print("restoring S with a new epoch"); deploy_sh(s.n)

    # ---------- part 3: key = DIP ----------
    other = 35 if r2.n != 35 else 36
    deploy_raw(r2.n, os.path.join(ROOT, "keys", "blob_%d.bin" % other), epoch_of(r2.n) + 1000)
    st_wrong = stats(r2)["keys"]
    deploy_sh(r2.n)
    st_right = stats(r2)["keys"]
    print("key = DIP: board %d with blob of %d -> %s; with its own blob -> %s" % (r2.n, other, st_wrong, st_right))
    with open(os.path.join(out, "boards.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["test", "sender", "sender_epoch", "receiver", "built", "sent_packets", "accepted",
                    "duplicate", "replay", "other_drops", "sign_max_us"])
        w.writerows(rows)
        w.writerow(["key=DIP: board %d with blob of %d" % (r2.n, other), "", "", r2.n, "", "", st_wrong])
        w.writerow(["key=DIP: board %d with its own blob" % r2.n, "", "", r2.n, "", "", st_right])
    print("saved in", out)


if __name__ == "__main__":
    main()
