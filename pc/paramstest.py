"""TRACED point 8: PARAMS / START / static ARP / LOG on the boards.

Boards S, R1, R2 (test assignment: S strong, R1 medium, R2 weak).
 1. without PARAMS (no static ARP), right after boot: S sends 20 signed messages
    to R1 and R2 without any warm-up -> how many arrive;
 2. redeploy, PARAMS from the PC: status, hash, static ARP entries, class applied;
 3. START; then the same 20 messages without warm-up -> how many arrive;
 4. the same PARAMS packet again -> duplicate; R1 redeployed (new boot epoch) and
    the OLD PARAMS packet replayed to it -> refused (WRONG_EPOCH);
 5. LOG: each board sends a signed LOG line; the PC verifies signature and hash.

usage: env/bin/python pc/paramstest.py <S> <R1> <R2>
output: measurements/<date>_paramstest<S>-<R1>-<R2>/results.csv, and runs/<run_id>/ (PARAMS sent)
"""
import csv, datetime, hashlib, json, os, socket, struct, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import msg as M
import params as PR
from measure_pair import Board, PORT
from msgtest import setup, stats, SEND
from explore_hw import info
from nacl.signing import VerifyKey

ROOT = PR.ROOT
FW = os.path.join(ROOT, "firmware")
ELF = os.path.join(FW, "ws/traced_node/Release/traced_node.elf")


def deploy(*bs):
    out = subprocess.run([os.path.join(FW, "deploy.sh"), ELF] + [str(b) for b in bs], stdout=subprocess.PIPE,
                         universal_newlines=True).stdout
    print(out.strip()); time.sleep(8)


def burst(s, rs, rnd, n=20):
    before = {r.n: stats(r) for r in rs}
    tl = [r.n for r in rs]
    cps = info(s)["cps"]
    body = struct.pack(">BHIHBIHB", M.T["TEST"], M.DEST_ALL, rnd, n, 1, int(cps * 300e-6), 64, len(tl)) + \
        b"".join(struct.pack(">H", t) for t in tl)
    s.call(SEND, body, timeout=30, retries=1)
    time.sleep(1.5)
    return {r.n: stats(r)["accepted"] - before[r.n]["accepted"] for r in rs}


def main():
    s, r1, r2 = (Board(int(a)) for a in sys.argv[1:4])
    out = os.path.join(ROOT, "measurements", "%s_paramstest%d-%d-%d" % (
        datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), s.n, r1.n, r2.n))
    os.makedirs(out)
    res = []
    add = lambda *row: (res.append(row), print(row))

    # test assignment of classes (the run's params.json copy records it)
    PR.CFG["boards"] = {"protocol": [s.n, r1.n, r2.n], "late_join": [], "spare": [],
                        "class_of": {"strong": [s.n], "medium": [r1.n], "weak": [r2.n]}, "attack_of": {}}

    # 1. no static ARP
    deploy(s.n, r1.n, r2.n)
    PR.wait_ready([s.n, r1.n, r2.n])
    for x in (s, r1, r2):
        setup(x, x.n, 1, started=1, rnd=0)
    got = burst(s, [r1, r2], 0)
    add("no PARAMS (no static ARP), 20 msgs right after boot, no warm-up", "received R1/R2", "%d/%d" % (got[r1.n], got[r2.n]))

    # 2. PARAMS
    deploy(s.n, r1.n, r2.n)
    run_id = int(time.time()) & 0x7FFFFFFF
    pl = PR.payload()
    h = hashlib.sha256(pl).hexdigest()
    d = os.path.join(ROOT, "runs", "%08x" % run_id); os.makedirs(d)
    ready = PR.wait_ready([s.n, r1.n, r2.n])
    add("boards ready after deploy (answer INFO)", "seconds after the 8 s wait", " / ".join("%d: %.1f" % kv for kv in sorted(ready.items())))
    pkt, sends = PR.send_checked(M.T["PARAMS"], run_id, pl, [s.n, r1.n, r2.n],
                                 lambda st: st["status"] == "OK" and st["run_id"] == run_id)
    add("PARAMS sends needed per board", "", str(sends))
    open(os.path.join(d, "params.bin"), "wb").write(pkt)
    json.dump(PR.CFG, open(os.path.join(d, "params.json"), "w"), indent=1)
    for x in (s, r1, r2):
        st = PR.status(x.n)
        i = info(x)
        add("PARAMS on board %d" % x.n, "status/hash/nodes/static ARP/class/cpu MHz/eth",
            "%s / %s / %d / %d / %s / %.1f / %d" % (st["status"], "same" if st["hash"] == h[:16] else "DIFFERENT",
                                                    st["n_nodes"], st["static_arp"], PR.CLASSES[st["cls"]], i["cpu_hz"] / 1e6, i["eth"]))

    # 3. START + burst without warm-up
    PR.send_checked(M.T["START"], run_id, b"", [s.n, r1.n, r2.n], lambda st: st["started"] == 1)
    add("START", "started on S/R1/R2", "/".join(str(PR.status(x.n)["started"]) for x in (s, r1, r2)))
    got = burst(s, [r1, r2], 0)
    add("with PARAMS (static ARP), 20 msgs, no warm-up", "received R1/R2", "%d/%d" % (got[r1.n], got[r2.n]))

    # 4. replays of PARAMS
    b = stats(r1)
    print("R1 before the resend:", b["drops"], b["accepted"])
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(pkt, ("10.0.0.%d" % r1.n, PORT)); time.sleep(1)
    a = stats(r1)
    print("R1 after the resend:", a["drops"], a["accepted"])
    add("same PARAMS packet again, after START (whose nonce is newer)", "R1 replay +", a["drops"]["replay"] - b["drops"]["replay"])
    deploy(r1.n)
    PR.wait_ready([r1.n])
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(pkt, ("10.0.0.%d" % r1.n, PORT)); time.sleep(0.3)
    st = PR.status(r1.n)
    add("old PARAMS replayed to R1 after its reboot (new boot epoch)", "status/rejected", "%s / %d" % (st["status"], st["rejected"]))

    # 5. LOG (R1 has no PARAMS now: S and R2 only, plus R1 must refuse)
    ls = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ls.bind(("0.0.0.0", PR.CFG["run"]["log_port"])); ls.settimeout(2)
    pub = {int(k): VerifyKey(bytes.fromhex(v)) for k, v in json.load(open(os.path.join(ROOT, "keys", "public.json"))).items()}
    for x in (s, r1, r2):
        r = x.call(PR.LOG_NOW, struct.pack(">IB", 0, 0), timeout=3, retries=3)[0]
        try:
            data, _ = ls.recvfrom(2048)
        except socket.timeout:
            add("LOG from %d" % x.n, "LOG_NOW result / received", "%d / none" % (r if r < 128 else r - 256)); continue
        typ, ln = data[3], struct.unpack_from(">H", data, 4)[0]
        sender = struct.unpack_from(">H", data, 10)[0]
        body, sig = data[:M.HDR + ln], data[M.HDR + ln:]
        try:
            pub[sender].verify(body, sig); ok = "valid"
        except Exception:
            ok = "BAD"
        p = data[M.HDR:]
        acc = struct.unpack_from(">I", p, 32 + 20 + 4 + 1 + 8 + 2)[0]
        add("LOG from %d" % x.n, "type/sender/signature/params hash/build/accepted msgs",
            "%s / %d / %s / %s / %s / %d" % (M.TYPES[typ - 1], sender, ok, "same" if p[:32].hex() == h else "DIFFERENT",
                                              p[32:52].rstrip(b"\0").decode(), acc))

    # restore: all strong
    deploy(s.n, r1.n, r2.n)
    with open(os.path.join(out, "results.csv"), "w") as f:
        w = csv.writer(f); w.writerow(["test", "what", "result"]); w.writerows(res)
    open(os.path.join(out, "run_id.txt"), "w").write("%08x\n" % run_id)
    print("saved in", out)


if __name__ == "__main__":
    main()
