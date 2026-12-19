"""TRACED point 6, step A: keys loaded via JTAG + signed messages between boards.

1. KEYS_INFO on each board: key status, own public key == keys/public.json,
   and a test signature made on the board, verified on the PC with PyNaCl.
2. Signed test messages A -> B (honest, tampered, spoofed sender, unknown
   sender, replay): B must accept only the honest ones.
3. Verify time on B at the weak-class CPU clock.

usage: env/bin/python pc/sigtest.py <A> <B>
output: measurements/<date>_sigtest<A>-<B>/{keys.csv, messages.csv}
"""
import csv, datetime, json, os, struct, sys, time
from nacl.signing import VerifyKey

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from measure_pair import Board, warm_up, ip_u32
from explore_hw import info, set_hw

KEYS_INFO, SIG_SEND, SIG_STATS = 11, 12, 13
PUB = {int(k): bytes.fromhex(v) for k, v in json.load(open(os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "keys", "public.json"))).items()}
STATUS = {0: "OK", 1: "NO_BLOB", 2: "BAD_FORMAT", 3: "BAD_HASH", 4: "OWN_NOT_IN_TABLE", 5: "OWN_MISMATCH"}


def keys_info(x):
    b = x.call(KEYS_INFO, timeout=3, retries=3)
    st, n_own, n_pub = b[0], b[1], struct.unpack_from(">H", b, 2)[0]
    own, off = [], 4
    for _ in range(n_own):
        own.append((struct.unpack_from(">H", b, off)[0], b[off + 2:off + 34])); off += 34
    sig = b[off:off + 64] if st == 0 else b""
    return st, n_pub, own, sig


def stats(x, op):
    b = x.call(SIG_STATS, bytes([op]), timeout=3, retries=3)
    return struct.unpack(">IIIIIQQQH", b)


def main():
    a, b = Board(int(sys.argv[1])), Board(int(sys.argv[2]))
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_sigtest%d-%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), a.n, b.n))
    os.makedirs(out)
    with open(os.path.join(out, "keys.csv"), "w") as f:
        w = csv.writer(f); w.writerow(["board", "status", "n_pub", "own_id", "pk_matches_pc", "board_signature_valid_on_pc"])
        for x in (a, b):
            st, n_pub, own, sig = keys_info(x)
            for oid, pk in own:
                match = pk == PUB.get(oid)
                try:
                    VerifyKey(PUB[oid]).verify(b"TRACED+ key check", sig); sok = True
                except Exception:
                    sok = False
                row = [x.n, STATUS.get(st, st), n_pub, oid, match, sok]
                w.writerow(row); print("KEYS", row)
            if not own:
                row = [x.n, STATUS.get(st, st), n_pub, "", "", ""]; w.writerow(row); print("KEYS", row)

    cps_a = info(a)["cps"]
    gap = int(cps_a * 0.02)                       # 20 ms between messages
    tests = [("honest", 0, 0, 50), ("tampered", 1, 0, 20), ("spoofed_sender_36", 2, 36, 20),
             ("unknown_sender_99", 2, 99, 20), ("replay", 3, 0, 20)]
    with open(os.path.join(out, "messages.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["test", "receiver_cpu_mhz", "packets_sent", "ok", "bad_sig", "unknown", "replay", "malformed",
                    "sign_min_us_on_A", "verify_min_us_on_B", "verify_max_us_on_B"])
        runs = [(n, m, c, k, 2) for n, m, c, k in tests] + [("honest_receiver_weak_cpu", 0, 0, 20, 8)]
        for name, mode, claim, cnt, bdiv in runs:
            if bdiv != info(b)["div"]:
                set_hw(b, bdiv, 0, 20)
            cps_b = info(b)["cps"]
            warm_up(a, b)
            stats(b, 0)
            sent, smin, smax, ssum = struct.unpack(">IQQQ", a.call(
                SIG_SEND, struct.pack(">IHBHHI", ip_u32(b.n), cnt, mode, claim, 64, gap), timeout=60))
            time.sleep(0.5)
            ok, bad, unk, rep, mal, vmin, vmax, vsum, last = stats(b, 1)
            row = [name, "%.1f" % (cps_b * 2 / 1e6), sent, ok, bad, unk, rep, mal, "%.1f" % (smin * 1e6 / cps_a),
                   "%.1f" % (vmin * 1e6 / cps_b) if ok else "", "%.1f" % (vmax * 1e6 / cps_b) if ok else ""]
            w.writerow(row); print("MSG", row); sys.stdout.flush()
        set_hw(b, 2, 0, 20)
    print("saved in", out)


if __name__ == "__main__":
    main()
