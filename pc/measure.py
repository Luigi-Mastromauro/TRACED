"""TRACED step 4b: drive the measurement service on one board and record
the results. Every board result is recomputed here (reference.py) or
verified (PyNaCl for Ed25519, hmac for HMAC-SHA256): a value that does not
match is recorded as WRONG, never silently accepted.

usage: env/bin/python pc/measure.py <board> [--quick]
output: measurements/<date>_board<N>/{info.json,compute.csv,crypto.csv,echo.csv}
"""
import csv, datetime, hashlib, hmac, json, os, socket, struct, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reference as R

PORT = 41000                      # provisional measurement port (traced_config.h)
MAGIC = b"TPM1"
CMD_INFO, CMD_COMPUTE, CMD_CRYPTO, CMD_ECHO = 1, 2, 3, 4
ALGS = {1: "monocypher_ed25519_sign", 2: "monocypher_ed25519_verify",
        3: "tweetnacl_ed25519_sign", 4: "tweetnacl_ed25519_verify", 5: "hmac_sha256"}

# Sweep points: sample sizes to see how time grows. They are NOT protocol
# values; those are chosen later from these measurements (points 5 and 7).
SWEEP = {
    R.HASH:     [64, 256, 1024, 4096, 16384, 65536],
    R.SORT:     [64, 256, 1024, 4096, 16384, 65536],
    R.MATVEC:   [8, 16, 32, 64, 128, 250],
    R.RANGE:    [64, 256, 1024, 4096, 16384, 65536],
    R.SEQUENCE: [100, 1000, 10000, 100000],
}
MSG_LENS = [64, 256, 1024, 1400]
ECHO_LENS = [16, 256, 1024, 1400]


class Board(object):
    def __init__(self, n, timeout=120.0):
        self.addr = ("10.0.0.%d" % n, PORT)
        self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s.settimeout(timeout)
        self.req = 0

    def call(self, cmd, body=b""):
        self.req += 1
        pkt = MAGIC + struct.pack(">BI", cmd, self.req) + body
        self.s.sendto(pkt, self.addr)
        while True:
            data, _ = self.s.recvfrom(2048)
            if data[:4] == MAGIC and struct.unpack(">BI", data[4:9]) == (cmd, self.req):
                return data[9], data[10:]


def unpack_stats(b, off):
    first, mn, mx, sm = struct.unpack_from(">QQQQ", b, off)
    return first, mn, mx, sm, off + 32


def main():
    board = int(sys.argv[1])
    quick = "--quick" in sys.argv
    b = Board(board)
    out = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "measurements",
                       "%s_board%d" % (datetime.datetime.now().strftime("%Y%m%d_%H%M%S"), board))
    os.makedirs(out)

    st, body = b.call(CMD_INFO)
    cps, cpu_hz, sw, sctlr = struct.unpack_from(">QIII", body)
    info = {"board": board, "counts_per_second": cps, "cpu_hz_from_bsp": cpu_hz, "dip_switch": sw,
            "sctlr": "0x%08x" % sctlr, "dcache_on": bool(sctlr & (1 << 2)),
            "icache_on": bool(sctlr & (1 << 12)), "mmu_on": bool(sctlr & 1),
            "build": "-O2 (SDK Release)", "date": datetime.datetime.now().isoformat()}
    json.dump(info, open(os.path.join(out, "info.json"), "w"), indent=2)
    print(json.dumps(info, indent=2))
    us = lambda ticks: ticks * 1e6 / cps

    # ---- compute -------------------------------------------------------
    with open(os.path.join(out, "compute.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["kind", "size", "input_bytes", "seed", "reps", "gen_min_us", "first_us",
                    "min_us", "mean_us", "max_us", "result_check"])
        for kind, sizes in SWEEP.items():
            for size in (sizes[:3] if quick else sizes):
                seed = 1000 + size
                reps = 20 if size <= 4096 else 5
                if kind == R.SEQUENCE and size >= 100000:
                    reps = 3
                st, body = b.call(CMD_COMPUTE, struct.pack(">BIQH", kind, size, seed, reps))
                if st != 0:
                    w.writerow([R.NAMES[kind], size, "", seed, reps, "", "", "", "", "", "status=%d" % st])
                    print(R.NAMES[kind], size, "status", st); continue
                (r,) = struct.unpack_from(">H", body, 0)
                (gen,) = struct.unpack_from(">Q", body, 2)
                first, mn, mx, sm, off = unpack_stats(body, 10)
                rlen = body[off]; res = body[off + 1: off + 1 + rlen]
                ok = res == R.compute(kind, size, seed)
                nbytes = {R.HASH: size, R.SORT: 4 * size, R.RANGE: 4 * size + 8,
                          R.MATVEC: 4 * (size * size + size), R.SEQUENCE: 12}[kind]
                row = [R.NAMES[kind], size, nbytes, seed, r, "%.3f" % us(gen), "%.3f" % us(first),
                       "%.3f" % us(mn), "%.3f" % us(sm / float(r)), "%.3f" % us(mx), "OK" if ok else "WRONG"]
                w.writerow(row); f.flush()
                print(" ".join(str(x) for x in row))

    # ---- crypto --------------------------------------------------------
    import nacl.signing
    with open(os.path.join(out, "crypto.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["alg", "msg_bytes", "reps", "first_us", "min_us", "mean_us", "max_us", "check"])
        for alg in sorted(ALGS):
            for ml in (MSG_LENS[:2] if quick else MSG_LENS):
                seed = 77 + ml
                reps = 10 if alg in (1, 2, 5) else 3
                st, body = b.call(CMD_CRYPTO, struct.pack(">BHQH", alg, ml, seed, reps))
                if st != 0:
                    w.writerow([ALGS[alg], ml, reps, "", "", "", "", "status=%d" % st]); continue
                okb = body[0]
                (r,) = struct.unpack_from(">H", body, 1)
                first, mn, mx, sm, off = unpack_stats(body, 3)
                olen = body[off]; o = body[off + 1: off + 1 + olen]
                # recompute key seed and message exactly as the board does
                g = R.SplitMix64(seed)
                key = b"".join(struct.pack("<Q", g.next64()) for _ in range(4))
                msg = bytearray()
                while len(msg) < ml:
                    msg += struct.pack("<Q", g.next64())
                msg = bytes(msg[:ml])
                if alg == 5:
                    check = "OK" if o == hmac.new(key, msg, hashlib.sha256).digest() else "WRONG"
                elif alg in (1, 3):
                    sig, pk = o[:64], o[64:96]
                    expect_pk = bytes(nacl.signing.SigningKey(key).verify_key)
                    try:
                        nacl.signing.VerifyKey(pk).verify(msg, sig)
                        check = "OK" if pk == expect_pk else "WRONG_KEY"
                    except Exception:
                        check = "WRONG_SIG"
                else:
                    check = "OK" if okb == 1 else "VERIFY_FAILED"
                row = [ALGS[alg], ml, r, "%.1f" % us(first), "%.1f" % us(mn),
                       "%.1f" % us(sm / float(r)), "%.1f" % us(mx), check]
                w.writerow(row); f.flush()
                print(" ".join(str(x) for x in row))

    # ---- echo: round trip head node <-> board (PC clock) ----------------
    with open(os.path.join(out, "echo.csv"), "w") as f:
        w = csv.writer(f)
        w.writerow(["payload_bytes", "n", "lost", "min_us", "median_us", "p99_us", "max_us", "note"])
        b.s.settimeout(1.0)
        for ln in ECHO_LENS:
            n = 50 if quick else 500
            t, lost = [], 0
            for i in range(n):
                payload = os.urandom(ln)
                t0 = time.perf_counter()
                try:
                    st, body = b.call(CMD_ECHO, payload)
                    dt = time.perf_counter() - t0
                    if body != payload:
                        lost += 1; continue
                    t.append(dt * 1e6)
                except socket.timeout:
                    lost += 1
            t.sort()
            pct = lambda q: t[min(len(t) - 1, int(q * len(t)))] if t else float("nan")
            row = [ln, n, lost, "%.1f" % t[0], "%.1f" % pct(0.5), "%.1f" % pct(0.99), "%.1f" % t[-1],
                   "head node <-> board, timed on the head node (Linux)"]
            w.writerow(row)
            print(" ".join(str(x) for x in row))
    print("saved in", out)


if __name__ == "__main__":
    main()
