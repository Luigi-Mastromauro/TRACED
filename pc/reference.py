"""PC reference of the TRACED work (same definitions as firmware/src/traced_work.c).
Used to check every result a board returns: nothing is accepted without
being recomputed here."""
import hashlib, struct

M64 = (1 << 64) - 1
M32 = (1 << 32) - 1
HASH, SORT, MATVEC, RANGE, SEQUENCE = 1, 2, 3, 4, 5
NAMES = {HASH: "HASH", SORT: "SORT", MATVEC: "MATVEC", RANGE: "RANGE", SEQUENCE: "SEQUENCE"}


class SplitMix64(object):
    def __init__(self, seed):
        self.s = seed & M64

    def next64(self):
        self.s = (self.s + 0x9E3779B97F4A7C15) & M64
        z = self.s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M64
        return z ^ (z >> 31)

    def next32(self):
        return self.next64() >> 32


def compute(kind, size, seed):
    g = SplitMix64(seed)
    if kind == HASH:
        b = bytearray()
        while len(b) < size:
            b += struct.pack("<Q", g.next64())
        return hashlib.sha256(bytes(b[:size])).digest()
    if kind in (SORT, RANGE):
        v = [g.next32() for _ in range(size)]
        if kind == SORT:
            return hashlib.sha256(struct.pack(">%dI" % size, *sorted(v))).digest()
        a, b = g.next32(), g.next32()
        lo, hi = min(a, b), max(a, b)
        sel = [x for x in v if lo <= x <= hi]
        return struct.pack(">III", len(sel), min(sel) if sel else 0, max(sel) if sel else 0)
    if kind == MATVEC:
        n = size
        vals = [g.next32() for _ in range(n * n + n)]
        m, v = vals[:n * n], vals[n * n:]
        y = [sum(m[r * n + c] * v[c] for c in range(n)) & M32 for r in range(n)]
        return hashlib.sha256(struct.pack(">%dI" % n, *y)).digest()
    if kind == SEQUENCE:
        x = g.next64()
        h = hashlib.sha256()
        for _ in range(size):
            x = (6364136223846793005 * x + 1442695040888963407) & M64
            h.update(struct.pack(">Q", x))
        return struct.pack(">Q", x) + h.digest()
    raise ValueError(kind)
