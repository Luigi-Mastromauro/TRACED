import hashlib, subprocess, sys
sys.path.insert(0, ".")
import reference as R
EXE = sys.argv[1]
def run(*a): return subprocess.check_output([EXE] + [str(x) for x in a]).decode().strip()
# FIPS 180-4 vectors + lengths around block boundaries
for msg in ["", "abc", "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "a"*55, "a"*56, "a"*63, "a"*64, "a"*65, "a"*1000]:
    assert run(msg) == hashlib.sha256(msg.encode()).hexdigest(), msg[:10]
cases = [(R.HASH, s) for s in (1, 7, 64, 100, 4096)] + [(R.SORT, s) for s in (1, 5, 1000)] + \
        [(R.MATVEC, s) for s in (1, 3, 16, 40)] + [(R.RANGE, s) for s in (1, 10, 2000)] + [(R.SEQUENCE, s) for s in (0, 1, 1000)]
n = 0
for kind, size in cases:
    for seed in (0, 1, 123456789, 2**64 - 1):
        assert run(kind, size, seed) == R.compute(kind, size, seed).hex(), (R.NAMES[kind], size, seed)
        n += 1
print("OK: sha256 vectors + %d work cases match the Python reference" % n)
