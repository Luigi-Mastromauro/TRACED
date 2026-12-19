"""Rebuild measurements/<run>/logs.json from raw_logs.bin (the signed LOG packets as received).

The repository keeps logs.json only for the runs where the current decoder does not give back the
same file (older runs, 2026-12-11..15, decoded by earlier logrx versions, or runs without raw_logs.bin).
For every other run logs.json is identical to what this script writes (checked 2026-12-18 on 275 runs).

usage: env/bin/python pc/rebuild_logs.py [<run dir> ...]     (no argument: every run that lacks logs.json)
"""
import glob, json, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_p2                                                    # noqa: E402  (from_raw)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def rebuild(d):
    raw = os.path.join(d, "raw_logs.bin")
    out = os.path.join(d, "logs.json")
    if not os.path.exists(raw):
        print("%s: no raw_logs.bin" % d); return False
    got = run_p2.from_raw(raw)
    json.dump({"%s_%s" % k: v for k, v in got.items()}, open(out, "w"), indent=1, default=str)
    print("%s: %d LOG lines" % (d, len(got)))
    return True


def main():
    dirs = sys.argv[1:] or [os.path.dirname(r) for r in sorted(glob.glob(os.path.join(ROOT, "measurements", "*", "raw_logs.bin")))
                            if not os.path.exists(os.path.join(os.path.dirname(r), "logs.json"))]
    n = sum(rebuild(d) for d in dirs)
    print("rebuilt %d of %d" % (n, len(dirs)))


if __name__ == "__main__":
    main()
