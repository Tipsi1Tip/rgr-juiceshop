#!/usr/bin/env python3
"""Print a before/after comparison of two summary.tsv scan files."""
import collections
import sys


def read(path):
    rows = []
    try:
        with open(path, encoding="utf-8") as fh:
            next(fh, None)  # header
            for line in fh:
                parts = line.rstrip("\n").split("\t")
                if len(parts) >= 5:
                    rows.append(parts)
    except OSError:
        pass
    return rows


def tally(rows):
    c = collections.Counter(r[0] for r in rows)
    v7_err = sum(1 for r in rows if r[0] == "SAST/semgrep-v7" and r[4] == "ERROR")
    return c, v7_err, len(rows)


def main(before, after):
    b, a = read(before), read(after)
    cb, vb, tb = tally(b)
    ca, va, ta = tally(a)
    tools = sorted(set(cb) | set(ca))
    print(f"{'tool':24}{'before':>8}{'after':>8}{'diff':>8}")
    for t in tools:
        print(f"{t:24}{cb.get(t,0):>8}{ca.get(t,0):>8}{ca.get(t,0)-cb.get(t,0):>8}")
    print(f"{'-'*48}")
    print(f"{'variant7 ERROR':24}{vb:>8}{va:>8}{va-vb:>8}")
    print(f"{'TOTAL findings':24}{tb:>8}{ta:>8}{ta-tb:>8}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
