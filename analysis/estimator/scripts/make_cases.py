#!/usr/bin/env python3
"""Build cases.json for the estimator rerun of the concrete-parameters appendix (2026-11-10).

Inputs: cert40m_moduli.json (dumped from artifact 4c4ff31 by dump_moduli.go) and the
two error tables of artifact sophomr/exact_error.go (copied below, checked by hash of the file).
"""
import hashlib, json, sys
from math import prod
from fractions import Fraction

root = sys.argv[1]
art = sys.argv[2]
mod = json.load(open(f"{root}/cert40m_moduli.json"))
src = open(f"{art}/sophomr/exact_error.go", "rb").read()
sha = hashlib.sha256(src).hexdigest()
text = src.decode()
E0 = {0: 2932314782, 1: 675664157, -1: 675664157, 2: 5662100, -2: 5662100}
E1 = {0: 2126207592, 1: 986798625, -1: 986798625, 2: 95874346, -2: 95874346, 3: 1706881, -3: 1706881}
for tab in (E0, E1):
    assert sum(tab.values()) == 2**32
    for c in tab.values():
        assert str(c) in text, c

def stats(tab):
    var = sum(Fraction(c, 2**32) * v * v for v, c in tab.items())
    return {"variance_num": str(var.numerator), "variance_den": str(var.denominator),
            "bounds": [min(tab), max(tab)], "density": float(1 - Fraction(tab[0], 2**32))}

allp = {tuple(r["Q"] + r["P"]) for r in mod}
assert len(allp) == 1
primes = list(allp.pop())
assert len(primes) == 28
cases = []
cases.append({"id": "bfv-qp", "n": 65536, "q": str(prod(primes)), "Xs": "ternary", "Xe": "dg3.2", "m": "oo"})
old_p0 = 1152921504578666497
assert old_p0 in primes
cmp_p0 = {"old-q1260-p420": old_p0}
for r in mod:
    assert r["compression_level_q"] == 2 and r["compression_level_p"] == 0 and r["dim_trace"] == 4
    cmp_p0[f"q{60*len(r['Q'])}-p{60*len(r['P'])}"] = r["P"][0]
q3 = prod(mod[0]["Q"][:3])
for name, p0 in cmp_p0.items():
    cases.append({"id": f"cmp-{name}", "n": 16384, "q": str(q3 * p0), "Xs": "ternary", "Xe": "dg3.2", "m": "oo"})
sig = [("h90", 90, 2101249, "e0"), ("h100", 100, 4206593, "e1"),
       ("direct-h90", 90, 786433, "e0"), ("k32-h90-e0", 90, 4206593, "e0")]
for name, h, q, e in sig:
    for m in (1024, 2048):
        cases.append({"id": f"sig-{name}-bal-m{m}", "n": 1024, "q": str(q), "Xs": f"sparse:{h//2}:{h//2}", "Xe": e, "m": m})
    for p in range(0, h // 2):
        if name in ("h90", "h100") or p in (0, 1, 2):
            cases.append({"id": f"sig-{name}-p{p:03d}-m1024", "n": 1024, "q": str(q), "Xs": f"sparse:{p}:{h-p}", "Xe": e, "m": 1024})
out = {"exact_error_go_sha256": sha, "errors": {"e0": stats(E0), "e1": stats(E1)}, "cases": cases}
json.dump(out, open(f"{root}/cases.json", "w"), indent=1)
print(len(cases), "cases", sha)
