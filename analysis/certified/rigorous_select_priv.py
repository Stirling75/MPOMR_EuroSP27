#!/usr/bin/env python3
"""Privacy-grade signaling selection for the v2 collective release.

With releases decrypted by the custodians, the privacy bound contains the
board-level signaling failure probability (every position may be labeled a
target by the adversary). We require, over a board of at most M_max messages
and R_reg other registry recipients,
  target:  M_max * ell * NA_k(rho)              <= 2^-41   (certified upper bound)
  cross:   M_max * R_reg * ((2 rho + 1) p0)^ell <= 2^-41   (exact rational)
so that eps_det <= 2^-40. Smallest number of range factors ell*(rho+1) wins.
Reuses the certified NA bound of rigorous_select.py unchanged.
"""
import argparse, json, math
from fractions import Fraction
import rigorous_select as R
w = R.w

def select(mode, k, M_max, R_reg, budget_log2=-41):
    h, qp = w.params(mode, k)
    best = None
    rows = []
    for ell in range(1, 14):
        lo, hi = 0, 4096
        while lo < hi:
            mid = (lo + hi) // 2
            if R.na_float(mode, k, mid)[0] + math.log(M_max * ell) <= budget_log2 * math.log(2):
                hi = mid
            else:
                lo = mid + 1
        rho = lo
        cross = Fraction(M_max * R_reg) * ((2 * rho + 1) * w.pzero(qp)) ** ell
        kept = cross <= Fraction(1, 2 ** (-budget_log2))
        row = {'ell': ell, 'rho': rho, 'factors': ell * (rho + 1), 'kept': kept,
               'log2_target_float': (R.na_float(mode, k, rho)[0] + math.log(M_max * ell)) / math.log(2),
               'log2_cross': math.log2(cross.numerator) - math.log2(cross.denominator)}
        rows.append(row)
        if kept and (best is None or (row['factors'], ell, rho) < (best['factors'], best['ell'], best['rho'])):
            best = row
    coef, wit = R.na_cert(mode, k, best['rho'])
    target = M_max * best['ell'] * coef
    assert w.upper(target) <= w.mp.mpf(2) ** budget_log2, ('target not certified', mode, k, best)
    best['log2_target_upper'] = w.log2upper(target)
    try:
        prev, _ = R.na_cert(mode, k, best['rho'] - 1)
        best['predecessor_excluded'] = bool(w.lower(M_max * best['ell'] * prev) > w.mp.mpf(2) ** budget_log2)
    except RuntimeError:
        best['predecessor_excluded'] = None
    return {'mode': mode, 'k': k, 'h': h, 'qprime': qp, 'M_max': M_max, 'R_reg': R_reg,
            'budget_each_log2': budget_log2, 'selected': best, 'candidates': rows}

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--mmax-log2', type=int, default=20)
    ap.add_argument('--rreg-log2', type=int, default=10)
    ap.add_argument('--out', default='rigorous_priv_results.json')
    a = ap.parse_args()
    out = []
    for mode in ('MS', 'D'):
        for k in (1, 2, 4, 8, 16, 32):
            if mode == 'D' and k == 1:
                continue
            r = select(mode, k, 2 ** a.mmax_log2, 2 ** a.rreg_log2)
            s = r['selected']
            print(f"{mode} k={k}: (rho, ell) = ({s['rho']}, {s['ell']}) factors {s['factors']} "
                  f"target 2^{s['log2_target_upper']:.2f} cross 2^{s['log2_cross']:.2f}", flush=True)
            out.append(r)
    json.dump(out, open(a.out, 'w'), indent=1, default=str)
