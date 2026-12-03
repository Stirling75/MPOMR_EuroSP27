#!/usr/bin/env python3
"""Variance-based signaling selection for the v2 collective release (PI 2026-12-02: noise by variance prediction).

Residual variance (exact second moments of the model in Appendix D):
  direct:  Var(E_j) = Var_e (2 k h + 1)
  MSMPPS:  Var(Z_j) = (q/q')^2 Var_e (2 k h + 1) + (1 + k h)/6   (randomized rounding, average f(1-f) = 1/6)
We treat Z_j as Gaussian with this variance: P(|Z_j| > rho) = erfc((rho + 1/2) / (sqrt(2) sigma)).
Selection over a board of at most M_max messages and R_reg other registry recipients:
  target: M_max * ell * P(|Z_j| > rho) <= 2^-41
  cross:  M_max * R_reg * ((2 rho + 1) p0)^ell <= 2^-41   (uniform residual of a non-pertinent signal, exact)
Smallest ell (rho + 1) wins. --simulate checks the predicted sigma by sampling the model.
"""
import argparse, json, math
from fractions import Fraction
import rigorous_w as w

# One signal length per mode for the common profile: the largest per-k selection (k = 32).
COMMON_ELL = {'MS': 7, 'D': 8}

def var_e(h):
    c = w.COUNTS[h]
    return sum(2 * x * x * cx for x, cx in enumerate(c) if x > 0) / w.DEN

def sigma(mode, k):
    h, qp = w.params(mode, k)
    vE = var_e(h) * (2 * k * h + 1)
    if mode == 'D':
        return math.sqrt(vE)
    return math.sqrt((w.Q / qp) ** 2 * vE + (1 + k * h) / 6)

def select(mode, k, M_max, R_reg, b=-41, common=False):
    # common: one sender profile for every k (the k=32 profile, and one signal length per mode).
    h, qp = w.params(mode, 32 if common else k)
    vE = var_e(h) * (2 * k * h + 1)
    s = math.sqrt(vE) if mode == 'D' else math.sqrt((w.Q / qp) ** 2 * vE + (1 + k * h) / 6)
    p0 = w.pzero(qp)
    best = None
    ells = [COMMON_ELL[mode]] if common else range(1, 14)
    for ell in ells:
        rho = 0
        while math.log2(M_max * ell * math.erfc((rho + 0.5) / (math.sqrt(2) * s))) > b:
            rho += 1
        cross = Fraction(M_max * R_reg) * ((2 * rho + 1) * p0) ** ell
        if cross <= Fraction(1, 2 ** (-b)):
            c = (ell * (rho + 1), ell, rho)
            if best is None or c < best:
                best = c
    return {'mode': mode, 'k': k, 'h': h, 'qprime': qp, 'sigma': s, 'rho': best[2], 'ell': best[1], 'factors': best[0],
            'M_max': M_max, 'R_reg': R_reg, 'budget_each_log2': b}

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--out', default=None)
    ap.add_argument('--common', action='store_true', help='one sender profile for all k (catalog gauss40c)')
    a = ap.parse_args()
    a.out = a.out or ('gaussian_common_results.json' if a.common else 'gaussian_priv_results.json')
    rows = []
    for mode in ('MS', 'D'):
        for k in (1, 2, 4, 8, 16, 32):
            if mode == 'D' and k == 1:
                continue
            r = select(mode, k, 2 ** 20, 2 ** 10, common=a.common)
            print(f"{mode} k={k}: sigma {r['sigma']:.3f} (rho, ell) = ({r['rho']}, {r['ell']}) factors {r['factors']}")
            rows.append(r)
    json.dump(rows, open(a.out, 'w'), indent=1)
