#!/usr/bin/env python3
"""Certified MP-OMR selection. Run: python3 rigorous_select.py

Only numpy, scipy, mpmath and the standard library are required. All output
paths are relative to the current directory. Input benchmark data is optional;
the copied medians make the numerical certificate independently runnable.

Floating point locates witnesses. mpmath.iv evaluates all acceptance tests.
Convex tangent bounds also certify exclusion at rho-1, including all even B.
The minimum is for the explicitly defined Chernoff/Hoeffding bound family,
not for the actual failure probability or every possible rigorous bound.
"""
import argparse
import functools
import json
import math
import platform
import resource
import sys
import time
from fractions import Fraction
from pathlib import Path

import numpy as np
import scipy
from scipy.optimize import brentq
from scipy.special import logsumexp
import mpmath as mp
from mpmath import iv

N, Q, DEN = 1024, 786433, 2**32
COUNTS = {90: [2932314782, 675664157, 5662100],
          100: [2126207592, 986798625, 95874346, 1706881]}
GAUSS = {'MS': {1: (38, 5), 2: (55, 5), 4: (77, 5), 8: (109, 5),
                16: (155, 6), 32: (210, 6)},
         'D': {2: (86, 5), 4: (122, 5), 8: (173, 6), 16: (245, 6), 32: (514, 6)}}
OLD = {'MS': {2: (75, 5), 4: (108, 5), 8: (155, 6), 16: (221, 6), 32: (306, 6)},
       'D': {2: (101, 5), 4: (145, 5), 8: (207, 6), 16: (293, 6), 32: (598, 7)}}
MEDIANS = {'MS': {2: 78819471208, 4: 98916417687, 8: 111497206729,
                  16: 148764475770, 32: 175779779792},
           'D': {2: 93495290333, 4: 110154808354, 8: 152832207250,
                 16: 166382311437, 32: 249732526208}}
BENCH = Path(__file__).resolve().parents[2] / 'results/paper/retrieval'
iv.dps = 50
mp.mp.dps = 80


def I(x):
    if isinstance(x, Fraction):
        return iv.mpf(x.numerator) / x.denominator
    return iv.mpf(x)


def cosh(x):
    return (iv.exp(x) + iv.exp(-x)) / 2


def sinh(x):
    return (iv.exp(x) - iv.exp(-x)) / 2


def lower(x):
    return mp.mpf(x._mpi_[0])


def upper(x):
    return mp.mpf(x._mpi_[1])


def hull(lo, hi):
    return iv.mpf([lo, hi])


def decimal_endpoint(x, up, places=100):
    """Exact directed conversion of a binary mpf endpoint to a decimal."""
    sign, mantissa, exponent, _ = x._mpf_
    v = Fraction((-1 if sign else 1)*mantissa)
    v *= Fraction(2)**exponent
    scale = 10**places
    a, b = v.numerator*scale, v.denominator
    z = -((-a)//b) if up else a//b
    prefix = '-' if z < 0 else ''
    whole, frac = divmod(abs(z), scale)
    return prefix+str(whole)+('.'+str(frac).zfill(places).rstrip('0') if frac else '')


def record(x):
    # Serialization itself is outward rounded, using exact integer division.
    return {'lo': decimal_endpoint(lower(x), False),
            'hi': decimal_endpoint(upper(x), True)}


def log2upper(x):
    # Report rounded UP to six decimal places, never a downward display rounding.
    u = upper(iv.log(x) / iv.log(2))
    return float(mp.ceil(u * 10**6) / 10**6)


def params(mode, k):
    # Only the switched arm needs the heavier k=32 profile at q'=4206593.
    h = 100 if (k == 32 and mode == 'MS') else 90
    qp = Q if mode == 'D' else (4206593 if k == 32 else 2101249)
    return h, qp


def error_float(h, t):
    """log M, first and second log derivatives, vectorized."""
    m = np.zeros_like(np.asarray(t), dtype=float) + COUNTS[h][0] / DEN
    d = np.zeros_like(m)
    dd = np.zeros_like(m)
    for x, c in enumerate(COUNTS[h][1:], 1):
        p = 2*c/DEN
        m += p*np.cosh(x*t)
        d += p*x*np.sinh(x*t)
        dd += p*x*x*np.cosh(x*t)
    return np.log(m), d/m, dd/m-(d/m)**2


def error_iv(h, t):
    m = I(COUNTS[h][0])
    d = I(0)
    for x, c in enumerate(COUNTS[h][1:], 1):
        m += 2*c*cosh(x*t)
        d += 2*c*x*sinh(x*t)
    return iv.log(m/DEN), d/m


@functools.lru_cache(None)
def overlap_weights(h):
    den = math.comb(N, h)
    out = [Fraction(math.comb(h, j)*math.comb(N-h, h-j), den)
           for j in range(h+1)]
    assert sum(out) == 1
    return out


@functools.lru_cache(None)
def states(k, h):
    if k == 1:
        return [(h, 0, Fraction(1))]
    out = [(2*(h-j), a, w*Fraction(math.comb(j, a), 2**j))
           for j, w in enumerate(overlap_weights(h)) for a in range(j+1)]
    assert sum(w for _, _, w in out) == 1
    assert sum((n1+4*n2)*w for n1, n2, w in out) == k*h
    return out


def coef_float(mode, k, rho, x, exact=False):
    """Optimize every coefficient bound at once by safeguarded Newton."""
    h, qp = params(mode, k)
    alpha, m = Q/qp, rho+1
    if exact:
        n1, n2 = x
        norm = n1+4*n2
        nbase = k*h+1+n1
        c = (1+norm)/8 if mode == 'MS' else np.zeros_like(norm)
    else:
        nbase, n2 = k*h+1, 0
        nu = (201 if h == 100 else 147)/250
        c = alpha**2*nu**2*x/2 + ((1+x)/8 if mode == 'MS' else 0)
    shape = np.broadcast_arrays(nbase, n2, c)[0].shape
    lo, hi = np.zeros(shape), np.full(shape, 32.)
    t = np.full(shape, .25)
    for _ in range(65):
        lm, d, dd = error_float(h, alpha*t)
        l2, d2, dd2 = error_float(h, 2*alpha*t)
        grad = nbase*alpha*d + n2*2*alpha*d2 + 2*c*t-m
        curv = nbase*alpha**2*dd + n2*4*alpha**2*dd2+2*c
        lo = np.where(grad < 0, t, lo)
        hi = np.where(grad >= 0, t, hi)
        proposed = t-grad/curv
        nxt = np.where((proposed > lo) & (proposed < hi), proposed, (lo+hi)/2)
        if np.max(np.abs(nxt-t)) < 2e-14:
            t = nxt
            break
        t = nxt
    lm, _, _ = error_float(h, alpha*t)
    l2, _, _ = error_float(h, 2*alpha*t)
    f = math.log(2) - m*t + nbase*lm+n2*l2+c*t*t
    return f, t


def coef_iv_fun(mode, k, rho, x, exact=False):
    h, qp = params(mode, k)
    alpha = I(Q)/qp
    if exact:
        n1, n2 = x
        nbase, norm = k*h+1+n1, n1+4*n2
        c = I(1+norm)/8 if mode == 'MS' else I(0)
    else:
        nbase, n2 = k*h+1, 0
        nu = I(201 if h == 100 else 147)/250
        c = alpha**2*nu**2*x/2 + (I(1+x)/8 if mode == 'MS' else 0)
    def fun(t):
        lm, d = error_iv(h, alpha*t)
        if n2:
            l2, d2 = error_iv(h, 2*alpha*t)
        else:
            l2, d2 = I(0), I(0)
        return (iv.log(2)-(rho+1)*t+nbase*lm+n2*l2+c*t*t,
                -(rho+1)+nbase*alpha*d+n2*2*alpha*d2+2*c*t)
    return fun


def convex_certificate(fun, t):
    """Enclose the global infimum of a differentiable convex log bound.

    Derivative signs enclose a minimizer. The tangent at rational t is a
    global lower bound; the value at t is an upper bound. No claim about
    optimization accuracy is trusted without these interval checks.
    """
    center = Fraction(format(float(t), '.17g'))
    radius = Fraction(1, 10**7)
    for _ in range(12):
        a, b = max(Fraction(0), center-radius), center+radius
        _, da = fun(I(a))
        _, db = fun(I(b))
        if upper(da) < 0 and lower(db) > 0:
            break
        radius *= 2
    else:
        raise RuntimeError('Cannot enclose convex minimizer')
    f, d = fun(I(center))
    delta = I(radius)
    err = delta * abs(d)
    enclosed = hull(lower(f-err), upper(f))
    return enclosed, {'t': str(center), 'bracket': [str(a), str(b)]}


def norm_float(k, h, theta):
    t, td, acc, accd = theta, 1., 0., 0.
    for a in range(k, 2, -1):
        acc += h*t
        accd += h*td
        z = 2*(a-1)*t
        if z > 500:
            return math.inf, math.inf
        td *= 1+(h/N)*2*math.sinh(z)/(a-1)
        t += (h/N)*2*math.sinh(z/2)**2/(a-1)**2
    if t > 200:
        return math.inf, math.inf
    weights = np.array([math.log(float(w)) for w in overlap_weights(h)])
    js = np.arange(h+1)
    lcs = np.logaddexp(2*t, -2*t)-math.log(2)
    lw = weights+js*lcs
    ls = logsumexp(lw)
    ej = float(np.dot(js, np.exp(lw-ls)))
    return acc+2*h*t+ls, accd+td*(2*h+2*math.tanh(2*t)*ej)


def norm_iv_fun(k, h, B):
    def fun(theta):
        t, td, acc, accd = theta, I(1), I(0), I(0)
        for a in range(k, 2, -1):
            acc += h*t
            accd += h*td
            z = 2*(a-1)*t
            td *= 1+(I(h)/N)*2*sinh(z)/(a-1)
            t += (I(h)/N)*(cosh(z)-1)/(a-1)**2
        cs = cosh(2*t)
        poly, deriv = I(0), I(0)
        # Horner avoids repeated interval powers and is a positive sum.
        for w in reversed(overlap_weights(h)):
            deriv = deriv*cs+poly
            poly = poly*cs+I(w)
        f = acc+2*h*t+iv.log(poly)-theta*(B+2)
        d = accd+td*(2*h+2*sinh(2*t)*deriv/poly)-(B+2)
        return f, d
    return fun


@functools.lru_cache(None)
def bad_float(k, B):
    h, _ = params('MS', k)
    if B < k*h:
        return 0., 0.
    high = .01/k
    while norm_float(k, h, high)[1] < B+2:
        high *= 2
    theta = brentq(lambda z: norm_float(k, h, z)[1]-(B+2),
                   0., high, xtol=5e-16, rtol=1e-14)
    return norm_float(k, h, theta)[0]-theta*(B+2), theta


@functools.lru_cache(None)
def bad_cert(k, B):
    h, _ = params('MS', k)
    f, theta = bad_float(k, B)
    val, witness = convex_certificate(norm_iv_fun(k, h, B), theta)
    return iv.exp(val), witness


@functools.lru_cache(None)
def good_cert(mode, k, rho, B):
    f, t = coef_float(mode, k, rho, np.array(float(B)))
    val, wit = convex_certificate(coef_iv_fun(mode, k, rho, B), float(t))
    return iv.exp(val), wit


@functools.lru_cache(None)
def small_float(mode, k, rho):
    h, _ = params(mode, k)
    st = states(k, h)
    n1 = np.array([a for a, _, _ in st])
    n2 = np.array([b for _, b, _ in st])
    f, t = coef_float(mode, k, rho, (n1, n2), exact=True)
    lp = np.array([math.log(float(w)) for _, _, w in st])
    return float(logsumexp(f+lp)), t


@functools.lru_cache(None)
def small_cert(mode, k, rho):
    h, _ = params(mode, k)
    _, ts = small_float(mode, k, rho)
    result, witnesses = I(0), []
    for (n1, n2, w), t in zip(states(k, h), ts):
        f, wit = convex_certificate(coef_iv_fun(mode, k, rho, (n1, n2), True), t)
        result += I(w)*iv.exp(f)
        witnesses.append(wit['t'])
    return result, witnesses


@functools.lru_cache(None)
def large_float(mode, k, rho, T, ell):
    h, _ = params(mode, k)
    Bs = np.arange(k*h, 2*k*h+1, 2)
    bad = np.array([bad_float(k, int(B))[0] for B in Bs])
    good, ts = coef_float(mode, k, rho, Bs.astype(float))
    vals = np.logaddexp(bad, good+math.log(T*ell))
    j = int(np.argmin(vals))
    return float(vals[j]), int(Bs[j])


def target_float(mode, k, rho, T, ell):
    if k <= 2:
        return small_float(mode, k, rho)[0]+math.log(T*ell), None
    return large_float(mode, k, rho, T, ell)


def certify_exclusion(mode, k, rho, T, ell):
    """Prove optimized target bound > budget at this rho, for every B."""
    budget = mp.mpf(2)**-41
    if k <= 2:
        v, _ = small_cert(mode, k, rho)
        assert lower(T*ell*v) > budget
        return {'target_bound_infimum': record(T*ell*v), 'all_B': 'exact overlap average'}
    h, _ = params(mode, k)
    # For B < kh, B+2 <= kh, so Jensen gives inf Chernoff bound = 1.
    # For B >= stop, monotonicity of good(B) excludes the entire half-line.
    stop = 2*k*h
    g, _ = good_cert(mode, k, rho, stop)
    assert lower(T*ell*g) > budget, 'Increase the numerical B search domain'
    blocks = []
    def visit(a, b):
        bad, _ = bad_cert(k, b)
        good, _ = good_cert(mode, k, rho, a)
        lb = lower(bad+T*ell*good)
        if lb > budget:
            blocks.append({'B_from': a, 'B_to': b, 'lower': decimal_endpoint(lb, False)})
            return
        assert a < b, f'Predecessor not excluded: {mode} k={k} rho={rho} B={a}'
        mid = a+2*((b-a)//4)
        visit(a, mid)
        visit(mid+2, b)
    visit(k*h, stop-2)
    return {'B_below_kh': 'Chernoff infimum is 1 by Jensen',
            'B_at_least': stop, 'good_term_at_cutoff': record(T*ell*g),
            'excluded_even_B_blocks': blocks}


def pzero(qp):
    m = qp//Q
    return Fraction(qp*(2*m+1)-Q*m*(m+1), qp*qp)


def certify_candidate(mode, k, rho, T, ell):
    _, B = target_float(mode, k, rho, T, ell)
    if k <= 2:
        good, ts = small_cert(mode, k, rho)
        target = T*ell*good
        witness = {'kind': 'exact_multiset_average',
                   'state_order': '(J,A) lexicographic, J=0..h, A=0..J; k=1 single state',
                   't_cache_key': f'{mode}-k{k}-rho{rho}'}
        bad, goodboard = I(0), target
    else:
        bad, bw = bad_cert(k, B)
        good, gw = good_cert(mode, k, rho, B)
        goodboard = T*ell*good
        target = bad+goodboard
        witness = {'kind': 'norm_split', 'B': B, 'bad_threshold': B+2,
                   'theta': bw['t'], 'theta_bracket': bw['bracket'],
                   't': gw['t'], 't_bracket': gw['bracket']}
    assert upper(target) <= mp.mpf(2)**-41
    return target, bad, goodboard, witness


def select_row(mode, k, M, T):
    h, qp = params(mode, k)
    candidates = []
    for ell in range(1, 13):
        lo, hi = 0, 1024
        while lo < hi:
            mid = (lo+hi)//2
            if target_float(mode, k, mid, T, ell)[0] <= -41*math.log(2):
                hi = mid
            else:
                lo = mid+1
        rho = lo
        target, bad, good, witness = certify_candidate(mode, k, rho, T, ell)
        excluded = certify_exclusion(mode, k, rho-1, T, ell)
        crossrat = (M-T)*((2*rho+1)*pzero(qp))**ell
        cross = I(crossrat)
        keep = crossrat <= Fraction(1, 2**41)
        total = target+cross
        candidates.append({'rho': rho, 'ell': ell, 'factors': ell*(rho+1),
                           'kept': keep, 'target': record(target), 'cross': record(cross),
                           'cross_exact': str(crossrat), 'total': record(total),
                           'log2_target_upper': log2upper(target),
                           'log2_cross_upper': log2upper(cross),
                           'log2_total_upper': log2upper(total),
                           'bad_setup': record(bad), 'good_board': record(good),
                           'witness': witness, 'predecessor_exclusion': excluded})
    best = min((c for c in candidates if c['kept']), key=lambda c: (c['factors'], c['ell'], c['rho']))
    print(f'{mode:2s} k={k:2d} M={M:5d} T={T:2d}: ({best["rho"]},{best["ell"]}) '
          f'log2 target/cross/total = {best["log2_target_upper"]:.6f}/'
          f'{best["log2_cross_upper"]:.6f}/{best["log2_total_upper"]:.6f}', flush=True)
    return {'mode': mode, 'k': k, 'n': N, 'h': h, 'q': Q, 'qprime': qp,
            'M': M, 'T': T, 'kappa': T, 'p0_exact': str(pzero(qp)),
            'selected': best, 'all_ell_candidates': candidates}


def moment_certificates():
    out = {}
    for h, j0, num in [(90, 15, 147), (100, 18, 201)]:
        counts = COUNTS[h]
        assert counts[0]+2*sum(counts[1:]) == DEN
        nu = Fraction(num, 250)
        odds = 1
        checks = []
        for j in range(1, j0+1):
            odds *= 2*j-1
            moment = Fraction(2*sum(c*x**(2*j) for x, c in enumerate(counts[1:], 1)), DEN)
            rhs = odds*nu**(2*j)
            assert moment <= rhs
            checks.append({'j': j, 'moment': str(moment), 'rhs': str(rhs), 'passes': True})
        support = len(counts)-1
        assert support**2 <= (2*j0+1)*nu**2
        out[str(h)] = {'nu': str(nu), 'finite_moments': checks,
                       'induction': f'{support**2} <= {str((2*j0+1)*nu**2)}'}
    return out


def impact(row):
    mode, k, s = row['mode'], row['k'], row['selected']
    result = {}
    for label, source in [('gaussian', GAUSS), ('old_chernoff', OLD)]:
        if k in source[mode]:
            r, e = source[mode][k]
            result[label] = {'rho': r, 'ell': e,
                             'factor_ratio': s['factors']/(e*(r+1)),
                             'same_setting': row['M'] == 65536 and row['T'] == 50}
    if k in MEDIANS[mode]:
        oldr, olde = GAUSS[mode][k]
        # Smooth PS cost: 2 sqrt(d) ciphertext products, 1 initial square,
        # and 20 products for p-1=3*2^18 (19 squarings + 1 multiply
        # in the artifact's binary exponentiation), hence fixed cost 21.
        ratio = s['ell']/olde*(21+2*math.sqrt(s['rho']+1))/(21+2*math.sqrt(oldr+1))
        ps_only = s['ell']/olde*math.sqrt((s['rho']+1)/(oldr+1))
        ns = MEDIANS[mode][k]
        path = BENCH/f'k{k}.json'
        if path.exists():
            data = json.loads(path.read_text())
            cell = 'msmpps-w1' if mode == 'MS' else 'direct-mpps-w1'
            assert data['summaries'][cell]['median_range_ns'] == ns
        result['runtime'] = {'source': 'results/paper/retrieval/'+path.name, 'median_range_ns': ns,
                             'smooth_PS_plus_fixed_ratio': ratio,
                             'PS_only_ratio': ps_only,
                             'projected_range_seconds_same_board': ns/1e9*ratio,
                             'status': 'rough model, not a new benchmark'}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default='rigorous_w_results.json')
    parser.add_argument('--quick', action='store_true', help='k=1 only; development smoke check')
    args = parser.parse_args()
    start = time.time()
    moments = moment_certificates()
    jobs = [('MS', k, 65536, 50) for k in [1, 2, 4, 8, 16, 32]]
    jobs += [('D', k, 65536, 50) for k in [2, 4, 8, 16, 32]]
    jobs += [('MS', k, M, 50) for k in [2, 32] for M in [16384, 32768]]
    jobs += [('MS', k, 65536, 25) for k in [2, 32]]
    if args.quick:
        jobs = jobs[:1]
    rows = []
    for job in jobs:
        row = select_row(*job)
        row['comparison_and_impact'] = impact(row)
        rows.append(row)
        # Checkpoints contain completed rows only, with their certificates.
        Path('rigorous_w_progress.json').write_text(json.dumps(rows, indent=2)+'\n')
    small_witnesses = {}
    for mode, k, M, T in jobs:
        if k <= 2:
            row = next(r for r in rows if (r['mode'],r['k'],r['M'],r['T']) == (mode,k,M,T))
            for c in row['all_ell_candidates']:
                for rho in [c['rho'], c['rho']-1]:
                    key = f'{mode}-k{k}-rho{rho}'
                    if key not in small_witnesses:
                        v, ts = small_cert(mode, k, rho)
                        small_witnesses[key] = {'t_rationals': ts, 'coefficient_average': record(v),
                                               'minimizer_bracket_radius': '1/10000000 (enlarged if necessary)'}
    result = {'method': 'exact finite-error MGF; exact k<=2 overlap average; norm recursion k>=4; conditional Hoeffding MS',
              'interval_decimal_precision': iv.dps, 'budget_each_exact': '1/2199023255552',
              'bound_scope': 'statistical signaling term; add paper cross-recipient computational slack and evaluation failure',
              'minimality_scope': 'the defined bound family, optimizing t per state and theta,t,B for norm splits',
              'versions': {'python': platform.python_version(), 'numpy': np.__version__,
                           'scipy': scipy.__version__, 'mpmath': mp.__version__},
              'error_counts_each_signed': COUNTS, 'moment_certificates': moments,
              'rows': rows, 'small_setup_witnesses': small_witnesses,
              'elapsed_seconds': time.time()-start,
              'peak_rss_bytes': resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                                * (1 if sys.platform == 'darwin' else 1024)}
    Path(args.output).write_text(json.dumps(result, indent=2)+'\n')
    print(f'Certified {len(rows)} rows, all 12 ell candidates and predecessor exclusions; '
          f'{time.time()-start:.1f} seconds. Wrote {args.output}.', flush=True)


if __name__ == '__main__':
    main()
