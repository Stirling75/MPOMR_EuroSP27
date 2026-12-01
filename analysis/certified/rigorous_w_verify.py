#!/usr/bin/env python3
"""Replay all 204 forward upper certificates without any optimization.

This independent evaluator reads fixed rational witnesses from the JSON;
it does not import the selector. Minimum-radius exclusion is separately
certified by rigorous_select.py (the block coverage is checked here too).
"""
import json
import math
import time
from fractions import Fraction
from pathlib import Path
from certificate_io import load_json
from mpmath import iv

iv.dps = 65
start = time.time()
d = load_json('rigorous_results.json')['W']
Q, N = 786433, 1024
counts = {90: [2932314782, 675664157, 5662100],
          100: [2126207592, 986798625, 95874346, 1706881]}


def rat(x):
    x = Fraction(x)
    return iv.mpf(x.numerator)/x.denominator


def mgf(h, x):
    out = iv.mpf(counts[h][0])
    for j, c in enumerate(counts[h][1:], 1):
        out += c*iv.exp(j*x)+c*iv.exp(-j*x)
    return out/2**32


def norm_mgf(k, h, theta):
    t, acc = theta, iv.mpf(0)
    for a in range(k, 2, -1):
        acc += h*t
        u = 2*(a-1)*t
        t += rat(Fraction(h, N))*((iv.exp(u)+iv.exp(-u))/2-1)/(a-1)**2
    cs = (iv.exp(2*t)+iv.exp(-2*t))/2
    total = sum(rat(Fraction(math.comb(h, j)*math.comb(N-h, h-j), math.comb(N, h)))*cs**j
                for j in range(h+1))
    return iv.exp(acc+2*h*t)*total


cache = {}
for row in d['rows']:
    mode, k, h, qp = row['mode'], row['k'], row['h'], row['qprime']
    alpha = rat(Fraction(Q, qp))
    T, M = row['T'], row['M']
    for candidate in row['all_ell_candidates']:
        rho, ell = candidate['rho'], candidate['ell']
        w = candidate['witness']
        if k <= 2:
            key = w['t_cache_key']
            if key not in cache:
                ts = d['small_setup_witnesses'][key]['t_rationals']
                if k == 1:
                    states = [(h, 0, Fraction(1))]
                else:
                    states = []
                    for j in range(h+1):
                        pj = Fraction(math.comb(h, j)*math.comb(N-h, h-j), math.comb(N, h))
                        for a in range(j+1):
                            states.append((2*(h-j), a, pj*Fraction(math.comb(j, a), 2**j)))
                assert len(ts) == len(states)
                assert sum(p for _, _, p in states) == 1
                value = iv.mpf(0)
                for (n1, n2, prob), t in zip(states, ts):
                    t = rat(t)
                    v = 2*iv.exp(-(rho+1)*t)*mgf(h, alpha*t)**(k*h+1+n1)
                    if n2:
                        v *= mgf(h, 2*alpha*t)**n2
                    if mode == 'MS':
                        v *= iv.exp(t*t*(1+n1+4*n2)/8)
                    value += rat(prob)*v
                cache[key] = value
            target = T*ell*cache[key]
        else:
            B, t, theta = w['B'], rat(w['t']), rat(w['theta'])
            assert B % 2 == 0 and w['bad_threshold'] == B+2
            bad = iv.exp(-theta*(B+2))*norm_mgf(k, h, theta)
            nu = rat(Fraction(201 if h == 100 else 147, 250))
            good = 2*iv.exp(-(rho+1)*t+alpha**2*nu**2*B*t*t/2)*mgf(h, alpha*t)**(k*h+1)
            if mode == 'MS':
                good *= iv.exp(t*t*(1+B)/8)
            target = bad+T*ell*good
        m = qp//Q
        p0 = Fraction(qp*(2*m+1)-Q*m*(m+1), qp*qp)
        cross = (M-T)*((2*rho+1)*p0)**ell
        assert cross == Fraction(candidate['cross_exact'])
        assert bool(candidate['kept']) == (cross <= Fraction(1, 2**41))
        assert target.b <= rat(Fraction(1, 2**41)).a
        total = target+rat(cross)
        for name, value in [('target', target), ('cross', rat(cross)), ('total', total)]:
            # The displayed six-decimal log is itself an outward bound.
            disp = rat(str(candidate[f'log2_{name}_upper']))
            assert value.b <= iv.exp(disp*iv.log(2)).a
            enclosure = candidate[name]
            assert value.a <= iv.mpf(enclosure['hi']).b
            assert value.b >= iv.mpf(enclosure['lo']).a
        exc = candidate['predecessor_exclusion']
        if k <= 2:
            assert Fraction(exc['target_bound_infimum']['lo']) > Fraction(1, 2**41)
        else:
            blocks = exc['excluded_even_B_blocks']
            next_B = k*h
            for block in blocks:
                assert block['B_from'] == next_B and block['B_to'] >= next_B
                assert Fraction(block['lower']) > Fraction(1, 2**41)
                next_B = block['B_to']+2
            assert next_B == exc['B_at_least']
            assert Fraction(exc['good_term_at_cutoff']['lo']) > Fraction(1, 2**41)
    best = min((c for c in row['all_ell_candidates'] if c['kept']),
               key=lambda c: (c['factors'], c['ell'], c['rho']))
    assert best == row['selected']
print(f'Replayed {len(d["rows"])*12} forward certificates at 65-digit interval precision; '
      f'checked all selection and exclusion-block metadata in {time.time()-start:.1f}s.')
Path('rigorous_w_verification.json').write_text(json.dumps({
    'forward_candidates_checked': len(d['rows'])*12,
    'interval_decimal_precision': iv.dps,
    'optimization_used_for_replay': False,
    'all_budget_and_reported_log_bounds_pass': True,
    'exclusion_block_coverage_pass': True,
    'elapsed_seconds': time.time()-start}, indent=2)+'\n')
