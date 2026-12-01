#!/usr/bin/env python3
"""Setup-averaged Gaussian diagnostic estimate (not a rigorous bound).

Reimplements variance_gaussian_parameter_gate.py without importing the external
reference. Requires NumPy. Each board term gets half the 2^-board_bits budget;
the objective is (ell*(rho+1), ell, rho). N here is the signaling degree n=1024,
not the BFV degree 65536. Recovery capacity does not enter this model except
through the chosen target count T.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from fractions import Fraction
from functools import lru_cache
import json
import math

import numpy as np
from numpy.polynomial.hermite import hermgauss

ERROR_VARIANCES = {
    "e0": Fraction(698_312_557, 2_147_483_648),
    "e1": Fraction(692_828_969, 1_073_741_824),
}


@dataclass(frozen=True)
class Family:
    mode: str
    k: int
    h: int
    q_prime: int
    error_profile: str
    n: int = 1024
    q: int = 786_433

    def validate(self):
        if self.mode not in ("MPPS", "MSMPPS"):
            raise ValueError("mode must be MPPS or MSMPPS")
        if self.k < 1 or not 1 <= self.h <= self.n or self.q < 3:
            raise ValueError("require k >= 1, 1 <= h <= n, q >= 3")
        if self.mode == "MPPS" and self.q_prime != self.q:
            raise ValueError("MPPS requires q_prime == q")
        if self.mode == "MSMPPS" and self.q_prime <= self.q:
            raise ValueError("MSMPPS requires q_prime > q")
        if self.error_variance() <= 0:
            raise ValueError("error variance must be positive")

    def error_variance(self):
        if self.error_profile in ERROR_VARIANCES:
            return ERROR_VARIANCES[self.error_profile]
        # A rational variance also permits other finite error profiles.
        return Fraction(self.error_profile)


@lru_cache(maxsize=None)
def rounding_max_mass(q_prime, q):
    """Exact largest point mass after unbiased switching of uniform Z_q'.

    For output y, the numerator (denominator q'^2) is the sum over integers x
    of max(0, q' - |q*x-y*q'|), including cyclic wraparound. Translation leaves
    only residues y*q' mod q, which are precisely multiples of gcd(q', q).
    Sum the two arithmetic progressions analytically; O(q/gcd(q',q)) time,
    constant memory, and integer arithmetic even for large q'.
    """
    if q_prime <= q or q < 2:
        raise ValueError("require q_prime > q >= 2")
    maximum = 0
    for residue in range(0, q, math.gcd(q_prime, q)):
        left_count = (q_prime - residue - 1) // q + 1
        right_count = (q_prime + residue - 1) // q
        mass = (left_count * (q_prime - residue)
                - q * left_count * (left_count - 1) // 2
                + right_count * (q_prime + residue)
                - q * right_count * (right_count + 1) // 2)
        maximum = max(maximum, mass)
    return Fraction(maximum, q_prime**2)


@lru_cache(maxsize=None)
def aggregate_norm_quadrature(k, h, n=1024):
    if k == 1:
        return np.array([float(h)]), np.array([1.0]), "exact"
    if k == 2:
        values = {}
        denominator = math.comb(n, h)
        for overlap in range(max(0, 2*h-n), h+1):
            probability = Fraction(math.comb(h, overlap) * math.comb(n-h, h-overlap), denominator)
            for same_sign in range(overlap+1):
                norm = 2*h + 2*(2*same_sign-overlap)
                values[norm] = values.get(norm, Fraction(0)) + probability * Fraction(math.comb(overlap, same_sign), 2**overlap)
        norms = np.array(sorted(values), dtype=float)
        weights = np.array([float(values[int(norm)]) for norm in norms])
        if not math.isclose(float(weights.sum()), 1.0, abs_tol=2e-15):
            raise AssertionError("exact norm law does not normalize")
        return norms, weights, "exact-hypergeometric-binomial"
    nodes, weights = hermgauss(128)
    variance = 2*k*(k-1)*h*h/n
    norms = k*h + math.sqrt(2*variance)*nodes
    if float(norms.min()) <= 0:
        raise ValueError("normal norm approximation reached nonpositive support")
    return norms, weights/math.sqrt(math.pi), "128-point-moment-matched-Gauss-Hermite"


def model_context(family):
    family.validate()
    norms, weights, method = aggregate_norm_quadrature(family.k, family.h, family.n)
    variance = float(family.error_variance()) * (family.k*family.h + 1 + norms)
    if family.mode == "MSMPPS":
        # The reference primes are coprime. For general moduli, the residues
        # of q*x mod q' lie on a gcd-spaced lattice instead.
        divisor = math.gcd(family.q_prime, family.q)
        rounding_variance = (family.q_prime**2-divisor**2)/(6*family.q_prime**2)
        variance = (family.q/family.q_prime)**2*variance + rounding_variance*(1+norms)
    return np.sqrt(variance), weights, method


def target_probability(sigma, weights, rho, ell, targets):
    tails = np.fromiter((math.erfc(float(z)/math.sqrt(2)) for z in (rho+0.5)/sigma), dtype=float)
    return targets*ell*float(np.dot(weights, tails))


def cross_probability(family, rho, ell, board, targets):
    mass = Fraction(1, family.q) if family.mode == "MPPS" else rounding_max_mass(family.q_prime, family.q)
    return float((board-targets)*((2*rho+1)*mass)**ell)


def select(family, board=1 << 16, targets=50, board_bits=40, max_ell=16):
    if board < 1 or not 0 <= targets <= board or board_bits < 1 or max_ell < 1:
        raise ValueError("require M >= 1, 0 <= T <= M, bits >= 1, max_ell >= 1")
    sigma, weights, method = model_context(family)
    half_budget = 2.0**(-(board_bits+1))
    if half_budget == 0:
        raise ValueError("budget underflows floating point")
    candidates = []
    for ell in range(1, min(max_ell, family.n)+1):
        low, high = 0, family.q//2-1
        if target_probability(sigma, weights, high, ell, targets) > half_budget:
            continue
        while low < high:
            middle = (low+high)//2
            if target_probability(sigma, weights, middle, ell, targets) <= half_budget:
                high = middle
            else:
                low = middle+1
        rho = low
        target = target_probability(sigma, weights, rho, ell, targets)
        cross = cross_probability(family, rho, ell, board, targets)
        if cross <= half_budget:
            candidates.append((ell*(rho+1), ell, rho, target, cross))
    if not candidates:
        raise ValueError("no feasible parameters in the requested search range")
    factors, ell, rho, target, cross = min(candidates)
    total = target+cross
    return dict(
        **asdict(family), board_size=board, target_records=targets,
        board_bits=board_bits, rho=rho, ell=ell, total_range_factors=factors,
        target_board_probability=target, cross_recipient_probability=cross,
        modeled_total_probability=total,
        modeled_total_bits=-math.log2(total) if total else None,
        norm_averaging=method, gaussian_tail_is_model=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=("MPPS", "MSMPPS"), default="MSMPPS")
    parser.add_argument("--group", "--k", dest="k", type=int, required=True)
    parser.add_argument("--board", "--M", dest="board", type=int, default=1 << 16, help="record count, not log2")
    parser.add_argument("--targets", "--T", dest="targets", type=int, help="default: min(50, M)")
    parser.add_argument("--h", type=int, required=True)
    parser.add_argument("--q-prime", type=int, required=True)
    parser.add_argument("--error-profile", required=True, help="e0, e1, or an exact positive variance such as 1/2")
    parser.add_argument("--n", type=int, default=1024)
    parser.add_argument("--q", type=int, default=786_433)
    parser.add_argument("--board-bits", type=int, default=40)
    parser.add_argument("--max-ell", type=int, default=16)
    args = parser.parse_args()
    family = Family(args.mode, args.k, args.h, args.q_prime, args.error_profile, args.n, args.q)
    try:
        result = select(family, args.board, min(50, args.board) if args.targets is None else args.targets, args.board_bits, args.max_ell)
    except (ValueError, ZeroDivisionError) as error:
        parser.error(str(error))
    print(json.dumps(result, indent=2, allow_nan=False))


if __name__ == "__main__":
    main()
