import math
import unittest
from fractions import Fraction

from analysis.select_params import (Family, select, rounding_max_mass,
                                    model_context, target_probability, cross_probability)


def family(mode, k):
    return Family(mode, k, 100 if k == 32 else 90,
                  786433 if mode == "MPPS" else (4206593 if k == 32 else 2101249),
                  "e1" if k == 32 else "e0")


class ParameterSelectionTests(unittest.TestCase):
    def test_published_selections(self):
        expected = {
            "MSMPPS": {1: (38, 5), 2: (55, 5), 4: (77, 5), 8: (109, 5), 16: (155, 6), 32: (210, 6)},
            "MPPS": {2: (86, 5), 4: (122, 5), 8: (173, 6), 16: (245, 6), 32: (514, 6)},
        }
        for mode, rows in expected.items():
            for k, pair in rows.items():
                with self.subTest(mode=mode, k=k):
                    row = select(family(mode, k))
                    self.assertEqual((row["rho"], row["ell"]), pair)
                    self.assert_budget(row)
        for mode, expected in (("MPPS", (76, 4)), ("MSMPPS", (48, 4))):
            row = select(family(mode, 2), board_bits=30)
            self.assertEqual((row["rho"], row["ell"]), expected)

    def assert_budget(self, row):
        self.assertLessEqual(row["target_board_probability"], 2**-41)
        self.assertLessEqual(row["cross_recipient_probability"], 2**-41)
        self.assertAlmostEqual(row["modeled_total_probability"], row["target_board_probability"] + row["cross_recipient_probability"], delta=1e-28)

    def test_scaling_selections_and_objective(self):
        expected = {
            (2, 16384, 50): (55, 5, 1.5186702628923226e-13),
            (2, 32768, 50): (55, 5, 1.5293551468396256e-13),
            (32, 16384, 50): (210, 6, 3.8204148702277985e-13),
            (32, 32768, 50): (210, 6, 3.8244583122708766e-13),
            (2, 65536, 25): (54, 5, 2.478681800074021e-13),
            (32, 65536, 25): (208, 6, 3.496369706830459e-13),
        }
        for (k, board, targets), (rho, ell, probability) in expected.items():
            with self.subTest(k=k, board=board, targets=targets):
                f = family("MSMPPS", k)
                row = select(f, board, targets)
                self.assertEqual((row["rho"], row["ell"]), (rho, ell))
                self.assertTrue(math.isclose(row["modeled_total_probability"], probability, rel_tol=1e-12))
                self.assert_budget(row)
                # Exhaustively reject every cheaper pair, independently of the
                # selector's binary search. Only scalar model tails are evaluated.
                sigma, weights, _ = model_context(f)
                cost = ell*(rho+1)
                for other_ell in range(1, 17):
                    for other_rho in range(cost//other_ell):
                        if (other_ell*(other_rho+1), other_ell, other_rho) >= (cost, ell, rho):
                            continue
                        if cross_probability(f, other_rho, other_ell, board, targets) <= 2**-41:
                            self.assertGreater(target_probability(sigma, weights, other_rho, other_ell, targets), 2**-41)

    def test_exact_switch_mass_for_arbitrary_moduli(self):
        for q in (3, 5, 7, 12):
            for q_prime in range(q+1, 4*q):
                masses = [0]*q
                for x in range(q_prime):
                    lower, remainder = divmod(q*x, q_prime)
                    masses[lower % q] += q_prime-remainder
                    masses[(lower+1) % q] += remainder
                self.assertEqual(rounding_max_mass(q_prime, q), Fraction(max(masses), q_prime**2))
                residuals = [Fraction((q*x) % q_prime, q_prime) for x in range(q_prime)]
                rounding_variance = sum(r*(1-r) for r in residuals)/q_prime
                f = Family("MSMPPS", 1, 2, q_prime, "1/2", n=8, q=q)
                sigma, _, _ = model_context(f)
                expected_variance = (q/q_prime)**2*2.5 + 3*float(rounding_variance)
                self.assertAlmostEqual(float(sigma[0]**2), expected_variance)
        self.assertEqual(rounding_max_mass(2101249, 786433), Fraction(5787647, 2101249**2))
        self.assertEqual(rounding_max_mass(4206593, 786433), Fraction(22679533, 4206593**2))
        row = select(Family("MSMPPS", 1, 90, 2000000, "1/2"), 1000, 10)
        self.assert_budget(row)

    def test_invalid_inputs_and_target_edges(self):
        f = family("MSMPPS", 1)
        for arguments in ({"board": 0}, {"targets": -1}, {"targets": 65537}, {"board_bits": 0}, {"max_ell": 0}):
            with self.subTest(arguments=arguments), self.assertRaises(ValueError):
                select(f, **arguments)
        for invalid in (Family("unknown", 1, 90, 2101249, "e0"), Family("MSMPPS", 0, 90, 2101249, "e0"), Family("MPPS", 1, 90, 2101249, "e0"), Family("MSMPPS", 1, 90, 786433, "e0")):
            with self.assertRaises(ValueError):
                select(invalid)
        self.assertEqual(select(f, 25, 25)["cross_recipient_probability"], 0)
        self.assertEqual(select(f, 25, 0)["target_board_probability"], 0)


if __name__ == "__main__":
    unittest.main()
