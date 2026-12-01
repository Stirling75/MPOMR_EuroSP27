# Certified signaling selector

The `cert40` catalog bounds the statistical probability of any signaling error on a board by 2^-40, split into target and cross-recipient terms of at most 2^-41 each. It uses the exact finite error law and fixed-weight, fair-sign secret distribution: W averages exact overlap states for k≤2 and uses a norm bound for larger k; NA uses negative association to average a Chernoff MGF over setup. The default selects the smaller objective `(ell*(rho+1), ell, rho)` from W and NA (NA on equal cost), yielding W at k≤2 and NA otherwise. Rational witnesses and outward-rounded interval calculations certify acceptance; the cross term uses an exact rational point-mass bound. This is an honest-setup-averaged signaling bound, not a bound for every realized key. Computational cross-recipient slack and BFV evaluation failure are additional terms. The `uniform_fraction` sensitivity is diagnostic and is never used for defaults.

## Selected table

All main rows use M=65,536 and T=kappa=50. Signaling n=1,024, posted q=786433. MSMPPS uses q′=2101249, h=90, profile 0.5 through k=16; k=32 uses q′=4206593, h=100, profile 0.75. Direct MPPS uses q′=q with h=90 and profile 0.5 at every k, the lightest profile meeting the security target at q; only the switched k=32 arm needs h=100 and profile 0.75 at q′=4206593. BFV chains are unchanged from the published presets; k=1 uses the k=2 chain.

| k | MSMPPS (rho, ell) | Direct MPPS (rho, ell) | Q/P bits |
|---|---|---|---|
| 1 | (46, 5) | — | 1260/420 |
| 2 | (65, 5) | (90, 5) | 1260/420 |
| 4 | (94, 5) | (128, 5) | 1320/360 |
| 8 | (132, 5) | (182, 6) | 1380/300 |
| 16 | (187, 6) | (257, 6) | 1380/300 |
| 32 | (260, 6) | (363, 6) | 1440/240 |

| MSMPPS scaling | k=2 | k=32 |
|---|---|---|
| M=2^14, T=kappa=50 | (65, 5) | (260, 6) |
| M=2^15, T=kappa=50 | (65, 5) | (260, 6) |
| M=2^16, T=kappa=25 | (65, 5) | (257, 6) |

## Reproduce

Use Python 3.9+ with NumPy, SciPy, and mpmath. The retained certificate records Python 3.13.9, NumPy 2.3.5, SciPy 1.16.3, and mpmath 1.3.0. The verifier alone requires mpmath and the standard library. Run from this directory:

```bash
python3 rigorous_verify.py              # independent replay; also verifies W
python3 rigorous_select.py              # regenerate NA, reuse bundled W
python3 rigorous_depth.py               # symbolic audit; requires local Go dependencies
python3 rigorous_verify.py
python3 rigorous_report.py
# Optional: regenerate W as well, then repeat depth/verify/report.
python3 rigorous_select.py --refresh-w
```

The bundled `rigorous_results.json.gz` contains all witnesses needed by both verifiers, including the W data; a second large W JSON is unnecessary. Scripts read gzip directly unless a regenerated `.json` exists. Full regeneration writes uncompressed JSON locally. `--quick` is only a development option and overwrites the output with a partial table; do not use it to prepare a release certificate.

Recorded runtimes are approximately 6 s for NA selection, 37 s for W regeneration, and 9 s for independent replay (including W); allow a few minutes on other machines. None of these scripts builds a signal board or runs cryptographic measurements. The depth audit checks the symbolic Lattigo v6.1.1 schedule and level availability, not residual noise. Run the server smoke command before measurements.

From the artifact root, the fast regression test reads the bundled selector default table and compares all 17 rows to a metadata-only Go JSON dump:

```bash
python3 -m unittest analysis.test_certified -v
```

`rigorous_params.md` gives the derivation and comparisons. The bundled verification summaries and source hashes describe the original certificate run; regenerated summaries describe the local replay. Portability edits only affect file loading, interpreter selection, and source labels; the bound formulas and certificate witnesses are retained.
