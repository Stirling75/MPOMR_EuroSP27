# Lattice Estimator runs

Inputs and outputs of the lattice-attack estimates in the concrete-parameters appendix of the paper.

- `cases.json`: the LWE instances (dimension, modulus, secret and error laws, number of samples), built by `scripts/make_cases.py` from the BFV and compression chains in `cert40m_moduli.json` (dumped by `scripts/dump_moduli.go`) and the signaling profiles.
- `scripts/run_case.py`: runs one instance through the [Lattice Estimator](https://github.com/malb/lattice-estimator) at commit `6019056011d10d7e9c30a0d5da2d2f729fbc2eec` with `LWE.estimate` (full API), `RC.MATZOV`, and the GSA simulator; Arora-GB and coded BKW are tried separately with a time limit.
- `raw/<case>.json`: the estimator output per instance; `min_log2_rop` is the minimum over completed attacks. `logs/` holds the console output.

The values quoted in the paper are `bfv-qp` (2^133.47), `cmp-*` (2^244.51), `sig-h90-bal-*` (at least 2^129.18), `sig-h100-bal-*` (at least 2^129.40), and `sig-direct-h90-bal-*` (at least 2^134.91). The `p<NNN>` cases split the signaling secret by the number of positive coefficients; `logs/bdd_crosscheck_20261110.txt` explains a difference in the primal-BDD estimate between two Sage versions. Host names and local paths were replaced with placeholders.

Run one case with:

```bash
sage -python scripts/run_case.py <lattice-estimator checkout> cases.json bfv-qp out/
```
