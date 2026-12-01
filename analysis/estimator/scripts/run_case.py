#!/usr/bin/env sage -python
"""Run one LWE instance of the concrete-parameters appendix through the Lattice Estimator (rerun of 2026-11-10).

usage: sage -python run_case.py <estimator checkout> <cases.json> <case id> <out dir>
Main call: LWE.estimate (full API, not .rough), RC.MATZOV, GSA, jobs=1,
deny_list=("arora-gb","bkw"). Arora-GB and coded-BKW are then tried one by one
with a wall-clock alarm, and a failure or timeout is recorded as such.
"""
import json, os, platform, signal, subprocess, sys, time, traceback
from fractions import Fraction

est, cases_path, case_id, out_dir = sys.argv[1:5]
extra_wall = int(os.environ.get("EXTRA_WALL", "900"))
sys.path.insert(0, est)
from sage.all import oo, log, sqrt, RR, version as sage_version
from estimator import LWE, ND
from estimator.reduction import RC
from estimator.simulator import GSA
from estimator.lwe_dual import dual, dual_hybrid  # noqa: F401
from estimator.lwe_bkw import coded_bkw
from estimator.gb import arora_gb
from estimator.lwe_guess import guess_composition

doc = json.load(open(cases_path))
case = next(c for c in doc["cases"] if c["id"] == case_id)

def secret(spec):
    if spec == "ternary":
        return ND.UniformMod(3)
    kind, p, m = spec.split(":")
    assert kind == "sparse"
    return ND.SparseTernary(int(p), int(m))

def error(spec):
    if spec == "dg3.2":
        return ND.DiscreteGaussian(3.2)
    e = doc["errors"][spec]
    var = Fraction(int(e["variance_num"]), int(e["variance_den"]))
    return ND.NoiseDistribution(n=None, mean=0, stddev=float(sqrt(RR(var.numerator) / RR(var.denominator))),
                                bounds=tuple(e["bounds"]), is_Gaussian_like=False, _density=e["density"])

m = oo if case["m"] == "oo" else int(case["m"])
params = LWE.Parameters(n=int(case["n"]), q=int(case["q"]), Xs=secret(case["Xs"]), Xe=error(case["Xe"]), m=m, tag=case_id)

def bits(r):
    rop = r.get("rop")
    return None if rop is None or rop == oo else float(log(rop, 2))

commit = subprocess.check_output(["git", "-C", est, "rev-parse", "HEAD"]).decode().strip()
dirty = subprocess.check_output(["git", "-C", est, "status", "--porcelain", "--untracked-files=no"]).decode().strip() != ""
out = {"case": case, "params_repr": repr(params), "params_normalized_repr": repr(params.normalize()),
       "estimator_commit": commit, "estimator_dirty": dirty, "sage_version": str(sage_version()),
       "host": platform.node(), "call": "LWE.estimate(params, red_cost_model=RC.MATZOV, red_shape_model=GSA, deny_list=('arora-gb','bkw'), jobs=1)",
       "attacks": {}}
t0 = time.time()
res = LWE.estimate(params, red_cost_model=RC.MATZOV, red_shape_model=GSA, deny_list=("arora-gb", "bkw"), jobs=1)
out["elapsed_main_s"] = time.time() - t0
for name in ("usvp", "bdd", "bdd_hybrid", "bdd_mitm_hybrid", "dual", "dual_hybrid"):
    if name in res:
        out["attacks"][name] = {"log2_rop": bits(res[name]), "repr": repr(res[name])}
    else:
        out["attacks"][name] = {"log2_rop": None, "repr": "no result returned"}

class Timeout(Exception):
    pass

def alarm(signum, frame):
    raise Timeout()

signal.signal(signal.SIGALRM, alarm)
for name, f in (("arora-gb", guess_composition(arora_gb)), ("bkw", coded_bkw)):
    t1 = time.time()
    try:
        signal.alarm(extra_wall)
        r = f(params.normalize())
        signal.alarm(0)
        out["attacks"][name] = {"log2_rop": bits(r), "repr": repr(r), "elapsed_s": time.time() - t1}
    except Timeout:
        out["attacks"][name] = {"log2_rop": None, "repr": f"timeout after {extra_wall} s"}
    except Exception as exc:  # recorded, not hidden
        signal.alarm(0)
        out["attacks"][name] = {"log2_rop": None, "repr": "exception: " + repr(exc), "trace": traceback.format_exc()[-800:]}
finite = {k: v["log2_rop"] for k, v in out["attacks"].items() if v["log2_rop"] is not None}
out["min_attack"] = min(finite, key=finite.get)
out["min_log2_rop"] = finite[out["min_attack"]]
out["elapsed_total_s"] = time.time() - t0
os.makedirs(out_dir, exist_ok=True)
json.dump(out, open(os.path.join(out_dir, case_id + ".json"), "w"), indent=1, ensure_ascii=False)
print(case_id, out["min_attack"], "%.4f" % out["min_log2_rop"], "%.0fs" % out["elapsed_total_s"], flush=True)
