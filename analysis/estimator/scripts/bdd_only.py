import json, sys, time
sys.path.insert(0, sys.argv[1])
from sage.all import oo, log
from estimator import LWE, ND
from estimator.reduction import RC
from estimator.simulator import GSA
c = next(x for x in json.load(open("cases.json"))["cases"] if x["id"] == "bfv-qp")
p = LWE.Parameters(n=int(c["n"]), q=int(c["q"]), Xs=ND.UniformMod(3), Xe=ND.DiscreteGaussian(3.2), m=oo, tag="bfv-qp")
t = time.time()
r = LWE.primal_bdd(p, red_cost_model=RC.MATZOV, red_shape_model=GSA)
print("primal_bdd alone", float(log(r["rop"], 2)), repr(r), round(time.time() - t, 1), flush=True)
t = time.time()
res = LWE.estimate(p, red_cost_model=RC.MATZOV, red_shape_model=GSA, deny_list=("arora-gb", "bkw", "bdd_hybrid", "bdd_mitm_hybrid"), jobs=1)
print({k: float(log(v["rop"], 2)) for k, v in res.items()}, round(time.time() - t, 1), flush=True)
