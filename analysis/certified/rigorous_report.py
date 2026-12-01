#!/usr/bin/env python3
"""Render the certified selections and read-only BFV audit into Markdown/TeX."""
import json
import math
from pathlib import Path
from certificate_io import load_json
from fractions import Fraction
import rigorous_w as w

d=load_json('rigorous_results.json')
na=d['NA']['rows'];old=d['W']['rows'];rows=d['rows'];sens=d['uniform_fraction_sensitivity']['rows']
verification=json.loads(Path('rigorous_verification.json').read_text())
A='../..'
L='https://github.com/tuneinsight/lattigo/blob/v6.1.1'

def pair(s):return f'({s["rho"]},{s["ell"]})'
def tup(x):return f'({x[0]},{x[1]})'
def log(s,n):
    v=Fraction(str(s['log2_'+n+'_upper']))*1000
    z=-((-v.numerator)//v.denominator)
    return f'{z/1000:.3f}'
def table(headers,rs):
    return '\n'.join(['| '+' | '.join(headers)+' |','|'+'|'.join(['---']*len(headers))+'|']+['| '+' | '.join(map(str,r))+' |' for r in rs])+'\n'

t=[]
def add(s):t.append(s.strip()+'\n')
add(r'''# Certified signaling parameters: variants W and NA

**NA is valid for every integer $k=1,\ldots,32$ and improves every supplied $k\ge4$ row.** It removes the norm bad event and the worst case on its complement. W remains better for the supplied $k=1,2$ rows because its previous implementation already averaged exact conditional bounds, with a separate optimized tilt for every state. The default below is the lower-objective rigorous choice: W for $k\le2$, NA otherwise. Raw NA is reported separately everywhere; it is not claimed to dominate W at small $k$.

The statistical board signaling budget is $2^{-40}$, split into target and cross budgets of $2^{-41}$ each. The claim averages over honest setup and signals, under the specified finite-error, uniform fixed-weight and fair-sign samplers. It does not guarantee the tail for each realized public key. Computational cross-recipient slack and BFV evaluation failure remain additional terms.

All work products are in this directory. The artifact and installed dependencies were inspected read-only.

## All 17 selections and comparison

Main setting: $n=1024$, $q=786433$, $M=65536$, $T=\kappa=50$.
Use $h=90$, error profile 0.5, and MS $q'=2101249$ for every integer $k<32$; at $k=32$, use $h=100$, profile 0.75, and $q'=4206593$. Direct uses $q'=q$ with $h=90$ and profile 0.5 at every $k$; the $k=32$ Gaussian and old direct pairs were computed with $h=100$ and profile 0.75. Gaussian pairs are the supplied comparison baseline, not certificates under the new bound. Logs are rounded upward to three decimals.
''')
add(table(['Scheme','$k$','Gaussian','W','NA','Default','NA/W factors','NA/Gaussian factors'],[
    [a['mode'],a['k'],tup(w.GAUSS[a['mode']][a['k']]),pair(a['selected']),pair(b['selected']),pair(c['selected'])+' '+c['variant'],f'{b["selected"]["factors"]/a["selected"]["factors"]:.3f}',f'{b["comparison_and_impact"]["gaussian"]["factor_ratio"]:.3f}']
    for a,b,c in zip(old[:11],na[:11],rows[:11])]))
add(table(['Scheme','$k$','$M$','$T$',r'NA $(\rho,\ell)$',r'$\log_2$ target',r'$\log_2$ cross',r'$\log_2$ total'],[
    [r['mode'],r['k'],r['M'],r['T'],pair(r['selected']),log(r['selected'],'target'),log(r['selected'],'cross'),log(r['selected'],'total')] for r in na]))
add(table(['MS $k$','$M$','$T$','W','NA','Default'],[
    [a['k'],a['M'],a['T'],pair(a['selected']),pair(b['selected']),pair(c['selected'])+' '+c['variant']] for a,b,c in zip(old[11:],na[11:],rows[11:])]))
add('The JSON `NA.all_integer_k_rows` additionally contains both D and MS at **every integer k from 1 through 32** on the main board, including all 12 candidate check counts and predecessor certificates. Those extra rows are an evaluation of the bound family; the artifact only has the supplied power-of-two presets.')
add(table(['$k$','D NA','MS NA'],[[k,pair(d['NA']['all_integer_k_rows'][k-1]['selected']),pair(d['NA']['all_integer_k_rows'][32+k-1]['selected'])] for k in range(1,33)]))
add(r'''## Checked derivation

For fixed $s,r$ and any coefficient $j$,

$$E=r\sum_{p=1}^k e_p^{\rm pk}+e_2-e_1s,\qquad
\mathbb E[e^{tE_j}\mid s,r]=m(t)^{kh+1}\prod_u m(ts_u).$$

The convolution maps each nonzero position of $r$ to a different error coordinate within each party's error polynomial, so there are exactly $kh$ such independent samples, plus one from $e_2$. Each coordinate of $e_1$ appears exactly once, with weights given by a signed permutation of $s$. It is independent of the public-key errors and $e_2$. Conditioning on $s,r$ does not condition on the public-key errors. Thus the factorization holds for **every** $j$, even though coefficients and records reuse some samples.

The artifact matches this sampling structure: `sigShareContribution` samples the public-key errors; `genRawMPPSSigParams` samples a separate ephemeral $r$ and makes fresh `ReadNew()` calls for $e_1,e_2$.

For MS, $Z=\alpha E+\xi_1-\xi_0s$ is an integer lift of the posted residual. Conditional on all pre-rounding values, fresh rounding coins give centered errors of interval width one. Hoeffding plus the tower property yields, for either sign of $t$,

$$\mathbb E[e^{tZ_j}\mid s,r]\le m(\alpha t)^{kh+1}e^{\delta t^2/8}\prod_u f_t(s_u),\qquad
 f_t(x)=m(\alpha tx)e^{\delta t^2x^2/8}.$$

Here $(\alpha,\delta)=(1,0)$ for D and $(q/q',1)$ for MS. This step does not assume rounding errors are independent of $E$.

Conditioning on the support indicators $b_{p,u}$, the independent signs give

$$\mathbb E_\sigma\prod_u f_t(s_u)=\prod_u\phi_t(c_u),\quad
 c_u=\sum_p b_{p,u},\quad
 \phi_t(c)=2^{-c}\sum_{a=0}^c\binom ca f_t(2a-c).$$

Both factors of $f_t$ are even, nonnegative and convex, and their derivatives have matching signs. The product second derivative is nonnegative everywhere. For a fair-sign walk $X_c$, convexity gives
$\mathbb E[(f_t(X_c+1)+f_t(X_c-1))/2]\ge\mathbb E f_t(X_c)$.
Thus $\phi_t(c)$ is nonnegative and nondecreasing.

Uniform fixed-size support indicators are negatively associated; independent unions and nondecreasing functions of disjoint subfamilies preserve NA. Applying these facts to the party supports and then the coordinate sums proves that the $c_u$ are NA. Iterating the NA covariance inequality on the nonnegative increasing factors therefore gives an **upper** bound:

$$\mathbb E_s\prod_u f_t(s_u)\le\prod_u\mathbb E\phi_t(c_u)
=\big(\mathbb E_{C\sim\mathrm{Bin}(k,h/n)}\phi_t(C)\big)^n.$$

These properties are from [Joag-Dev and Proschan (1983), Negative Association of Random Variables with Applications](https://doi.org/10.1214/aos/1176346079). The appendix also explains a direct conditioning/coupling proof for the fixed-size indicator case. Negative correlation alone would not suffice.

Consequently, with one fixed $t$ before averaging,

$$C_{\rm NA}(\rho)=\inf_{t>0}2e^{-t(\rho+1)}m(\alpha t)^{kh+1}
 e^{\delta t^2/8}\big(\mathbb E_C\phi_t(C)\big)^n.$$

The infimum is taken **after** setup averaging. No interchange of infimum and expectation is used. Integral $Z_j$ makes $\rho+1$ the rejection threshold, and centering modulo $q$ cannot increase magnitude. The target board term is $T\ell C_{\rm NA}$; a union bound requires no independence across events.

Keep the previous exact-rational cross term unchanged:

$$P_{\rm cross}=(M-T)((2\rho+1)p_0)^\ell,\quad
p_0=\frac{\widehat q(2m_0+1)-qm_0(m_0+1)}{\widehat q^2},\quad
m_0=\lfloor\widehat q/q\rfloor.$$

The real-protocol bound also includes $(M-T)(k\epsilon_{1,\widehat q}+\epsilon_{2,\widehat q})$ and, for recovery, $\epsilon_{\rm eval}$.

## Certification and optimization

The exact finite-law MGF is $(c_0+2\sum_{x\ge1}c_x\cosh(xt))/2^{32}$, using the original integer counts. NA needs no subgaussian error constant. The one-coordinate signed-occupancy law is computed by exact rational convolution of probabilities $h/(2n),1-h/n,h/(2n)$; equivalently it is a binomial occupancy followed by fair signs. The independent verifier uses the latter construction.

Floating point only locates the tilt. At each stored rational tilt, all acceptance tests use 50-digit outward-rounded `mpmath.iv` arithmetic. Decimal serialization is directed using exact integer division. The positive finite sums have no omitted states or tail cutoff.

The log Chernoff objective is convex. The exponential quadratic is the MGF of an auxiliary Gaussian representing the Hoeffding envelope; mixing the scaled finite error plus this Gaussian over the coordinate marginal preserves the log-MGF interpretation. Verified derivative signs bracket the minimum; its tangent at the rational witness provides a certified lower enclosure. This excludes the preceding radius for every candidate. It says nothing about a lower bound on actual failure.

For each $\ell=1,\ldots,12$, choose the smallest certified radius satisfying the target budget, then test the cross budget exactly. Minimize $\ell(\rho+1)$. Larger radii cannot rescue a failed cross term. Every NA row also verifies that $13(\rho_{\ell=1}+1)$ already exceeds the selected objective, excluding all larger $\ell$ through $n$. W retains its original bound family and original 12-check search certificates.
''')
add(f'Independent replay passed **{verification["NA_and_sensitivity_candidates"]} NA/sensitivity candidates**, including all NA predecessor exclusions, and **204 W forward certificates**, at 65 digits without optimization. The sensitivity certificates concern its diagnostic expression, not the actual protocol. Selector time: {d["elapsed_seconds"]:.1f} s; replay time: {verification["elapsed_seconds"]:.1f} s.')
add(r'''## NON-default MS rounding sensitivity

For one rounding with fractional part uniform on $\{0,1/q',\ldots,(q'-1)/q'\}$, the exact unconditional rounding-error MGF is

$$R_{q'}(t)=\frac1{q'}+\frac2{q'^2}\sum_{j=1}^{q'-1}(q'-j)\cosh(tj/q')
=\left(\frac{\sinh(t/2)}{q'\sinh(t/(2q'))}\right)^2.$$

Use $R_{q'}(0)=1$. This is the difference of two independent discrete uniforms divided by $q'$, with variance $(q'^2-1)/(6q'^2)\simeq1/6$. For this diagnostic, replace $e^{t^2/8}$ by $R_{q'}(t)$ and $f_t(x)$ by $m(\alpha tx)R_{q'}(tx)$, leaving the same optimization and cross rule.

**Uniform marginal fractional parts alone do not justify multiplying these MGFs.** The substitution assumes independent rounding errors, also independent of $E,s$; actual CRS-induced fractions can be correlated and linked to the residual. The substituted noise also need not retain the protocol's integer-lift coupling. Accordingly these are counterfactual pairs produced by the requested MGF substitution at the same $\rho+1$ threshold, not a certificate for actual MSMPPS. They are not adopted.

“Gap closed” below is $(\rho_{\rm NA}-\rho_{\rm uniform})/(\rho_{\rm NA}-\rho_{\rm Gaussian})$. It quantifies the radius gap within this controlled MGF substitution, not a causal decomposition of actual failure probability.
''')
add(table(['MS $k$','$M$','$T$','NA Hoeffding','Uniform-fraction sensitivity','Gaussian main','Radius gap closed (main)'],[
    [r['k'],r['M'],r['T'],pair(next(x for x in na if (x['mode'],x['k'],x['M'],x['T'])==('MS',r['k'],r['M'],r['T']))['selected']),pair(r['selected']),tup(w.GAUSS['MS'][r['k']]) if r['M']==65536 and r['T']==50 else '—',
     f'{100*(next(x for x in na if x["mode"]=="MS" and x["k"]==r["k"])["selected"]["rho"]-r["selected"]["rho"])/(next(x for x in na if x["mode"]=="MS" and x["k"]==r["k"])["selected"]["rho"]-w.GAUSS["MS"][r["k"]][0]):.1f}%' if r['M']==65536 and r['T']==50 else '—'] for r in sens]))
add(r'''## Performance impact

For comparison with the earlier report, retain its **w1** smooth range-cost model:

$$R_{\rm range}\approx\frac{\ell_{\rm new}}{\ell_{\rm Gaussian}}
\frac{21+2\sqrt{\rho_{\rm new}+1}}{21+2\sqrt{\rho_{\rm Gaussian}+1}}.$$

The fixed 21 counts the initial square and the binary Fermat loop's 19 squares plus one product. The PS-only alternative omits that fixed cost. These are projections from the supplied `msmpps-w1` / `direct-mpps-w1` benchmark medians, **not benchmarks for the current segments=8 artifact**. Segmentation, PS discontinuities, parallelism, plaintext work, and noise-margin changes are outside this smooth model. No k=1 measured median was supplied.
''')
perf=[]
for a,b,c in zip(old[:11],na[:11],rows[:11]):
    if 'runtime' not in b['comparison_and_impact']:continue
    rt=b['comparison_and_impact']['runtime'];default=c['comparison_and_impact']['runtime']
    perf.append([b['mode'],b['k'],f'{rt["median_range_ns"]/1e9:.2f}',f'{a["comparison_and_impact"]["runtime"]["projected_range_seconds_same_board"]:.2f}',f'{rt["smooth_PS_plus_fixed_ratio"]:.3f}',f'{rt["projected_range_seconds_same_board"]:.2f}',f'{rt["PS_only_ratio"]:.3f}',f'{default["projected_range_seconds_same_board"]:.2f}'])
add(table(['Scheme','$k$','Gaussian measured s','W projected s','NA ratio','NA projected s','NA PS-only ratio','Default projected s'],perf))
add('Scaling rows retain relative ratios in JSON; the main-board medians do not establish absolute runtimes for smaller boards or a different T. NA saves about 28% of the W factor objective for MS k=8 and 22% for D k=32 because it removes an extra checked coefficient.')
add(r'''## BFV depth and chain audit (read-only)

**The code does not consume one Q limb per multiplication.** Setup passes `true` to `bgv.NewEvaluator`, enabling scale-invariant BFV. Lattigo's `MulRelinScaleInvariantNew` preserves the minimum operand level, `Rescale` is a no-op, and the polynomial simulator's `PolynomialDepth` returns zero in this mode. Thus detection and range consume **zero Q levels**, regardless of $(\rho,\ell)$; compression also preserves its input level. Immediately before compression, the artifact explicitly modulus-switches to `CompressionLevelQ=2` (three remaining Q primes).

There is a generic runtime polynomial guard in `common/polynomial.Evaluator.Evaluate`: it checks input level against `Polynomial.Depth() = ceil(log2(segment degree))`. This guard still executes in BFV mode, despite the zero level consumption. It is only 3–7 for these rows, below every available input level 20–23. The artifact has **no runtime function computing the full pipeline's required Q chain or proving its noise budget**. `MPOMRParamSet.Validate` checks structural parameters and the compression level; `consBFVResidCap` computes a residual capacity from a supplied modulus, not a depth-to-chain theorem.

For a separate, exact **ciphertext-ciphertext multiplication depth**, count the circuit as follows. Detection is affine in the encrypted secret (plaintext products, sums and rotations), and compression is a plaintext linear transform, masks and trace, so they add no ciphertext-product depth. Range first squares the input. Set $d_i=\lfloor(\rho+1)/g\rfloor+\mathbf1_{i<((\rho+1)\bmod g)}$, where $g$ is the segment count. Segment $i$ evaluates $\prod_{a\in I_i}(Y-a^2)$ by PS.

`rigorous_depth.py` reproduces the inspected `SplitDegree`, `OptimalSplit`, `recursePS`, and `EvaluateGianStep` depth schedule symbolically. For positive segment degree, its PS ciphertext-product depth relative to $Y$ is $D_{\rm PS}(1)=0$ and $D_{\rm PS}(d)=\lfloor\log_2d\rfloor+1$ for $d\ge2$ in this dense schedule. At powers of two, the leading constant is materialized as a ciphertext and multiplied by the highest power; it is not optimized to a plaintext multiply, hence the extra step relative to $\lceil\log_2d\rceil$.

For arbitrary segments, assign leaf depths $1+D_{\rm PS}(d_i)$, and follow `mulCtsBal`: each paired parent has depth $1+\max(a,b)$, with an odd last leaf carried forward. The Fermat loop for $786432=3\cdot2^{18}$ adds exactly **20** sequential ciphertext-product steps (19 squares and a final product). The $\ell$-fold balanced indicator product adds $\lceil\log_2\ell\rceil$.

For the requested **segments=8**, all segment leaves reach the root through three products, so

$$D_{\rm ct}=1+D_{\rm PS}\!\left(\left\lceil\frac{\rho+1}{8}\right\rceil\right)+3+20+\lceil\log_2\ell\rceil.$$

These depths are 30–34, already larger than the current chain's 20–23 level index even for the old Gaussian pairs. Comparing them directly would therefore falsely reject the existing artifact. The meaningful static answer is **chain OK for level availability; no extra limb required by the schedule**. Whether a new radius needs more BFV noise capacity, and whether moving exactly one 60-bit limb from P to Q suffices, cannot be certified from this code inspection. Changing P also changes key-switch decomposition/noise. Keeping logQP=1680 preserves the supplied total-modulus budget but does not itself prove evaluation correctness or security after a chain change.
''')
add(table(['$k$','Scheme','logQ/logP','Old Gaussian pair; ct depth','W pair; ct depth','NA pair; ct depth','Q levels used by mults (old/W/NA)','Chain check'],[
    [r['k'],r['mode'],f'{r["logQ"]}/{r["logP"]}',pair(r['old_Gaussian'])+f'; {r["old_Gaussian"]["ciphertext_product_depth"]}',pair(r['W'])+f'; {r["W"]["ciphertext_product_depth"]}',pair(r['NA'])+f'; {r["NA"]["ciphertext_product_depth"]}','0 / 0 / 0','OK levels; noise undetermined'] for r in d['BFV_depth_and_chain']['rows'][:11]]))
add(table(['$k$','Initial level','Explicit drop before compression','Final level','W max PS guard','NA max PS guard'],[
    [k,next(r['input_LevelQ'] for r in d['BFV_depth_and_chain']['rows'] if r['k']==k),next(r['explicit_precompression_level_drop'] for r in d['BFV_depth_and_chain']['rows'] if r['k']==k),2,
     max(r['W']['polynomial_runtime_level_gate'] for r in d['BFV_depth_and_chain']['rows'] if r['k']==k),max(r['NA']['polynomial_runtime_level_gate'] for r in d['BFV_depth_and_chain']['rows'] if r['k']==k)] for k in [1,2,4,8,16,32]]))
add('All six scaling selections have the same circuit depths as their corresponding main W/NA row; the T=25 radius changes do not cross a PS-depth boundary. Their exact audits are also recorded in JSON.')
add('Inspected source functions (all read-only):\n\n'+ '\n'.join([
    f'- [Range pipeline: `evalRangeSegments`, `mulCtsBal`, `applyFermatIndicator`]({A}/sophomr/range.go:87).',
    f'- [Balanced consecutive root partition: `buildBalVanishPolys`]({A}/groupomr/range_polynomial.go:25).',
    f'- [Presets, segments=8, Q/P chains and compression level]({A}/groupomr/params.go:135); [`Validate`]({A}/groupomr/params.go:290).',
    f'- [BFV evaluator setup]({A}/groupomr/signaling_modswitch.go:415); [fresh signaling errors]({A}/groupomr/signaling_modswitch.go:475).',
    f'- [Affine detection plaintext multiplication]({A}/groupomr/detection_cyclic.go:407); [compression linear transform]({A}/groupomr/compression.go:708).',
    f'- [Explicit pre-compression switch]({A}/groupomr/api.go:725); [`modSwitchToLevel`]({A}/groupomr/level_reduction.go:12).',
    f'- [BFV multiplication preserves levels]({L}/schemes/bgv/evaluator.go:960); [`Rescale` no-op]({L}/schemes/bgv/evaluator.go:1415).',
    f'- [BFV polynomial `PolynomialDepth`]({L}/circuits/bgv/polynomial/polynomial_evaluator_sim.go:27); [generic runtime level guard]({L}/circuits/common/polynomial/polynomial_evaluator.go:63).',
    f'- [PS decomposition]({L}/circuits/common/polynomial/polynomial.go:125); [PS recombination]({L}/circuits/common/polynomial/polynomial_evaluator.go:114); [power schedule]({L}/circuits/common/polynomial/power_basis.go:37).'
]))
add(r'''## Files and reproduction

The bundled `rigorous_results.json.gz` has explicit `W`, `NA`, `uniform_fraction_sensitivity`, and `BFV_depth_and_chain` sections. Top-level `rows` records the chosen default and its variant. The selector and independent verifiers read the compressed certificate directly; a regenerated uncompressed file takes precedence. The bundled depth/source hashes describe the source snapshot inspected when the certificate was produced; rerun the symbolic depth audit to refresh them.

See [README.md](README.md) for dependencies, runtime, and reproduction commands. The symbolic depth audit does not evaluate ciphertexts or establish noise adequacy.
''')
Path('rigorous_params.md').write_text('\n'.join(t))
# Compact TeX replacement table with all 17 settings.
tex=['\\begin{center}\\small','\\begin{tabular}{lrrrrlrrr}','\\toprule',r'Scheme & $k$ & $M$ & $T$ & $\rho$ & Variant & $\ell$ & $\log_2 P_{\rm target}$ & $\log_2 P_{\rm total}$\\',r'\midrule']
for r in rows:
    s=r['selected']
    tex.append(f'{r["mode"]} & {r["k"]} & {r["M"]} & {r["T"]} & {s["rho"]} & {r["variant"]} & {s["ell"]} & {log(s,"target")} & {log(s,"total")} '+r'\\')
tex+=['\\bottomrule','\\end{tabular}','\\end{center}']
Path('rigorous_table_rows.tex').write_text('\n'.join(tex)+'\n')
print('Wrote rigorous_params.md and rigorous_table_rows.tex')
