#!/usr/bin/env python3
"""Select and interval-certify W and setup-averaged NA signaling bounds.

Run locally; --refresh-w regenerates the unchanged W certificate. NA is evaluated
for all 17 original settings and both schemes for every integer k=1,...,32.
The uniform_fraction sensitivity is explicitly NON-default.
"""
import argparse
import sys
import functools
import json
import math
import time
from fractions import Fraction
from pathlib import Path
from certificate_io import load_json
import numpy as np
from scipy.optimize import brentq
from scipy.special import logsumexp
from mpmath import iv
import rigorous_w as w


@functools.lru_cache(None)
def signed_weights(k, h):
    """Exact law of sum of k independent coordinate marginals.

    Equivalent to C~Bin(k,h/n), S|C=sum of C fair signs. This does NOT
    assert independence of the n secret coordinates; that step uses NA.
    """
    v = {0: 1}
    for _ in range(k):
        z = {}
        for s, a in v.items():
            for step, weight in [(-1,h),(0,2*(w.N-h)),(1,h)]:
                z[s+step] = z.get(s+step, 0)+a*weight
        v = z
    den = (2*w.N)**k
    out = [(s,Fraction(a*(1 if s == 0 else 2),den))
           for s,a in sorted(v.items()) if s >= 0]
    assert sum(p for _,p in out) == 1
    assert sum(s*s*p for s,p in out) == Fraction(k*h,w.N)
    return out


def rounding_float(t, qp):
    """log exact triangular-lattice MGF and derivative (diagnostic only)."""
    t = np.asarray(t)
    a, b = t/2, t/(2*qp)
    # sinhc and coth cancellation at the very small denominator argument.
    def logsc(x):
        x2=x*x
        return np.where(abs(x)<.001, x2/6-x2*x2/180+x2**3/2835,
                        np.log(np.sinh(np.where(x == 0, 1, x))/np.where(x == 0, 1, x)))
    def dc(x):
        x2=x*x
        return np.where(abs(x)<.001, x/3-x*x2/45+2*x*x2*x2/945,
                        1/np.tanh(np.where(x == 0,1,x))-1/np.where(x == 0,1,x))
    return 2*(logsc(a)-logsc(b)), dc(a)-dc(b)/qp


def rounding_iv(t, qp):
    if w.lower(t) == 0 and w.upper(t) == 0:
        return w.I(0),w.I(0)
    a,b=t/2,t/(2*qp)
    return (2*(iv.log(w.sinh(a))-iv.log(qp)-iv.log(w.sinh(b))),
            w.cosh(a)/w.sinh(a)-w.cosh(b)/(qp*w.sinh(b)))


def na_float_fun(mode,k,rho,model='hoeffding'):
    h,qp=w.params(mode,k)
    alpha=w.Q/qp
    st=signed_weights(k,h)
    ss=np.array([s for s,_ in st])
    lw=np.array([math.log(float(p)) for _,p in st])
    def fun(t):
        lm,d,_=w.error_float(h,alpha*t*ss)
        lm0,d0,_=w.error_float(h,alpha*t)
        if mode == 'D':
            lr,dr=np.zeros_like(ss),np.zeros_like(ss)
            lr0,dr0=0.,0.
        elif model == 'hoeffding':
            lr,dr=t*t*ss*ss/8,t*ss*ss/4
            lr0,dr0=t*t/8,t/4
        else:
            lr,dr=rounding_float(t*ss,qp)
            dr=dr*ss
            lr0,dr0=rounding_float(t,qp)
        terms=lw+lm+lr
        ls=logsumexp(terms)
        deriv=float(np.dot(np.exp(terms-ls),alpha*ss*d+dr))
        return (math.log(2)-(rho+1)*t+(k*h+1)*lm0+lr0+w.N*ls,
                -(rho+1)+(k*h+1)*alpha*d0+dr0+w.N*deriv)
    return fun


def na_iv_fun(mode,k,rho,model='hoeffding'):
    h,qp=w.params(mode,k)
    alpha=w.I(w.Q)/qp
    def fun(t):
        lm0,d0=w.error_iv(h,alpha*t)
        total,deriv=w.I(0),w.I(0)
        for s,p in signed_weights(k,h):
            lm,d=w.error_iv(h,alpha*t*s)
            lr,dr=w.I(0),w.I(0)
            if mode == 'MS':
                if model == 'hoeffding':
                    lr,dr=t*t*s*s/8,t*s*s/4
                else:
                    lr,dr=rounding_iv(t*s,qp)
                    dr*=s
            val=w.I(p)*iv.exp(lm+lr)
            total+=val
            deriv+=val*(alpha*s*d+dr)
        lr0,dr0=w.I(0),w.I(0)
        if mode == 'MS':
            if model == 'hoeffding': lr0,dr0=t*t/8,t/4
            else: lr0,dr0=rounding_iv(t,qp)
        return (iv.log(2)-(rho+1)*t+(k*h+1)*lm0+lr0+w.N*iv.log(total),
                -(rho+1)+(k*h+1)*alpha*d0+dr0+w.N*deriv/total)
    return fun


@functools.lru_cache(None)
def na_float(mode,k,rho,model='hoeffding'):
    fun=na_float_fun(mode,k,rho,model)
    hi=.1
    while fun(hi)[1]<0: hi*=2
    t=brentq(lambda t: fun(t)[1],1e-8,hi,xtol=1e-14)
    return float(fun(t)[0]),t


@functools.lru_cache(None)
def na_cert(mode,k,rho,model='hoeffding'):
    _,t=na_float(mode,k,rho,model)
    val,wit=w.convex_certificate(na_iv_fun(mode,k,rho,model),t)
    return iv.exp(val),wit


def select_na(mode,k,M,T,model='hoeffding',verbose=True):
    h,qp=w.params(mode,k)
    candidates=[]
    for ell in range(1,13):
        lo,hi=0,1024
        while lo<hi:
            mid=(lo+hi)//2
            if na_float(mode,k,mid,model)[0]+math.log(T*ell)<=-41*math.log(2): hi=mid
            else: lo=mid+1
        rho=lo
        coef,wit=na_cert(mode,k,rho,model)
        target=T*ell*coef
        prev,pwit=na_cert(mode,k,rho-1,model)
        assert w.upper(target)<=w.mp.mpf(2)**-41
        assert w.lower(T*ell*prev)>w.mp.mpf(2)**-41
        crossrat=(M-T)*((2*rho+1)*w.pzero(qp))**ell
        cross=w.I(crossrat)
        c={'rho':rho,'ell':ell,'factors':ell*(rho+1),
           'kept':crossrat<=Fraction(1,2**41),'target':w.record(target),
           'cross':w.record(cross),'total':w.record(target+cross),
           'cross_exact':str(crossrat),'witness':wit,
           'predecessor_exclusion':{'target_bound_infimum':w.record(T*ell*prev),'witness':pwit}}
        for name,val in [('target',target),('cross',cross),('total',target+cross)]:
            c[f'log2_{name}_upper']=w.log2upper(val)
        candidates.append(c)
    best=min((c for c in candidates if c['kept']),key=lambda c:(c['factors'],c['ell'],c['rho']))
    # Monotonic minimum radius in ell excludes every ell>12, up to n.
    beyond=13*(candidates[0]['rho']+1)
    assert beyond>best['factors']
    row={'mode':mode,'k':k,'n':w.N,'h':h,'q':w.Q,'qprime':qp,'M':M,'T':T,
         'kappa':T,'p0_exact':str(w.pzero(qp)),'selected':best,
         'all_ell_candidates':candidates,'ell_above_12_objective_lower_bound':beyond}
    row['comparison_and_impact']=w.impact(row)
    if verbose: print(f'NA/{model} {mode} k={k} M={M} T={T}: ({best["rho"]},{best["ell"]}) target {best["log2_target_upper"]}',flush=True)
    return row


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--refresh-w',action='store_true')
    p.add_argument('--quick',action='store_true')
    args=p.parse_args()
    if args.refresh_w:
        import subprocess
        subprocess.run([sys.executable,str(Path(__file__).with_name('rigorous_w.py')),'--output','rigorous_w_results.json'],check=True)
    start=time.time()
    old=(load_json('rigorous_w_results.json') if args.refresh_w else load_json('rigorous_results.json')['W'])
    jobs=[(r['mode'],r['k'],r['M'],r['T']) for r in old['rows']]
    if args.quick: jobs=jobs[:1]
    na=[select_na(*j) for j in jobs]
    sens=[select_na(*j,model='uniform_fraction') for j in jobs if j[0]=='MS']
    # All integer k, not only power-of-two parameter-table values.
    allk=[] if args.quick else [select_na(mode,k,65536,50,verbose=False) for mode in ['D','MS'] for k in range(1,33)]
    chosen=[]
    for a,b in zip(old['rows'],na):
        winner=min([('W',a),('NA',b)],key=lambda z:(z[1]['selected']['factors'],z[0]!='NA'))
        row=dict(winner[1]);row['variant']=winner[0];chosen.append(row)
    out={'method':'W preserved; NA exact finite-law setup average via negative association',
         'default_policy':'best objective among W and NA (NA on ties); no uniform_fraction adoption',
         'budget_each_exact':old['budget_each_exact'],'interval_decimal_precision':iv.dps,
         'bound_scope':old['bound_scope'],'versions':old['versions'],
         'error_counts_each_signed':old['error_counts_each_signed'],
         'W':old,'NA':{'rows':na,'all_integer_k_rows':allk,
            'formula':'2 exp(-t(rho+1)) m(alpha*t)^(kh+1) exp(delta*t^2/8) (E m(alpha*t*S)exp(delta*t^2*S^2/8))^n',
            'minimality_scope':'NA expression; every ell=1..12 and predecessor certified; ell>12 excluded by objective'},
         'uniform_fraction_sensitivity':{'default':False,'rows':sens,
            'assumption':'counterfactual independent triangular lattice rounding errors, independent of E and s; uniform marginal fractions alone do not justify this product MGF',
            'rounding_mgf':'(sinh(t/2)/(qprime*sinh(t/(2*qprime))))^2'},
         'rows':chosen,'elapsed_seconds':time.time()-start}
    Path('rigorous_results.json').write_text(json.dumps(out,indent=2)+'\n')
    print('Wrote rigorous_results.json; elapsed',time.time()-start)

if __name__=='__main__': main()
