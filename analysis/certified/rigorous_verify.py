#!/usr/bin/env python3
"""Independent NA replay: fixed rational witnesses, no selector or optimizer.
Also invokes the retained independent W forward verifier.
"""
import functools
import json
import math
import subprocess
import sys
import time
from fractions import Fraction
from pathlib import Path
from certificate_io import load_json
from mpmath import iv
iv.dps=65
start=time.time()
data=load_json('rigorous_results.json')
counts={90:[2932314782,675664157,5662100],100:[2126207592,986798625,95874346,1706881]}

def rat(x):
    x=Fraction(x)
    return iv.mpf(x.numerator)/x.denominator

def sinh(x): return (iv.exp(x)-iv.exp(-x))/2

def mgf(h,x):
    v=iv.mpf(counts[h][0]); d=iv.mpf(0)
    for j,c in enumerate(counts[h][1:],1):
        v+=c*(iv.exp(j*x)+iv.exp(-j*x))
        d+=j*c*(iv.exp(j*x)-iv.exp(-j*x))
    return v/2**32,d/v

def rm(t,q):
    if t.a==0 and t.b==0:return iv.mpf(1),iv.mpf(0)
    a,b=t/2,t/(2*q)
    v=(sinh(a)/(q*sinh(b)))**2
    d=(iv.exp(a)+iv.exp(-a))/(2*sinh(a))-(iv.exp(b)+iv.exp(-b))/(2*q*sinh(b))
    return v,d

@functools.lru_cache(None)
def weights(k,h):
    # Independent construction: binomial C followed by exact fair-sign law.
    out={}
    p=Fraction(h,1024)
    for c in range(k+1):
        pc=math.comb(k,c)*p**c*(1-p)**(k-c)
        for a in range(c+1):
            s=abs(2*a-c)
            out[s]=out.get(s,0)+pc*Fraction(math.comb(c,a),2**c)
    assert sum(out.values())==1
    return sorted(out.items())

@functools.lru_cache(None)
def fun(mode,k,h,q,rho,model,tstr):
    t=rat(tstr); alpha=rat(Fraction(786433,q))
    base,bd=mgf(h,alpha*t)
    sm,sd=iv.mpf(0),iv.mpf(0)
    for s,p in weights(k,h):
        v,d=mgf(h,alpha*t*s);d*=alpha*s
        if mode=='MS':
            if model=='hoeffding': rv,rd=iv.exp(t*t*s*s/8),t*s*s/4
            else:rv,rd=rm(t*s,q);rd*=s
            v*=rv;d+=rd
        sm+=rat(p)*v;sd+=rat(p)*v*d
    rb,rd=iv.mpf(1),iv.mpf(0)
    if mode=='MS':
        if model=='hoeffding':rb,rd=iv.exp(t*t/8),t/4
        else:rb,rd=rm(t,q)
    return (iv.log(2)-(rho+1)*t+(k*h+1)*iv.log(base)+iv.log(rb)+1024*iv.log(sm),
            -(rho+1)+(k*h+1)*alpha*bd+rd+1024*sd/sm)

budget=rat(Fraction(1,2**41))
checked=0
for model,rows in [('hoeffding',data['NA']['rows']+data['NA']['all_integer_k_rows']),('uniform_fraction',data['uniform_fraction_sensitivity']['rows'])]:
    for row in rows:
        mode,k,h,q=row['mode'],row['k'],row['h'],row['qprime']
        T,M=row['T'],row['M']
        for c in row['all_ell_candidates']:
            rho,ell=c['rho'],c['ell']
            f,_=fun(mode,k,h,q,rho,model,c['witness']['t'])
            val=T*ell*iv.exp(f)
            assert val.b<=budget.a
            wit=c['predecessor_exclusion']['witness']
            a,b=map(Fraction,wit['bracket']);t=Fraction(wit['t'])
            assert a<t<b
            fa,da=fun(mode,k,h,q,rho-1,model,str(a))
            fb,db=fun(mode,k,h,q,rho-1,model,str(b))
            f,d=fun(mode,k,h,q,rho-1,model,str(t))
            assert da.b<0 and db.a>0
            lb=T*ell*iv.exp(f-abs(d)*rat(max(t-a,b-t)))
            assert lb.a>budget.b
            m=q//786433
            p0=Fraction(q*(2*m+1)-786433*m*(m+1),q*q)
            cross=(M-T)*((2*rho+1)*p0)**ell
            assert cross==Fraction(c['cross_exact'])
            assert c['kept']==(cross<=Fraction(1,2**41))
            for name,value in [('target',val),('cross',rat(cross)),('total',val+rat(cross))]:
                assert value.b<=rat(c[name]['hi']).a
                assert value.b<=iv.exp(rat(str(c[f'log2_{name}_upper']))*iv.log(2)).a
            checked+=1
        assert row['selected']==min((c for c in row['all_ell_candidates'] if c['kept']),key=lambda c:(c['factors'],c['ell'],c['rho']))
        assert row['ell_above_12_objective_lower_bound']==13*(row['all_ell_candidates'][0]['rho']+1)>row['selected']['factors']
# Verify default is an authorized rigorous variant, never the sensitivity.
for a,b,c in zip(data['W']['rows'],data['NA']['rows'],data['rows']):
    source=a if c['variant']=='W' else b
    assert c['selected']==source['selected']
    assert c['selected']['factors']==min(a['selected']['factors'],b['selected']['factors'])
subprocess.run([sys.executable,str(Path(__file__).with_name('rigorous_w_verify.py'))],check=True)
result={'NA_and_sensitivity_candidates':checked,'W_candidates':204,
        'NA_predecessor_minima_independently_certified':True,'interval_decimal_precision':iv.dps,
        'optimizer_used':False,'default_selection_pass':True,'elapsed_seconds':time.time()-start}
Path('rigorous_verification.json').write_text(json.dumps(result,indent=2)+'\n')
print(json.dumps(result,indent=2))
