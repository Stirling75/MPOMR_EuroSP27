#!/usr/bin/env python3
"""Symbolic ciphertext-product depth from the inspected Lattigo v6.1.1 schedule.
No artifact is executed or modified. Q-level use is separately recorded.
"""
import functools
import hashlib
import subprocess
import json
from pathlib import Path
from certificate_io import load_json


def optimal_split(logd):
    l=logd>>1
    a=(1<<l)+(1<<(logd-l))+logd-l-3
    b=(1<<(l+1))+(1<<(logd-l-1))+logd-l-4
    return l+(a>b)


@functools.lru_cache(None)
def power_depth(n):
    if n == 1: return 0
    if n&(n-1)==0: a=b=n//2
    else:
        k=(n-1).bit_length()-1
        a,b=(1<<k)-1,n+1-(1<<k)
    return max(power_depth(a),power_depth(b))+1


def ps_leaves(d, maxdeg, lead, split):
    """Port of common/polynomial.recursePS's degree/Lead bookkeeping."""
    if d < 1<<split:
        if lead and split>1 and maxdeg>(1<<maxdeg.bit_length())-(1<<(split-1)):
            return ps_leaves(d,maxdeg,lead,optimal_split(d.bit_length()))
        return [(d, max([power_depth(i) for i in range(1,d+1)],default=0))]
    nxt=1<<split
    while nxt<(d>>1)+1: nxt<<=1
    rmax=nxt-1 if maxdeg==d else maxdeg-(d-nxt+1)
    return ps_leaves(d-nxt,maxdeg,lead,split)+ps_leaves(nxt-1,rmax,False,split)


def ps_depth(d):
    # Port of EvaluatePatersonStockmeyerPolynomialVector / EvaluateGianStep.
    steps=list(reversed(ps_leaves(d,d,True,optimal_split(d.bit_length()))))
    while len(steps)>1:
        actions=[0]*len(steps)
        i=0
        while i<len(steps):
            if i==len(steps)-1: actions[i]=2
            elif steps[i][0]==steps[i+1][0]: actions[i]=1; i+=1
            i+=1
        for i,a in enumerate(actions):
            if a==2: steps[i]=(steps[i-1][0],steps[i][1])
            elif a==1:
                degree=1<<steps[i][0].bit_length()
                steps[i+1]=(2*degree-1,max(steps[i][1],max(steps[i+1][1],power_depth(degree))+1))
                steps[i]=None
        steps=[s for s in steps if s is not None]
    return steps[0][1]


def balanced_depth(ds):
    while len(ds)>1:
        ds=[max(ds[i],ds[i+1])+1 for i in range(0,len(ds)-1,2)]+(ds[-1:] if len(ds)%2 else [])
    return ds[0]


def depth(rho,ell,segments=8):
    b,r=divmod(rho+1,segments)
    assert b>=1
    degrees=[b+(i<r) for i in range(segments)]
    depths=[1+ps_depth(d) for d in degrees] # first square X^2
    range_product=balanced_depth(depths)
    # p-1=3*2^18: 19 successive squares and one final product.
    indicator=range_product+20
    total=balanced_depth([indicator]*ell)
    return {'rho':rho,'ell':ell,'segments':segments,'segment_degrees':degrees,
            'segment_PS_product_depths':[ps_depth(d) for d in degrees],
            'range_product_depth':range_product,'Fermat_depth':20,
            'ell_product_depth':(ell-1).bit_length(),'ciphertext_product_depth':total,
            'polynomial_runtime_level_gate':max((d-1).bit_length() for d in degrees),
            'Q_levels_consumed_by_multiplications':0}


def main():
    import rigorous_w as w
    data=load_json('rigorous_results.json')
    rows=[]
    for a,b in zip(data['W']['rows'],data['NA']['rows']):
        mode,k=a['mode'],a['k']
        nq={1:21,2:21,4:22,8:23,16:23,32:24}[k]
        r={'k':k,'mode':mode,'M':a['M'],'T':a['T'],'logQ':nq*60,'logP':1680-nq*60,
           'input_LevelQ':nq-1,'compression_LevelQ':2,
           'explicit_precompression_level_drop':nq-3,
           'old_Gaussian':depth(*w.GAUSS[mode][k]),
           'W':depth(a['selected']['rho'],a['selected']['ell']),
           'NA':depth(b['selected']['rho'],b['selected']['ell']),
           'chain_status':'OK for level availability; noise adequacy and need for +1 Q limb not decidable by this inspection'}
        for label in ['old_Gaussian','W','NA']:
            assert r[label]['polynomial_runtime_level_gate']<=nq-1
        rows.append(r)
    artifact=Path(__file__).resolve().parents[2]
    lattigo=Path(subprocess.check_output(['go','env','GOMODCACHE'],cwd=artifact,text=True).strip())/'github.com/tuneinsight/lattigo/v6@v6.1.1'
    sources=[artifact/x for x in ['go.mod','sophomr/range.go','groupomr/range_polynomial.go',
        'groupomr/params.go','groupomr/signaling.go','groupomr/signaling_modswitch.go',
        'groupomr/api.go','groupomr/detection_cyclic.go','groupomr/detection_mask.go',
        'groupomr/compression.go','groupomr/level_reduction.go','groupomr/bfv_capacity.go']]
    sources += [lattigo/x for x in ['schemes/bgv/evaluator.go',
        'circuits/bgv/polynomial/polynomial_evaluator.go',
        'circuits/bgv/polynomial/polynomial_evaluator_sim.go',
        'circuits/common/polynomial/polynomial.go',
        'circuits/common/polynomial/polynomial_evaluator.go',
        'circuits/common/polynomial/power_basis.go','utils/bignum/polynomial.go']]
    out={'inspected_source_sha256':{(str(p.relative_to(artifact)) if p.is_relative_to(artifact) else 'lattigo/'+str(p.relative_to(lattigo))):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
         'convention':'ciphertext-ciphertext product depth; plaintext multiplications, additions, rotations, keyswitch and trace add no such depth',
         'formula':'1 + balanced segment PS depth + 20 + ceil(log2(ell)); use recurrence for unequal/non-power-of-two segments',
         'Q_level_rule':'scale-invariant BFV: products and Rescale consume zero Q levels; explicit switch to CompressionLevelQ=2',
         'rows':rows}
    data['BFV_depth_and_chain']=out
    Path('rigorous_results.json').write_text(json.dumps(data,indent=2)+'\n')
    Path('rigorous_depth_results.json').write_text(json.dumps(out,indent=2)+'\n')
    for r in rows[:11]:
        print(r['mode'],r['k'],*[r[x]['ciphertext_product_depth'] for x in ['old_Gaussian','W','NA']])

if __name__=='__main__': main()
