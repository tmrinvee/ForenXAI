"""Approximate published IRF classification criterion for a development baseline.

Not the authors' implementation: quantile thresholds, minimum leaf size, and
floating-point details follow our prototype; no reproduction claim is made.
Reference: https://doi.org/10.1609/aaai.v38i12.29283 equations 15-19.
"""
import numpy as np
from research.capture_forest import CaptureForest, Node, gain, gini


def changing_rate_penalty(y, groups, mask):
    ratios=[]
    for group in np.unique(groups):
        idx=groups==group;gy=y[idx];gm=mask[idx]
        # Paper's smoothed left-branch rates for class 1 and class 0.
        rate1=(np.sum(gm & (gy==1))+.5)/(np.sum(gy==1)+1.)
        rate0=(np.sum(gm & (gy==0))+.5)/(np.sum(gy==0)+1.)
        ratios.append(rate1/rate0)
    return max(ratios)/min(ratios)-1 if len(ratios)>1 else 0.


class IRFReference(CaptureForest):
    def __init__(self, trees=12, max_depth=5, min_leaf=20, thresholds=7, seed=42, penalty_weight=1.):
        super().__init__(trees=trees,max_depth=max_depth,min_leaf=min_leaf,thresholds=thresholds,seed=seed)
        self.penalty_weight=penalty_weight

    def fit(self,x,y,groups):
        x=np.asarray(x,dtype=float);y=np.asarray(y,dtype=int);groups=np.asarray(groups)
        if x.ndim!=2 or len(x)!=len(y) or len(y)!=len(groups) or not np.isfinite(x).all() or set(np.unique(y))!={0,1}:
            raise ValueError('Expected aligned finite features, binary labels and capture IDs')
        if self.trees<1 or self.thresholds<1 or self.min_leaf<1 or self.penalty_weight<0:
            raise ValueError('Invalid forest parameters')
        self.classes_=np.array([0,1]);self.n_features_in_=x.shape[1];self.roots_=[]
        self.split_count_=0;self.supported_split_count_=0
        rng=np.random.default_rng(self.seed)
        group_indices=[np.flatnonzero(groups==group) for group in np.unique(groups)]
        for _ in range(self.trees):
            # IRF bootstraps each training environment separately.
            sample=np.concatenate([rng.choice(ids,size=len(ids),replace=True) for ids in group_indices])
            self.roots_.append(self._grow(x[sample],y[sample],groups[sample],0,rng))
        return self

    def _grow(self,x,y,groups,depth,rng):
        node=Node(float(y.mean()))
        if depth>=self.max_depth or len(y)<2*self.min_leaf or gini(y)==0:return node
        best_score=0.;best=None
        # The paper examines all features; candidate thresholds remain quantiles here.
        for feature in range(x.shape[1]):
            values=x[:,feature]
            for cut in np.unique(np.quantile(values,np.linspace(0,1,self.thresholds+2)[1:-1])):
                mask=values<=cut
                if mask.sum()<self.min_leaf or (~mask).sum()<self.min_leaf:continue
                penalty=changing_rate_penalty(y,groups,mask)
                score=gain(y,mask)-self.penalty_weight*penalty
                if score>best_score+1e-12:best_score=score;best=(feature,float(cut),mask)
        if best is None:return node
        feature,cut,mask=best;self.split_count_+=1
        node.feature=feature;node.threshold=cut
        node.left=self._grow(x[mask],y[mask],groups[mask],depth+1,rng)
        node.right=self._grow(x[~mask],y[~mask],groups[~mask],depth+1,rng)
        return node
