"""Experimental class-balanced, capture-aware Random-Forest-style algorithm.

No novelty or generalization guarantee. Distinct original row IDs guard
capture-support checks against duplicate counts introduced by bootstrapping.
"""
from collections import defaultdict
import numpy as np
from research.capture_forest import CaptureForest, Node, gain, gini


def _terms(y,groups,mask,row_ids,min_class=3,min_branch=3):
    """Return pooled gain and eligible capture-specific directional margins."""
    pooled=gain(y,mask);unique_groups=np.unique(groups);local_gains=[];margins=[]
    global_pos=np.mean(mask[y==1]) if np.any(y==1) else 0.
    global_neg=np.mean(mask[y==0]) if np.any(y==0) else 0.
    direction=np.sign(global_pos-global_neg)
    for group in unique_groups:
        at=groups==group
        if (len(np.unique(row_ids[at & (y==0)])) < min_class or
            len(np.unique(row_ids[at & (y==1)])) < min_class or
            len(np.unique(row_ids[at & mask])) < min_branch or
            len(np.unique(row_ids[at & ~mask])) < min_branch):
            continue
        gy=y[at];gm=mask[at]
        local_gains.append(gain(gy,gm))
        margins.append(direction*(np.mean(gm[gy==1])-np.mean(gm[gy==0])))
    return pooled, local_gains, margins, len(unique_groups)


def robust_score(y,groups,mask,row_ids,*,margin_weight=.1,variance_penalty=.25,support_penalty=.02,min_class=3,min_branch=3):
    pooled,gains,margins,total=_terms(y,groups,mask,row_ids,min_class,min_branch)
    if len(gains)<2:return pooled,len(gains)
    # Reward separation only when it points in the same direction across all
    # supported captures. Disagreement can never become a positive reward.
    margin=max(0.,min(margins))
    score=pooled+margin_weight*margin-variance_penalty*np.std(gains)-support_penalty*(1-len(gains)/total)
    return float(score),len(gains)


def balanced_bootstrap(groups,y,rng,n):
    """Sample equally across classes and, within each class, capture groups."""
    buckets=defaultdict(list)
    for i,(g,label) in enumerate(zip(groups,y)):buckets[(str(g),int(label))].append(i)
    result=[]
    for label in (0,1):
        keys=sorted(k for k in buckets if k[1]==label)
        if not keys:raise ValueError('Both binary classes are required')
        count=n//2 if label==0 else n-n//2
        sizes=[count//len(keys)+(i<count%len(keys)) for i in range(len(keys))]
        for key,size in zip(keys,sizes):result.extend(rng.choice(buckets[key],size=size,replace=True))
    result=np.asarray(result,dtype=int);rng.shuffle(result)
    return result


class RobustCaptureForest(CaptureForest):
    def __init__(self, trees=12,max_depth=5,min_leaf=20,thresholds=7,seed=42,
                 margin_weight=.1,variance_penalty=.25,support_penalty=.02,min_class=3):
        super().__init__(trees=trees,max_depth=max_depth,min_leaf=min_leaf,thresholds=thresholds,
                         seed=seed,variance_penalty=variance_penalty,support_penalty=support_penalty,min_class=min_class)
        self.margin_weight=margin_weight

    def fit(self,x,y,groups):
        x=np.asarray(x,dtype=float); y=np.asarray(y,dtype=int);groups=np.asarray(groups)
        if x.ndim!=2 or not len(y) or len(x)!=len(y) or len(y)!=len(groups):raise ValueError('Expected aligned nonempty data')
        if not np.isfinite(x).all() or set(np.unique(y))!={0,1}:raise ValueError('Expected finite features and both binary classes')
        if self.trees<1 or self.thresholds<1 or self.min_leaf<1:raise ValueError('Invalid forest parameters')
        self.classes_=np.array([0,1]);self.n_features_in_=x.shape[1];self.roots_=[]
        self.split_count_=0;self.supported_split_count_=0
        rng=np.random.default_rng(self.seed)
        for _ in range(self.trees):
            indices=balanced_bootstrap(groups,y,rng,len(y))
            self.roots_.append(self._grow_robust(x[indices],y[indices],groups[indices],indices,0,rng))
        return self

    def _grow_robust(self,x,y,groups,ids,depth,rng):
        node=Node(float(y.mean()))
        if depth>=self.max_depth or len(y)<2*self.min_leaf or gini(y)==0:return node
        features=rng.choice(x.shape[1],size=max(1,int(np.sqrt(x.shape[1]))),replace=False)
        best_score=0.;best=None
        for feature in features:
            values=x[:,feature]
            for cut in np.unique(np.quantile(values,np.linspace(0,1,self.thresholds+2)[1:-1])):
                mask=values<=cut
                if mask.sum()<self.min_leaf or (~mask).sum()<self.min_leaf:continue
                score,support=robust_score(y,groups,mask,ids,margin_weight=self.margin_weight,
                    variance_penalty=self.variance_penalty,support_penalty=self.support_penalty,min_class=self.min_class)
                if score>best_score+1e-12:best_score=score;best=(int(feature),float(cut),mask,support)
        if best is None:return node
        feature,cut,mask,support=best;self.split_count_+=1
        if support>=2:self.supported_split_count_+=1
        node.feature=feature;node.threshold=cut
        node.left=self._grow_robust(x[mask],y[mask],groups[mask],ids[mask],depth+1,rng)
        node.right=self._grow_robust(x[~mask],y[~mask],groups[~mask],ids[~mask],depth+1,rng)
        return node
