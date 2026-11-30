"""Experimental forest with a capture-aware split criterion; no guarantees."""
from dataclasses import dataclass
import numpy as np


def gini(y):
    if len(y) == 0: return 0.0
    p = float(np.mean(y))
    return 2*p*(1-p)


def gain(y, mask):
    n=len(y)
    if n == 0 or not mask.any() or mask.all(): return 0.0
    return gini(y) - (mask.sum()/n)*gini(y[mask]) - ((~mask).sum()/n)*gini(y[~mask])


def split_score(y, groups, mask, *, variance_penalty=.5, support_penalty=.02, min_class=5, min_branch=5):
    """Use capture-specific gains only where both classes and branches have support."""
    pooled = gain(y,mask)
    local=[]
    unique=np.unique(groups)
    for group in unique:
        idx=(groups==group); gy=y[idx]; gm=mask[idx]
        if (np.sum(gy==0)>=min_class and np.sum(gy==1)>=min_class
            and gm.sum()>=min_branch and (~gm).sum()>=min_branch):
            local.append(gain(gy,gm))
    if len(local)<2:
        return pooled, len(local)
    return pooled - variance_penalty*float(np.std(local)) - support_penalty*(1-len(local)/len(unique)),len(local)


@dataclass
class Node:
    probability: float
    feature: int = -1
    threshold: float = 0.0
    left: object = None
    right: object = None


class CaptureForest:
    def __init__(self, trees=12, max_depth=5, min_leaf=20, thresholds=7, seed=42,
                 variance_penalty=.5, support_penalty=.02, min_class=5):
        self.trees=trees; self.max_depth=max_depth; self.min_leaf=min_leaf
        self.thresholds=thresholds; self.seed=seed; self.variance_penalty=variance_penalty
        self.support_penalty=support_penalty; self.min_class=min_class

    def fit(self, x, y, groups):
        x=np.asarray(x,dtype=float);y=np.asarray(y,dtype=int);groups=np.asarray(groups)
        if x.ndim != 2 or len(x)!=len(y) or len(y)!=len(groups) or len(y)==0:
            raise ValueError('Expected nonempty, aligned 2-D features, labels, and capture IDs')
        if self.trees < 1 or self.thresholds < 1 or self.min_leaf < 1:
            raise ValueError('trees, thresholds and min_leaf must be positive')
        if not np.isfinite(x).all() or set(np.unique(y)) != {0,1}:
            raise ValueError('Features must be finite and labels must include 0 and 1')
        self.classes_=np.array([0,1]); self.n_features_in_=x.shape[1]; self.roots_=[]
        rng=np.random.default_rng(self.seed)
        self.supported_split_count_=0; self.split_count_=0
        for _ in range(self.trees):
            sample=rng.integers(0,len(y),len(y))
            self.roots_.append(self._grow(x[sample],y[sample],groups[sample],0,rng))
        return self

    def _grow(self,x,y,groups,depth,rng):
        node=Node(float(np.mean(y)))
        if depth >= self.max_depth or len(y)<2*self.min_leaf or gini(y)==0: return node
        features=rng.choice(x.shape[1],size=max(1,int(np.sqrt(x.shape[1]))),replace=False)
        best_score=0.0; best=None
        for feature in features:
            values=x[:,feature]
            cuts=np.unique(np.quantile(values,np.linspace(0,1,self.thresholds+2)[1:-1]))
            for cut in cuts:
                mask=values<=cut
                if mask.sum()<self.min_leaf or (~mask).sum()<self.min_leaf: continue
                if self.variance_penalty == 0 and self.support_penalty == 0:
                    score=gain(y,mask); support=0
                else:
                    score,support=split_score(y,groups,mask,variance_penalty=self.variance_penalty,
                                              support_penalty=self.support_penalty,min_class=self.min_class)
                if score > best_score + 1e-12:
                    best_score=score;best=(int(feature),float(cut),mask,support)
        if best is None:return node
        feature,cut,mask,support=best
        self.split_count_+=1
        if support>=2:self.supported_split_count_+=1
        node.feature=feature;node.threshold=cut
        node.left=self._grow(x[mask],y[mask],groups[mask],depth+1,rng)
        node.right=self._grow(x[~mask],y[~mask],groups[~mask],depth+1,rng)
        return node

    def predict_proba(self,x):
        x=np.asarray(x,dtype=float)
        if x.ndim!=2 or x.shape[1]!=self.n_features_in_ or not np.isfinite(x).all():
            raise ValueError('Expected finite features with the training feature count')
        result=np.zeros(len(x),dtype=float)
        for root in self.roots_:
            stack=[(root,np.arange(len(x)))]
            while stack:
                node,idx=stack.pop()
                if len(idx)==0:continue
                if node.feature < 0:result[idx]+=node.probability
                else:
                    left=x[idx,node.feature]<=node.threshold
                    stack.extend([(node.left,idx[left]),(node.right,idx[~left])])
        result/=len(self.roots_)
        return np.column_stack([1-result,result])
