"""Bounded softmax-group objective: research prototype, not a novelty claim."""
import numpy as np
from scipy.special import expit, logsumexp


def bounded_group_objective(margins, labels, indices, beta=2., floor_mix=.25):
    """Loss, exact gradient, exact Hessian diagonal, group losses and weights.

    Mixes log-mean-exp risk with mean-group risk, giving every represented group
    at least floor_mix/G weight. The full Hessian has omitted cross-row terms.
    """
    z = np.asarray(margins, dtype=float); y = np.asarray(labels, dtype=float); g = np.asarray(indices)
    if (z.ndim != 1 or not len(z) or y.shape != z.shape or g.shape != z.shape
            or not np.isfinite(z).all() or not np.isin(y, (0, 1)).all()
            or g.dtype.kind not in 'iu' or np.any(g < 0)
            or not np.isfinite(beta) or beta < 0 or not 0 <= floor_mix <= 1):
        raise ValueError('Invalid inputs')
    count = np.bincount(g); G = len(count)
    if np.any(count == 0): raise ValueError('Group indices must be contiguous')
    losses = np.bincount(g, weights=np.logaddexp(0., z)-y*z)/count
    if beta == 0:
        q = np.full(G, 1/G); risk = float(np.mean(losses))
    else:
        maximum = np.max(losses)
        with np.errstate(over='ignore'):
            logits = beta*(losses-maximum)
        q = np.exp(logits-logsumexp(logits))
        risk = float(maximum+(logsumexp(logits)-np.log(G))/beta)
    w = (1-floor_mix)*q + floor_mix/G
    p = expit(z); n = len(z); row_count = count[g]
    grad = n*w[g]/row_count*(p-y)
    hess = n*(w[g]/row_count*p*(1-p) + (1-floor_mix)*beta*q[g]*(1-q[g])/row_count**2*(p-y)**2)
    return n*((1-floor_mix)*risk+floor_mix*np.mean(losses)), grad, hess, losses, w
