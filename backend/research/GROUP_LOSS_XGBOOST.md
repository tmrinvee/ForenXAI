# Experimental group-loss XGBoost detector

## What changed

The application's deployed classifier is an existing multiclass XGBoost model. This research prototype changes the **objective used to train binary XGBoost trees**. It is not a 16-class model or a replacement for the application classifier. `group_loss_xgboost.py` forms groups from training capture ID and binary class. During every boosting round, it computes each group's average logistic loss and uses a softmax of those losses to reweight gradients and diagonal curvature supplied to XGBoost. Harder training groups receive greater weight. With `beta=0`, group weights are equal; ordinary XGBoost averages individual-row losses instead. The custom group objective changes the training algorithm, not just an inference threshold.

The standard group distributionally robust idea and softmax loss reweighting are established; this is an adaptation for the present data, **not a proven novel algorithm**. See [Sagawa et al., group DRO](https://arxiv.org/abs/1911.08731) and [XGBoost custom objectives](https://xgboost.readthedocs.io/en/release_3.3.0/tutorials/advanced_custom_obj.html). No author-implementation group-DRO benchmark has been performed.

## Mathematical definition and limits

Let `L_g` be mean logistic loss on training group g and let G be the number of represented groups. For beta > 0, the scalar objective is

    R_beta = (1/beta) * log[(1/G) * sum_g exp(beta * L_g)].

At beta=0, use the limit: the equally weighted mean of group losses. Since the mean of the exponentials lies between the largest exponential divided by G and the largest exponential,

    max_g L_g - log(G)/beta <= R_beta <= max_g L_g.

This deterministic inequality describes the training group losses only. It does not prove an unseen-group loss bound or better recall. Differentiation gives group weight `q_g = exp(beta L_g) / sum_h exp(beta L_h)`; each training example's gradient is proportional to `q_g/n_g * (sigmoid(margin)-label)`. The implementation multiplies the loss and derivatives by the number of rows to align their scale with a sum-of-losses convention.

The supplied curvature is the **exact diagonal** of the objective's Hessian with respect to the row margins. The full Hessian has cross-row terms, which XGBoost does not receive; this is a diagonal approximation to a non-additive objective, not exact Newton optimization or an established majorizing upper bound. Tree fitting is approximate and does not prove convergence to a global optimum. Class/capture grouping, adaptive weighting, small groups and the case-control sample also mean the raw scores are not calibrated probabilities.

## Development experiment

`evaluate_group_loss_xgboost.py` compares ordinary XGBoost, equal capture/class weighting, and adaptive capture/class weighting using the same feature set, imputation, 40 rounds, tree depth and seed. It uses the existing 7,066-row CSE class-stratified subset. For each of five outer capture days, inner capture-held-out predictions select a threshold subject to a sample FPR cap of 5% in each inner capture; the outer day is then predicted without contributing labels to that threshold. This is still a **post-hoc development experiment**: the data, feature choices and method family were already inspected. Capture day and attack family are confounded, and a single seed and five capture days are insufficient to establish independent generalization.

| Model | Attack recall | Pooled FPR | Macro-F1 | Worst capture/class recall |
|---|---:|---:|---:|---:|
| Ordinary XGBoost | 42.42% | 5.20% | 0.6081 | 0% |
| Equal capture/class group weight | 39.79% | 3.32% | 0.5963 | 0% |
| Adaptive group loss, beta=2 | 38.66% | 1.08% | 0.5957 | 0% |

The adaptive objective had lower pooled observed FPR but also lower attack recall than both comparators. Every model missed all attack-labeled rows in the held-out Wednesday-21 capture. The ordinary model's Friday-16 outer FPR was 19.2%, so the inner 5% sample cap did not transfer there; it is not an FPR guarantee. Per-capture metrics, subtype counts, thresholds, hashes, and group weights are in `runs/group_loss_xgboost_development/results.json`. The differences also include separate threshold selection, so cannot be attributed to the objective alone. No statistical superiority is established.

## Using the research artifact

The run saves a model for each method, fitted on all development rows with a threshold selected using the five development out-of-fold score sets. These thresholds and artifacts are exploratory and are not independently tested. From `backend`, for a trusted compatible CSV with the 23 recorded feature columns, run:

    python -m research.predict_capture_forest research/runs/group_loss_xgboost_development/adaptive_capture_class.joblib INPUT.csv OUTPUT.csv

Only load trusted joblib files. Feature semantics, extraction and schema must match; the output is experimental binary scoring, not evidence of attack or a production decision. The desktop's multiclass XGBoost bundle was not replaced.

Reproduce the comparison using `python -m research.evaluate_group_loss_xgboost` from `backend`; the script requires its output directory to be absent or empty. The original TII and HIKARI checks were already examined, so a credible final test requires separately sourced and documented captures and a frozen evaluation protocol. Investigator benefit and packet-flow membership remain separate research questions.
