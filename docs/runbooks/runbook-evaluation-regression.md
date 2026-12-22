# Evaluation regression in a promoted model

Applies to EvaluationRegression. A postdeployment evaluation of a promoted model failed its gate.

Open the run and compare failing metrics and samples with the previous run. Check whether the dataset version, the policy version or the model version changed.

Mitigate: promote the previous version again. It remains available as a candidate, and needs an evaluation run that is less than 72 hours old.

Verify: a new postdeployment run passes the gate.
