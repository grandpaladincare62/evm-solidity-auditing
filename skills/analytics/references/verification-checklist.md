# Growth — Pre-Release Verification Checklist

## 1. Configuration & Baseline Gates

- [ ] Every experiment defines a unique salt, positive variant weights summing exactly to 10,000 bps, and an instant kill-switch fallback.
- [ ] Exposure telemetry fires strictly at the diverging decision boundary and includes `(experiment_id, variant, unit_id, timestamp)`.
- [ ] Automated SRM checks (`p < 0.001`) and non-inferiority guardrails are wired into the experiment readout pipeline.

## 2. Runtime & Reliability Verification

- [ ] Bucketing simulation over 100,000 synthetic unit IDs passes SRM with observed split within +/- 0.5% of configured weights.
- [ ] Cross-experiment orthogonality check confirms zero correlation between two experiments using distinct salts.
- [ ] Injecting a 5% skewed synthetic count trips `srm_detected == True` and blocks automated rollout promotion.
