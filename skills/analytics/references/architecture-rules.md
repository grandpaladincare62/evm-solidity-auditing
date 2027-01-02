# Growth — Detailed Architecture Guide (Python / Deterministic Experimentation & SRM Guardrails)

## 1. Deterministic Sticky Bucketing & Orthogonal Experiment Salts

- Assign experiment variants via deterministic cryptographic hashing (`SHA-256(experiment_id + ':' + salt + ':' + unit_id) % 10_000`) so repeat evaluations stay sticky without database round-trips.
- Use a unique per-experiment hash salt (or mutually exclusive layer namespace) so independent experiments never correlate unit assignments across the same cohort.
- Emit exposure events exclusively at the exact point a user reaches the diverging code path — never at page boot or prefetch — to avoid severe dilution bias.
- Freeze variant traffic weights once an experiment starts; if ramp-up is required, stratify analysis by time period or reset the salt for a clean phase boundary.
- Enforce unit-of-randomization consistency (account/org ID for B2B pricing/billing changes, authenticated user ID for workspace UX) to prevent cross-seat contamination.

## 2. Sample Ratio Mismatch (SRM) Detection & Automated Guardrail Halts

- Run a Pearson chi-square goodness-of-fit SRM check on observed vs. expected variant counts continuously; flag any experiment with `chi2 >= 10.8276` (`p < 0.001` for 1 df) as invalid prior to evaluating lift.
- Pair every primary conversion metric with hard non-inferiority guardrails (API error rate, p99 latency, refund/cancel rate) that trigger automated rollback on degradation.
- Pre-register minimum detectable effect (MDE), sample-size horizon, and sequential testing alpha spending rather than peeking daily and stopping on the first nominal `p < 0.05`.
- Deduplicate multiple exposures per randomization unit in warehouse SQL (`MIN(exposed_at)` per `(experiment_id, unit_id)`) and drop units exposed to >1 variant into a dedicated contamination alert.
- Retain an immutable holdout/kill-switch flag outside the experiment allocator so operators can revert any variant in < 5 seconds without redeploying.
