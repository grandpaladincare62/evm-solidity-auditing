---
name: analytics
description: "Production growth engineering patterns covering deterministic SHA-256 hash bucketing, Sample Ratio Mismatch (SRM) chi-square detectors, exposure deduplication, and guardrail metrics. Includes bundled read-only workspace baseline inspector (`node .agents/skills/analytics/scripts/check-analytics.mjs --json`)."
license: MIT
metadata:
  category: "Growth SEO & Marketing"
  version: "2.4.4"
---

# Growth

Production growth engineering patterns covering deterministic SHA-256 hash bucketing, Sample Ratio Mismatch (SRM) chi-square detectors, exposure deduplication, and guardrail metrics.

## Mandatory Step 1 — Run Workspace Baseline Inspector First

**CRITICAL PREREQUISITE:** Before generating, reviewing, or modifying any code with this skill, you MUST execute the bundled read-only diagnostic script (`scripts/check-analytics.mjs --json`) via your Shell/Bash tool to load the live workspace AST, compiler, and dependency baseline JSON:

```console
node .agents/skills/analytics/scripts/check-analytics.mjs --json
```

1. **Mandatory Baseline Scan (Do Not Skip)**: Run `node .agents/skills/analytics/scripts/check-analytics.mjs --json` from the workspace root first (or if installed globally/per-agent under `~/.agents/skills/analytics`, `~/.claude/skills/analytics`, `.cursor/skills/analytics/scripts/check-analytics.mjs`, or `.claude/skills/analytics/scripts/check-analytics.mjs`, execute `node "<skill-folder-path>/scripts/check-analytics.mjs" --json` relative to this `SKILL.md` file) and parse `detectedPackages`, `configsFound`, `gates`, and `recommendations` before proposing changes.
2. **Apply Architecture Rules**: Implement composable changes aligned with the JSON baseline report and the reference patterns below.
3. **Post-Edit Verification**: Run `node .agents/skills/analytics/scripts/check-analytics.mjs --strict` to verify all baseline gates pass before finalizing.

## When to Use

Apply this skill when working on tasks involving:

- Implementing deterministic sticky A/B test assignment and progressive feature-flag rollouts
- Detecting Sample Ratio Mismatch (SRM) and telemetry bias before trusting experiment lift readouts
- Designing activation/retention funnel instrumentation with pre-registered guardrail metrics (latency, error rate, churn)
- Isolating concurrent growth experiments via orthogonal per-experiment hash salts and exposure deduplication

## Architecture & Implementation Rules

### 1. Deterministic Sticky Bucketing & Orthogonal Experiment Salts
- Assign experiment variants via deterministic cryptographic hashing (`SHA-256(experiment_id + ':' + salt + ':' + unit_id) % 10_000`) so repeat evaluations stay sticky without database round-trips.
- Use a unique per-experiment hash salt (or mutually exclusive layer namespace) so independent experiments never correlate unit assignments across the same cohort.
- Emit exposure events exclusively at the exact point a user reaches the diverging code path — never at page boot or prefetch — to avoid severe dilution bias.

### 2. Sample Ratio Mismatch (SRM) Detection & Automated Guardrail Halts
- Run a Pearson chi-square goodness-of-fit SRM check on observed vs. expected variant counts continuously; flag any experiment with `chi2 >= 10.8276` (`p < 0.001` for 1 df) as invalid prior to evaluating lift.
- Pair every primary conversion metric with hard non-inferiority guardrails (API error rate, p99 latency, refund/cancel rate) that trigger automated rollback on degradation.
- Pre-register minimum detectable effect (MDE), sample-size horizon, and sequential testing alpha spending rather than peeking daily and stopping on the first nominal `p < 0.05`.

### 3. Reference Pattern (`src/experiments/assignment_guardrails.py`)

```python3
from __future__ import annotations

import hashlib
from dataclasses import dataclass

# Critical chi-square value at df=1, alpha=0.001 (standard SRM failure gate)
SRM_CHI2_CRITICAL_DF1_P001 = 10.8276
TOTAL_BUCKETS = 10_000


@dataclass(frozen=True)
class VariantWeight:
    name: str
    basis_points: int  # Out of 10_000 (e.g., 5_000 = 50.00%)


@dataclass(frozen=True)
class ExperimentSpec:
    experiment_id: str
    salt: str
    variants: tuple[VariantWeight, ...]
    kill_switch_variant: str | None = None

    def validate(self) -> None:
        if not self.experiment_id or not self.salt:
            raise ValueError("experiment_id and salt must be non-empty")
        if len(self.variants) < 2:
            raise ValueError("experiment must define at least 2 variants")
        total = sum(v.basis_points for v in self.variants)
        if total != TOTAL_BUCKETS or any(v.basis_points <= 0 for v in self.variants):
            raise ValueError(f"variant basis_points must be > 0 and sum to {TOTAL_BUCKETS}")
        names = [v.name for v in self.variants]
        if len(set(names)) != len(names):
            raise ValueError("variant names must be unique")


@dataclass(frozen=True)
class SrmDiagnostic:
    chi_square: float
    total_units: int
    srm_detected: bool
    observed_ratios: dict[str, float]


def assign_variant(spec: ExperimentSpec, unit_id: str) -> str:
    """Deterministically assign a randomization unit to a sticky experiment variant."""
    spec.validate()
    if spec.kill_switch_variant is not None:
        return spec.kill_switch_variant
    if not unit_id.strip():
        raise ValueError("unit_id must be non-empty")

    digest = hashlib.sha256(
        f"{spec.experiment_id}:{spec.salt}:{unit_id}".encode("utf-8")
    ).digest()
    bucket = int.from_bytes(digest[:8], "big") % TOTAL_BUCKETS

    cursor = 0
    for variant in spec.variants:
        cursor += variant.basis_points
        if bucket < cursor:
            return variant.name
    return spec.variants[-1].name


def evaluate_srm_two_arm(
    spec: ExperimentSpec,
    observed_counts: dict[str, int],
) -> SrmDiagnostic:
    """Evaluate Pearson chi-square Sample Ratio Mismatch for a two-arm experiment."""
    spec.validate()
    if len(spec.variants) != 2:
        raise ValueError("evaluate_srm_two_arm requires exactly 2 variants")

    total = sum(observed_counts.get(v.name, 0) for v in spec.variants)
    if total <= 0:
        raise ValueError("total observed units must be > 0")

    chi2 = 0.0
    ratios: dict[str, float] = {}
    for variant in spec.variants:
        obs = observed_counts.get(variant.name, 0)
        if obs < 0:
            raise ValueError(f"negative observed count for variant {variant.name!r}")
        expected = total * (variant.basis_points / TOTAL_BUCKETS)
        chi2 += ((obs - expected) ** 2) / expected
        ratios[variant.name] = round(obs / total, 6)

    return SrmDiagnostic(
        chi_square=round(chi2, 4),
        total_units=total,
        srm_detected=chi2 >= SRM_CHI2_CRITICAL_DF1_P001,
        observed_ratios=ratios,
    )
```

## Growth Workspace & Architecture Baseline Check (Baseline CLI)

When implementing, refactoring, or auditing Growth modules, run the bundled zero-dependency, read-only workspace inspector (`node:fs`/`node:path` only, no `npm install` required) first to inspect `pyproject.toml`, `requirements.txt`, target `*.py` files, and Growth architectural gates (`basisPointsAndUniqueVariantValidation`, `deterministicSha256Bucketing`, `srmChiSquareGuardrail`, `noNonDeterministicRandomBucketingHygiene`) in one pass instead of manual file-by-file probing:

```console
node .agents/skills/analytics/scripts/check-analytics.mjs --json
```

*(If this skill was loaded from `.cursor/skills/analytics`, `.claude/skills/analytics`, `.windsurf/skills/analytics`, or `skills/analytics`, replace `.agents/skills/analytics` with that skill directory path when running from the workspace root.)*

| Flag | Description |
| :--- | :--- |
| `--json` | Emit structured JSON workspace diagnostics with exit code `0` (`growthExperimentPyprojectReady`, `targetFilesFound`, `basisPointsAndUniqueVariantValidation`, `deterministicSha256Bucketing`, `srmChiSquareGuardrail`, `noNonDeterministicRandomBucketingHygiene`, `strictPassed`, `recommendations`) |
| `--strict` | Exit with code 1 if `growthExperimentPyprojectReady`, `targetFilesFound`, `basisPointsAndUniqueVariantValidation`, `deterministicSha256Bucketing`, `srmChiSquareGuardrail`, or `noNonDeterministicRandomBucketingHygiene` fail (supported alone or combined with `--json` / `--schema`) |
| `--schema` | Print resolved Growth manifest inventory, matched files per gate, and anti-pattern diagnostics |
| `--cwd <dir>` | Inspect a target workspace directory instead of the current working directory |

## Implementation Workflow

1. **Baseline Workspace Scan**: Run `node .agents/skills/analytics/scripts/check-analytics.mjs --json` from the workspace root first to capture active manifests, target file inventory, and baseline gate status in one read-only pass. Inspect experiment allocation configs, exposure event triggers, randomization unit keys, and guardrail alert thresholds before editing.
2. Implement composable changes following `references/architecture-rules.md`.
3. Add or update deterministic tests covering nominal paths, boundary conditions, and failure states.
4. **Post-Edit Verification**: Run `node .agents/skills/analytics/scripts/check-analytics.mjs --strict` to verify workspace baseline invariants and walk through `references/verification-checklist.md` before finalizing.

## Additional References

- [Architecture Rules](./references/architecture-rules.md)
- [Verification Checklist](./references/verification-checklist.md)
