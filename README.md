# Seo Copywriting Growth Skills

[![Skills Registry](https://img.shields.io/badge/Skills_Registry-grandpaladincare62%2Fseo-copywriting-growth-skills-0A66C2?logo=github)](https://skills.sh/grandpaladincare62/seo-copywriting-growth-skills)
[![Agent Skills Spec](https://img.shields.io/badge/Agent_Skills-v1.12-blue)](https://skills.sh/grandpaladincare62/seo-copywriting-growth-skills)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Agents](https://img.shields.io/badge/Agents-Claude_Code_%7C_Cursor_%7C_Codex_%7C_Windsurf-6E56CF)](https://skills.sh/grandpaladincare62/seo-copywriting-growth-skills)

Production-ready AI coding agent skills for **Seo Copywriting Growth Skills** (`seo`, `copywriting`, `marketing`, `landing-page`, `analytics`, `stripe`, `resend`, `astro`), featuring deterministic workspace baseline diagnostics, architecture boundary rules, and pre-release verification checklists.

## Quick Install & Baseline Verification

Install any skill with the [`skills`](https://www.npmjs.com/package/skills) CLI and run the bundled workspace baseline inspector:

```bash
npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@seo -y
node .agents/skills/seo/scripts/check-seo.mjs --json
```

Or install the complete repository pack:

```bash
npx -y skills add grandpaladincare62/seo-copywriting-growth-skills -y
node .agents/skills/seo/scripts/check-seo.mjs --json
```

## Included Skills (8)

| # | Skill | Domain | Diagnostic Script | Install Command | Summary |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | **[`seo`](./skills/seo/SKILL.md)** | Technical SEO & Structured Data | [`check-seo.mjs`](./skills/seo/scripts/check-seo.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@seo -y` | Production technical SEO engineering kit generating XSS-safe Schema.org JSON-LD graphs, normalized canonical URLs s... |
| 2 | **[`copywriting`](./skills/copywriting/SKILL.md)** | Growth SEO & Marketing | [`check-copywriting.mjs`](./skills/copywriting/scripts/check-copywriting.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@copywriting -y` | Production landing-page architecture optimizing LCP <= 2.5s, CLS <= 0.1, INP <= 200ms, semantic conversion hierarch... |
| 3 | **[`marketing`](./skills/marketing/SKILL.md)** | Growth SEO & Marketing | [`check-marketing.mjs`](./skills/marketing/scripts/check-marketing.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@marketing -y` | Production marketing engineering patterns for first-party server-side conversion attribution, canonical UTM governa... |
| 4 | **[`landing-page`](./skills/landing-page/SKILL.md)** | Growth SEO & Marketing | [`check-landing-page.mjs`](./skills/landing-page/scripts/check-landing-page.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@landing-page -y` | Production landing-page architecture optimizing LCP <= 2.5s, CLS <= 0.1, INP <= 200ms, semantic conversion hierarch... |
| 5 | **[`analytics`](./skills/analytics/SKILL.md)** | Growth SEO & Marketing | [`check-analytics.mjs`](./skills/analytics/scripts/check-analytics.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@analytics -y` | Production growth engineering patterns covering deterministic SHA-256 hash bucketing, Sample Ratio Mismatch (SRM) c... |
| 6 | **[`stripe`](./skills/stripe/SKILL.md)** | Payments And Billing | [`check-stripe.mjs`](./skills/stripe/scripts/check-stripe.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@stripe -y` | Production Stripe integration patterns enforcing raw-body webhook signature verification, transactional event-ID de... |
| 7 | **[`resend`](./skills/resend/SKILL.md)** | Customer Messaging And Comms | [`check-resend.mjs`](./skills/resend/scripts/check-resend.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@resend -y` | Production transactional email architecture enforcing strict SPF/DKIM/DMARC alignment, RFC 8058 one-click unsubscri... |
| 8 | **[`astro`](./skills/astro/SKILL.md)** | Frontend Frameworks | [`check-astro.mjs`](./skills/astro/scripts/check-astro.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@astro -y` | Production Next.js App Router engineering covering awaited `params`/`searchParams`, parallel server data fetching, ... |

## Workspace Diagnostics

Each skill includes a read-only Node.js ESM workspace inspector under `skills/<slug>/scripts/check-<slug>.mjs` supporting `--json`, `--strict`, `--schema`, and `--cwd <dir>`:

```bash
node skills/seo/scripts/check-seo.mjs --json
node skills/seo/scripts/check-seo.mjs --schema
```

## License

MIT License — see [LICENSE](./LICENSE) for details.
