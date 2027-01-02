# Seo Copywriting Growth Skills

[![Skills Registry](https://img.shields.io/badge/Skills_Registry-grandpaladincare62%2Fseo-copywriting-growth-skills-0A66C2?logo=github)](https://skills.sh/grandpaladincare62/seo-copywriting-growth-skills)
[![Agent Skills Spec](https://img.shields.io/badge/Agent_Skills-v1.12-blue)](https://skills.sh/grandpaladincare62/seo-copywriting-growth-skills)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Agents](https://img.shields.io/badge/Agents-Claude_Code_%7C_Cursor_%7C_Codex_%7C_Windsurf-6E56CF)](https://skills.sh/grandpaladincare62/seo-copywriting-growth-skills)

Production-ready AI coding agent skills for **Seo Copywriting Growth Skills** (`solidity`, `solidity-kit`, `web3`, `seo`, `copywriting`, `marketing`, `landing-page`, `analytics`, `stripe`, `resend`), featuring deterministic workspace baseline diagnostics, architecture boundary rules, and pre-release verification checklists.

## Quick Install & Baseline Verification

Install any skill with the [`skills`](https://www.npmjs.com/package/skills) CLI and run the bundled workspace baseline inspector:

```bash
npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@solidity -y
node .agents/skills/solidity/scripts/check-solidity.mjs --json
```

Or install the complete repository pack:

```bash
npx -y skills add grandpaladincare62/seo-copywriting-growth-skills -y
node .agents/skills/solidity/scripts/check-solidity.mjs --json
```

## Included Skills (10)

| # | Skill | Domain | Diagnostic Script | Install Command | Summary |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | **[`solidity`](./skills/solidity/SKILL.md)** | Web3 And Blockchain | [`check-solidity.mjs`](./skills/solidity/scripts/check-solidity.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@solidity -y` | Production Solidity 0.8.28 smart-contract engineering enforcing Checks-Effects-Interactions, EIP-712 chain-bound si... |
| 2 | **[`solidity-kit`](./skills/solidity-kit/SKILL.md)** | Smart Contracts & EVM Security | [`check-solidity-kit.mjs`](./skills/solidity-kit/scripts/check-solidity-kit.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@solidity-kit -y` | Production EVM smart contract engineering kit targeting Solidity `0.8.28` with `SafeERC20`, EIP-1153 `ReentrancyGua... |
| 3 | **[`web3`](./skills/web3/SKILL.md)** | Web3 And Blockchain | [`check-web3.mjs`](./skills/web3/scripts/check-web3.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@web3 -y` | Production EVM Web3 client and indexing architecture using viem fallback RPC transports, strict bigint wei arithmet... |
| 4 | **[`seo`](./skills/seo/SKILL.md)** | Technical SEO & Structured Data | [`check-seo.mjs`](./skills/seo/scripts/check-seo.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@seo -y` | Production technical SEO engineering kit generating XSS-safe Schema.org JSON-LD graphs, normalized canonical URLs s... |
| 5 | **[`copywriting`](./skills/copywriting/SKILL.md)** | Growth SEO & Marketing | [`check-copywriting.mjs`](./skills/copywriting/scripts/check-copywriting.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@copywriting -y` | Production landing-page architecture optimizing LCP <= 2.5s, CLS <= 0.1, INP <= 200ms, semantic conversion hierarch... |
| 6 | **[`marketing`](./skills/marketing/SKILL.md)** | Growth SEO & Marketing | [`check-marketing.mjs`](./skills/marketing/scripts/check-marketing.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@marketing -y` | Production marketing engineering patterns for first-party server-side conversion attribution, canonical UTM governa... |
| 7 | **[`landing-page`](./skills/landing-page/SKILL.md)** | Growth SEO & Marketing | [`check-landing-page.mjs`](./skills/landing-page/scripts/check-landing-page.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@landing-page -y` | Production landing-page architecture optimizing LCP <= 2.5s, CLS <= 0.1, INP <= 200ms, semantic conversion hierarch... |
| 8 | **[`analytics`](./skills/analytics/SKILL.md)** | Growth SEO & Marketing | [`check-analytics.mjs`](./skills/analytics/scripts/check-analytics.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@analytics -y` | Production growth engineering patterns covering deterministic SHA-256 hash bucketing, Sample Ratio Mismatch (SRM) c... |
| 9 | **[`stripe`](./skills/stripe/SKILL.md)** | Payments And Billing | [`check-stripe.mjs`](./skills/stripe/scripts/check-stripe.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@stripe -y` | Production Stripe integration patterns enforcing raw-body webhook signature verification, transactional event-ID de... |
| 10 | **[`resend`](./skills/resend/SKILL.md)** | Customer Messaging And Comms | [`check-resend.mjs`](./skills/resend/scripts/check-resend.mjs) | `npx -y skills add grandpaladincare62/seo-copywriting-growth-skills@resend -y` | Production transactional email architecture enforcing strict SPF/DKIM/DMARC alignment, RFC 8058 one-click unsubscri... |

## Workspace Diagnostics

Each skill includes a read-only Node.js ESM workspace inspector under `skills/<slug>/scripts/check-<slug>.mjs` supporting `--json`, `--strict`, `--schema`, and `--cwd <dir>`:

```bash
node skills/solidity/scripts/check-solidity.mjs --json
node skills/solidity/scripts/check-solidity.mjs --schema
```

## License

MIT License — see [LICENSE](./LICENSE) for details.
