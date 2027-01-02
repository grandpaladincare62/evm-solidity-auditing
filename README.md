# Evm Solidity Auditing

[![Skills Registry](https://img.shields.io/badge/Skills_Registry-grandpaladincare62%2Fevm-solidity-auditing-0A66C2?logo=github)](https://skills.sh/grandpaladincare62/evm-solidity-auditing)
[![Agent Skills Spec](https://img.shields.io/badge/Agent_Skills-v1.12-blue)](https://skills.sh/grandpaladincare62/evm-solidity-auditing)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Agents](https://img.shields.io/badge/Agents-Claude_Code_%7C_Cursor_%7C_Codex_%7C_Windsurf-6E56CF)](https://skills.sh/grandpaladincare62/evm-solidity-auditing)

Production-ready AI coding agent skills for **Evm Solidity Auditing** (`solidity`, `solidity-kit`, `defi`, `web3`, `crypto`, `security`, `markdown`, `docs`, `email`, `stripe`), featuring deterministic workspace baseline diagnostics, architecture boundary rules, and pre-release verification checklists.

## Quick Install & Baseline Verification

Install and verify workspace baseline in one command with the [`skills`](https://www.npmjs.com/package/skills) CLI:

```bash
npx -y skills add grandpaladincare62/evm-solidity-auditing@solidity -y && node .agents/skills/solidity/scripts/check-solidity.mjs --json
```

Or install the complete repository pack and run diagnostics:

```bash
npx -y skills add grandpaladincare62/evm-solidity-auditing -y && node .agents/skills/solidity/scripts/check-solidity.mjs --json
npx -y skills add grandpaladincare62/evm-solidity-auditing --skill solidity --skill solidity-kit -y && node .agents/skills/solidity/scripts/check-solidity.mjs --json
```

## Included Skills (10)

| # | Skill | Domain | Diagnostic Script | Install Command | Summary |
| ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | **[`solidity`](./skills/solidity/SKILL.md)** | Web3 And Blockchain | [`check-solidity.mjs`](./skills/solidity/scripts/check-solidity.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@solidity -y && node .agents/skills/solidity/scripts/check-solidity.mjs --json` | Production Solidity 0.8.28 smart-contract engineering enforcing Checks-Effects-Interactions, EIP-712 chain-bound si... |
| 2 | **[`solidity-kit`](./skills/solidity-kit/SKILL.md)** | Smart Contracts & EVM Security | [`check-solidity-kit.mjs`](./skills/solidity-kit/scripts/check-solidity-kit.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@solidity-kit -y && node .agents/skills/solidity-kit/scripts/check-solidity-kit.mjs --json` | Production EVM smart contract engineering kit targeting Solidity `0.8.28` with `SafeERC20`, EIP-1153 `ReentrancyGua... |
| 3 | **[`defi`](./skills/defi/SKILL.md)** | Web3 & Blockchain | [`check-defi.mjs`](./skills/defi/scripts/check-defi.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@defi -y && node .agents/skills/defi/scripts/check-defi.mjs --json` | Production DeFi smart contract architecture enforcing Checks-Effects-Interactions (CEI), SafeERC20 non-standard tok... |
| 4 | **[`web3`](./skills/web3/SKILL.md)** | Web3 And Blockchain | [`check-web3.mjs`](./skills/web3/scripts/check-web3.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@web3 -y && node .agents/skills/web3/scripts/check-web3.mjs --json` | Production EVM Web3 client and indexing architecture using viem fallback RPC transports, strict bigint wei arithmet... |
| 5 | **[`crypto`](./skills/crypto/SKILL.md)** | Web3 And Blockchain | [`check-crypto.mjs`](./skills/crypto/scripts/check-crypto.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@crypto -y && node .agents/skills/crypto/scripts/check-crypto.mjs --json` | Production cryptocurrency market-data and execution engineering enforcing fixed-point Decimal accounting, L2 orderb... |
| 6 | **[`security`](./skills/security/SKILL.md)** | Auth Identity And Security | [`check-security.mjs`](./skills/security/scripts/check-security.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@security -y && node .agents/skills/security/scripts/check-security.mjs --json` | Production application security engineering covering constant-time HMAC webhook verification with replay windows, n... |
| 7 | **[`markdown`](./skills/markdown/SKILL.md)** | Docs And Knowledge Workspaces | [`check-markdown.mjs`](./skills/markdown/scripts/check-markdown.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@markdown -y && node .agents/skills/markdown/scripts/check-markdown.mjs --json` | Production Markdown parsing and rendering architecture enforcing CommonMark/GFM AST compilation, strict HTML saniti... |
| 8 | **[`docs`](./skills/docs/SKILL.md)** | Docs And Knowledge Workspaces | [`check-docs.mjs`](./skills/docs/scripts/check-docs.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@docs -y && node .agents/skills/docs/scripts/check-docs.mjs --json` | Production technical documentation engineering built on Diataxis separation (tutorials, how-to guides, reference, e... |
| 9 | **[`email`](./skills/email/SKILL.md)** | Customer Messaging And Comms | [`check-email.mjs`](./skills/email/scripts/check-email.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@email -y && node .agents/skills/email/scripts/check-email.mjs --json` | Production transactional email architecture enforcing strict SPF/DKIM/DMARC alignment, RFC 8058 one-click unsubscri... |
| 10 | **[`stripe`](./skills/stripe/SKILL.md)** | Payments And Billing | [`check-stripe.mjs`](./skills/stripe/scripts/check-stripe.mjs) | `npx -y skills add grandpaladincare62/evm-solidity-auditing@stripe -y && node .agents/skills/stripe/scripts/check-stripe.mjs --json` | Production Stripe integration patterns enforcing raw-body webhook signature verification, transactional event-ID de... |

## Workspace Diagnostics

Each skill includes a read-only Node.js ESM workspace inspector under `skills/<slug>/scripts/check-<slug>.mjs` supporting `--json`, `--strict`, `--schema`, and `--cwd <dir>`:

```bash
node skills/solidity/scripts/check-solidity.mjs --json
node skills/solidity/scripts/check-solidity.mjs --schema
```

## License

MIT License — see [LICENSE](./LICENSE) for details.
