# EVM Smart Contract Hardening, Solidity & DeFi Protocol Checklists

EVM Smart Contract Hardening, Solidity & DeFi Protocol Checklists — curated by Grand Paladin Care (@grandpaladincare62) covering solidity, solidity-kit, defi, web3.

- **Repository**: `grandpaladincare62/evm-solidity-auditing`
- **Skills**: 10 domain-native Agent Skills
- **Stacks**: Markdown / Diataxis Architecture, Frontmatter Contracts & Docs-as-Code Gates (1), Python / Decimal Orderbook Risk Engine, Slippage Bounds & HMAC-SHA256 Exchange Signing (1), Solidity 0.8.28 / CEI Reentrancy Hardening, EIP-712 Permits, Custom Errors & Pull Payments (1), Solidity 0.8.28 / Foundry / EVM Smart Contracts (1), Solidity 0.8.28 / SafeERC20, ReentrancyGuardTransient, Ownable2Step & CEI Escrow (1), TypeScript / Node Crypto HMAC Webhook Verification, Strict CSP Nonces & SSRF Guards (1), TypeScript / Stripe SDK, Webhook HMAC Verification & Idempotent Ledger Sync (1), TypeScript / Transactional Email, SPF/DKIM/DMARC Alignment & Bounce Suppression (1), TypeScript / unified, remark-gfm, rehype-sanitize & Deterministic AST Compilation (1), TypeScript / viem, EIP-1193 Multi-Provider RPC Failover, SIWE Auth & Reorg-Safe Indexing (1)
- **Diagnostic Runtime**: Node.js ESM built-ins only (`node:fs`, `node:path`) — zero external dependencies, zero network calls, zero subprocesses
- **License**: [MIT](./LICENSE)

## Quick Install

Install the full skill pack with the Agent Skills CLI:

```bash
npx skills add grandpaladincare62/evm-solidity-auditing
```

List available skills or install specific skills selectively:

```bash
npx skills add grandpaladincare62/evm-solidity-auditing --list
npx skills add grandpaladincare62/evm-solidity-auditing --skill solidity
npx skills add grandpaladincare62/evm-solidity-auditing --skill solidity --skill solidity-kit
```

## Skills Catalog

| # | Skill | Title | Category | Stack Profile | Diagnostic Script | Install Command |
| ---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | [`solidity`](./skills/solidity/SKILL.md) | Solidity | Web3 And Blockchain | Solidity 0.8.28 / CEI Reentrancy Hardening, EIP-712 Permits, Custom Errors & Pull Payments | [`check-solidity.mjs`](./skills/solidity/scripts/check-solidity.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill solidity` |
| 2 | [`solidity-kit`](./skills/solidity-kit/SKILL.md) | Solidity Kit | Smart Contracts & EVM Security | Solidity 0.8.28 / SafeERC20, ReentrancyGuardTransient, Ownable2Step & CEI Escrow | [`check-solidity-kit.mjs`](./skills/solidity-kit/scripts/check-solidity-kit.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill solidity-kit` |
| 3 | [`defi`](./skills/defi/SKILL.md) | DeFi | Web3 & Blockchain | Solidity 0.8.28 / Foundry / EVM Smart Contracts | [`check-defi.mjs`](./skills/defi/scripts/check-defi.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill defi` |
| 4 | [`web3`](./skills/web3/SKILL.md) | Web3 | Web3 And Blockchain | TypeScript / viem, EIP-1193 Multi-Provider RPC Failover, SIWE Auth & Reorg-Safe Indexing | [`check-web3.mjs`](./skills/web3/scripts/check-web3.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill web3` |
| 5 | [`crypto`](./skills/crypto/SKILL.md) | Crypto | Web3 And Blockchain | Python / Decimal Orderbook Risk Engine, Slippage Bounds & HMAC-SHA256 Exchange Signing | [`check-crypto.mjs`](./skills/crypto/scripts/check-crypto.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill crypto` |
| 6 | [`security`](./skills/security/SKILL.md) | Security | Auth Identity And Security | TypeScript / Node Crypto HMAC Webhook Verification, Strict CSP Nonces & SSRF Guards | [`check-security.mjs`](./skills/security/scripts/check-security.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill security` |
| 7 | [`markdown`](./skills/markdown/SKILL.md) | Markdown | Docs And Knowledge Workspaces | TypeScript / unified, remark-gfm, rehype-sanitize & Deterministic AST Compilation | [`check-markdown.mjs`](./skills/markdown/scripts/check-markdown.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill markdown` |
| 8 | [`docs`](./skills/docs/SKILL.md) | Docs | Docs And Knowledge Workspaces | Markdown / Diataxis Architecture, Frontmatter Contracts & Docs-as-Code Gates | [`check-docs.mjs`](./skills/docs/scripts/check-docs.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill docs` |
| 9 | [`email`](./skills/email/SKILL.md) | Email | Customer Messaging And Comms | TypeScript / Transactional Email, SPF/DKIM/DMARC Alignment & Bounce Suppression | [`check-email.mjs`](./skills/email/scripts/check-email.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill email` |
| 10 | [`stripe`](./skills/stripe/SKILL.md) | Stripe | Payments And Billing | TypeScript / Stripe SDK, Webhook HMAC Verification & Idempotent Ledger Sync | [`check-stripe.mjs`](./skills/stripe/scripts/check-stripe.mjs) | `npx skills add grandpaladincare62/evm-solidity-auditing --skill stripe` |

## Skill Summaries & References

| Skill | Summary | References |
| :--- | :--- | :--- |
| [`solidity`](./skills/solidity/SKILL.md) | Production Solidity 0.8.28 smart-contract engineering enforcing Checks-Effects-Interactions, EIP-712 chain-bound signatures with monotonic nonces, pull-over-push ETH payouts, and Foundry fuzz/invariant verification. | [Architecture](./skills/solidity/references/architecture-rules.md) · [Checklist](./skills/solidity/references/verification-checklist.md) |
| [`solidity-kit`](./skills/solidity-kit/SKILL.md) | Production EVM smart contract engineering kit targeting Solidity `0.8.28` with `SafeERC20`, EIP-1153 `ReentrancyGuardTransient`, `Ownable2Step`, strict Checks-Effects-Interactions, and custom errors. | [Architecture](./skills/solidity-kit/references/architecture-rules.md) · [Checklist](./skills/solidity-kit/references/verification-checklist.md) |
| [`defi`](./skills/defi/SKILL.md) | Production DeFi smart contract architecture enforcing Checks-Effects-Interactions (CEI), SafeERC20 non-standard token handling, ERC-4626 inflation guards, and Foundry stateful invariant testing. | [Architecture](./skills/defi/references/architecture-rules.md) · [Checklist](./skills/defi/references/verification-checklist.md) |
| [`web3`](./skills/web3/SKILL.md) | Production EVM Web3 client and indexing architecture using viem fallback RPC transports, strict bigint wei arithmetic, confirmation-depth finality buffers, parent-hash reorg rollback, and EIP-4361 SIWE authentication. | [Architecture](./skills/web3/references/architecture-rules.md) · [Checklist](./skills/web3/references/verification-checklist.md) |
| [`crypto`](./skills/crypto/SKILL.md) | Production cryptocurrency market-data and execution engineering enforcing fixed-point Decimal accounting, L2 orderbook slippage bounds, stale-quote circuit breakers, and recvWindow-guarded HMAC-SHA256 API signing. | [Architecture](./skills/crypto/references/architecture-rules.md) · [Checklist](./skills/crypto/references/verification-checklist.md) |
| [`security`](./skills/security/SKILL.md) | Production application security engineering covering constant-time HMAC webhook verification with replay windows, nonce-based Content Security Policy headers, SSRF outbound egress allowlisting, and fail-closed validation. | [Architecture](./skills/security/references/architecture-rules.md) · [Checklist](./skills/security/references/verification-checklist.md) |
| [`markdown`](./skills/markdown/SKILL.md) | Production Markdown parsing and rendering architecture enforcing CommonMark/GFM AST compilation, strict HTML sanitization with protocol allowlists, deterministic heading anchors, and bounded input caps. | [Architecture](./skills/markdown/references/architecture-rules.md) · [Checklist](./skills/markdown/references/verification-checklist.md) |
| [`docs`](./skills/docs/SKILL.md) | Production technical documentation engineering built on Diataxis separation (tutorials, how-to guides, reference, explanation), machine-validated frontmatter ownership, runnable code verification, and CI link integrity. | [Architecture](./skills/docs/references/architecture-rules.md) · [Checklist](./skills/docs/references/verification-checklist.md) |
| [`email`](./skills/email/SKILL.md) | Production transactional email architecture enforcing strict SPF/DKIM/DMARC alignment, RFC 8058 one-click unsubscribe headers, hard-bounce suppression lists, and idempotent queue dispatch. | [Architecture](./skills/email/references/architecture-rules.md) · [Checklist](./skills/email/references/verification-checklist.md) |
| [`stripe`](./skills/stripe/SKILL.md) | Production Stripe integration patterns enforcing raw-body webhook signature verification, transactional event-ID deduplication, integer minor-unit accounting, and server-authoritative entitlement reconciliation. | [Architecture](./skills/stripe/references/architecture-rules.md) · [Checklist](./skills/stripe/references/verification-checklist.md) |

## Repository Layout

Every skill lives under `skills/<slug>/` with five self-contained files:

```text
evm-solidity-auditing/
├── README.md
├── LICENSE
├── .gitignore
└── skills/
    └── solidity/
        ├── SKILL.md
        ├── package.json
        ├── scripts/check-solidity.mjs
        └── references/
            ├── architecture-rules.md
            └── verification-checklist.md
```

## Local Verification

Every diagnostic script runs directly with Node.js (zero `npm install` required) and supports `--json`, `--strict`, `--schema`, and `--cwd <dir>`:

```bash
node --check skills/solidity/scripts/check-solidity.mjs
node skills/solidity/scripts/check-solidity.mjs --json --cwd .
node skills/solidity/scripts/check-solidity.mjs --schema --cwd .
```

## License

MIT — Copyright (c) Grand Paladin Care. See [LICENSE](./LICENSE).
