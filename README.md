# ComplyGuard Pro v1.0 — Mathematical Checksum-Verified Reversible LLM PII Vault & OWASP CycloneDX v1.6 AI-BOM Suite

[![Tests](https://img.shields.io/badge/tests-10%2F10%20passing-15803D)]()
[![Global PII Benchmark](https://img.shields.io/badge/Global%20PII%20Benchmark-%231%20(J%3D%2B1.000%20%7C%200%25%20FPR)-1E40AF)](./BENCHMARK_LEADERBOARD.md)
[![CycloneDX](https://img.shields.io/badge/AI--BOM-OWASP%20CycloneDX%20v1.6-0F172A)]()
[![EU AI Act](https://img.shields.io/badge/Compliance-EU%20AI%20Act%20Aug%202026%20%7C%20GDPR%20%7C%20HK--PDPO-15803D)]()
[![Instant Download](https://img.shields.io/badge/Stripe-Instant%20Download%20%2469-635BFF)](https://buy.stripe.com/bJe14p7PY9RtgHn0Yve3e06)
[![dekantechnologies/complyguard-pro MCP server](https://glama.ai/mcp/servers/dekantechnologies/complyguard-pro/badges/score.svg)](https://glama.ai/mcp/servers/dekantechnologies/complyguard-pro)

**Stop leaking customer payment cards, IBANs, HKIDs, SG NRICs, and US SSNs into cloud LLM prompts & RAG vector databases — and auto-generate machine-readable `OWASP CycloneDX v1.6 AI-BOM` manifests for EU AI Act (August 2026 enforcement) & enterprise procurement questionnaires in `< 50 ms`, 100% offline.**

![Tri-Venture Algorithmic Architecture](./docs/assets/architecture_paperdraw.png)

## Why ComplyGuard Pro v1.0 Ranks `#1` (`Youden's J = +1.0000`, `0.00%` FPR vs `93.33%` Regex FPR)

Naive regex PII redactors destroy production JSON, UUIDs, 13-digit timestamps, and order numbers (`93.33%` false-positive rate on realistic software IDs) and permanently break LLM workflows with irreversible `[REDACTED]` strings. `ComplyGuard Pro v1.0` enforces **exact mathematical congruence proofs** (`Luhn MOD-10`, Hong Kong `HKID MOD-11`, Singapore `NRIC MOD-11`, `ISO-7064 MOD-97-10` IBAN, US `SSA` constraints) paired with a **Bijective Local Session Vault (`pseudonymize()` <-> `rehydrate()`)** that losslessly restores original values locally after the cloud LLM replies.

![Empirical Benchmark & Algorithmic Ablation Proof](./docs/assets/benchmark_ablation_nature.png)


## 1-Command Quickstart (`uvx`)

```bash
uvx --from git+https://github.com/dekantechnologies/complyguard-pro complyguard --project . --out-dir ./complyguard-audit
```

### Open-Core MIT CLI vs Paid Commercial & White-Label Audit Suite (`$69` / `$279`)

| Capability | Free Open-Core Repo (`MIT`) | Paid Commercial & Audit Suite (`.zip` Instant Delivery) |
|---|---|---|
| Single-prompt Checksum PII Vault CLI & Local Stdio MCP Server | Included | Included |
| Baseline `CycloneDX v1.6` `ai-bom.cdx.json` Repo Scanner | Included | Included |
| **Batch JSONL RAG / Fine-Tuning Corpus Sanitizer + Offline Vault Token Map** | — | **Included (`pro_suite/enterprise_aibom_and_batch_vault.py`)** |
| **Drop-In Python `SafeCloudLLMGateway` Middleware (OpenAI / Anthropic / LangChain)** | — | **Included (`integrations/openai_anthropic_reversible_gateway.py`)** |
| **White-Label Bilingual EU AI Act (Aug 2026) & ISO/IEC 42001 Client Certificates** | — | **Included (`$69` Company / `$279` Unlimited Audit Firm)** |

- **Live Free Browser Reversible PII Vault & AI-BOM Studio**: https://dekantechnologies.github.io/complyguard-pro/
- **Full 5,140-Case Reproducible Benchmarks**: [`BENCHMARK_LEADERBOARD.md`](./BENCHMARK_LEADERBOARD.md)


## Glama MCP Directory & Online Inspector
Browse tools, inspect the security quality score, and test `complyguard-pro` online via [Glama MCP Servers (`dekantechnologies/complyguard-pro`)](https://glama.ai/mcp/servers/dekantechnologies/complyguard-pro) and [MCP Inspector](https://glama.ai/mcp/inspector).

## Commercial Self-Serve Licenses (100% Automated Instant ZIP Redirect + Official Stripe Tax Invoice)
- **[Single Company PII Vault & EU AI Act CycloneDX Kit — $69 USD](https://buy.stripe.com/bJe14p7PY9RtgHn0Yve3e06)**
- **[Enterprise, Law Firm & Audit Consultancy White-Label Unlimited Pack — $279 USD](https://buy.stripe.com/5kQ28t1rA9Rt3UB9v1e3e07)**

---

## Dekan 2026 Enterprise AI Security & Compliance Suite (3-Layer Defense)

| Layer | Product & Live Demo | Official Public Benchmark `#1` Proof | Self-Serve Commercial License |
|---|---|---|---|
| **1. Agent Runtime & FinOps** | **[AgentGuard Pro v4.2](https://github.com/dekantechnologies/agentguard-pro)** · [Live Calculator](https://dekantechnologies.github.io/agentguard-pro/) | **`#1` `MCPTox` (`J=+0.755`, `0%` FPR)** & **`#1` `InjecAgent` (`J=+0.718`, `0%` FPR)** | [Solo `$49`](https://buy.stripe.com/9B6bJ3gmu6FhaiZcHde3e02) · [Team `$199`](https://buy.stripe.com/00w5kFeem7JlaiZdLhe3e03) |
| **2. Web App SAST & Anti-AI WAF** | **[WebShield Pro v3.2](https://github.com/dekantechnologies/webshield-pro)** · [Live Grader](https://dekantechnologies.github.io/webshield-pro/) | **`#1` `OWASP BenchmarkPython` (`J=+0.910`, `F1=95.0%`, `1.03%` FPR)** · **`130/100 A+`** | [Company `$59`](https://buy.stripe.com/eVqaEZ1rAd3F0Ip6iPe3e04) · [Agency `$249`](https://buy.stripe.com/3cI00l6LU2p1bn3ePle3e05) |
| **3. LLM PII Vault & EU AI Act BOM** | **[ComplyGuard Pro v1.0](https://github.com/dekantechnologies/complyguard-pro)** · [Live PII Studio](https://dekantechnologies.github.io/complyguard-pro/) | **`#1` `Global Checksum PII` (`J=+1.000`, `0%` FPR vs `93.3%` Regex FPR)** · `CycloneDX v1.6` | [Company `$69`](https://buy.stripe.com/bJe14p7PY9RtgHn0Yve3e06) · [Enterprise `$279`](https://buy.stripe.com/5kQ28t1rA9Rt3UB9v1e3e07) |
