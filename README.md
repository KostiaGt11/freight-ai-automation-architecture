# Freight AI Automation Architecture

Architecture, QA tooling, sanitized JSON contracts, and security/rate-limit utilities extracted from a production **autonomous freight-forwarding AI assistant** running on Make.com, Google Gemini, and Google Apps Script.

> **Live demo:** [LinkedIn demo video](https://www.linkedin.com/feed/update/urn:li:activity:7534230855796277248/)

## Production Results

- **Quote preparation:** 25+ min to under 2 min (~92% faster)
- **Estimated time saved:** 135–180 hrs/month per 3-manager team
- **Run cost:** ~$12–20/manager/month
- **Onboarding:** 30–45 min for a new manager instance
- **Scale:** 517 Make.com modules per instance (`333 + 184` decoupled scenarios), running as **3 isolated production instances (1,500+ live modules)**
- **Reliability:** 27 production releases in 14 days (`239 → 517` modules), **0 incomplete executions**
- **Human-in-the-loop:** 100% draft-only Gmail dispatch (**0** autonomous emails sent)

## System Architecture

![System Architecture Diagram (v1.0 milestone)](assets/architecture_diagram.png)

*Note: The diagram above captures the v1.0 milestone (239 modules across 2 scenarios). Subsequent releases expanded each instance to 517 modules (`333 + 184`) and rolled out 3 isolated multi-tenant instances (1,500+ live modules).*

```mermaid
flowchart LR
    C["Client Telegram Groups + Files"] --> G["Pre-LLM Allow-List Gate"]
    G --> S1["Scenario 1: Intake & AI (333 modules)"]
    S1 --> LLM["Gemini JSON Router + Vision Audit"]
    S1 --> AS["Apps Script Document Engine"]
    S1 -->|"Secret-Auth Webhook"| S2["Scenario 2: Approval & Dispatch (184 modules)"]
    S2 --> M["Manager 1-Click Approval Card"]
    M --> D["Gmail Draft Only (HITL)"]
```

## Key Design Decisions

- **Decoupled two-scenario architecture:** Client intake and multimodal extraction stay isolated from approval and dispatch, connected by a secret-authenticated webhook.
- **Pre-LLM allow-list gate:** Unauthorized groups are rejected (and auto-left) before spending any LLM tokens.
- **"Smart Silence" with 6 guardrails:** Escalates sensitive threads (pricing disputes, confirmed manager replies, payment/docs acknowledgments, edge cases) straight to a human instead of forcing an AI reply.
- **Strict JSON contracts:** 28 Gemini modules per instance return validated JSON schemas (`intent routing`, `20+ extracted fields`, `per-client memory of last 15 shipments`, `live FAQ knowledge base`).
- **Multi-tenant isolation:** Every manager instance has its own Data Stores, OAuth connections, ID sequences, and webhook secret.

## What Is Included vs. Proprietary

This repository intentionally separates **reusable engineering patterns** from the **commercial logistics product**:

| Included (MIT licensed) | Kept Proprietary (not published) |
|---|---|
| `qa/make_blueprint_auditor.py` — reusable Make.com static auditor (IML parser, function arity, retired modules, JSON body syntax, tenant isolation) | Live Make.com scenario blueprints (`*_full.json`) |
| `qa/example_tenants.json` + synthetic sample fixtures | Real scenario IDs, Data Store IDs, Telegram IDs, webhook secrets |
| `apps-script/security_and_rate_limit_patterns.gs` — secret auth, SSRF guard, formula-injection sanitizer, magic-byte MIME check, rate-limit pacing, Vision JSON filter | Full turnkey spreadsheet/WPS/PDF/marketplace generator |
| `schemas/*.example.json` — generalized JSON Schema examples | Production system prompts and broker email templates |
| `tests/test_auditor.py` — unit tests for the auditor | Client files and live execution logs |

## Quick Start (Run Auditor & Tests)

Requires Python 3.9+ (standard library only, zero external dependencies).

```bash
# Run unit tests
python3 -m unittest discover -s tests -v

# Audit the synthetic sample blueprints
python3 qa/make_blueprint_auditor.py --config qa/example_tenants.json --dir qa/sample_blueprints
```

## License

The published generic utilities, schemas, and tests in this repository are released under the [MIT License](LICENSE). The live commercial freight-forwarding assistant and its proprietary blueprints/prompts remain closed-source.
