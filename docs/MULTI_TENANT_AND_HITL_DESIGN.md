# Multi-Tenant Isolation & HITL Design

Notes on the architectural guardrails behind the freight-forwarding AI assistant.

## 1. Pre-LLM Access Gate
- Every inbound webhook or chat event is checked against a per-tenant allow-list **before** calling any LLM endpoint.
- Unauthorized groups are ignored and automatically left, preventing prompt injection and wasted token spend.

## 2. Decoupled Dispatch & 100% Draft-Only HITL
- **Scenario 1 (Intake & AI)** handles ingestion, OCR/Vision auditing, structured JSON extraction, and spreadsheet generation.
- **Scenario 2 (Approval & Dispatch)** receives payloads through a secret-authenticated webhook, posts a 1-click approval card to the operator, and creates a **Gmail draft** instead of sending email directly.
- Result: **0** autonomous outbound emails sent to external partners.

## 3. Multi-Tenant Rollout
- Each operator instance runs with isolated:
  - Data Stores (request state, UI state, sequential ID counter)
  - OAuth connections (bot token, email draft account)
  - Webhook secrets
- Onboarding a new operator takes ~30–45 minutes by cloning the template scenarios and validating tenant boundaries with `qa/make_blueprint_auditor.py`.
