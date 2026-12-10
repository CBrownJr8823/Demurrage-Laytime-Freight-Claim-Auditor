# Demurrage, Laytime & Freight Claim Auditor

A production-hardened MVP that audits carrier demurrage claims for physical commodities logistics. It covers bulk fertilizers, anhydrous ammonia, nitric acid and caustic soda moved by ocean vessel, inland barge and rail. The auditor deterministically recomputes laytime and demurrage from source documents, compares the result to the carrier's invoice, and routes the outcome through a human-in-the-loop (HITL) policy.

## Executive Overview

- **Deterministic math:** all money, rate, hour, day and confidence values are `decimal.Decimal` with `ROUND_HALF_UP`. Native `float` and `bool` values are rejected by Pydantic v2 validators. CI fails if `float(` appears in `auditor_engine.py`.
- **Prompt-injection firewall:** every document is SHA-256 hashed before sanitization. Control characters, zero-width characters, homoglyphs, injection phrases, XML/system tags and suspicious base64 blobs are detected, logged and redacted. Any security flag forces `MANUAL_CONTROLLER_REVIEW`.
- **Verbatim citations:** every extracted field carries `field_name`, `source_document`, `page_number` and `verbatim_quote`.
- **Carrier Dispute Letter:** a Markdown letter is generated automatically when the overcharge exceeds `$50.00`.
- **Tamper-evident ledger:** `audit_trail.json` is hash-chained (`previous_record_hash` -> `entry_sha256`) and can be verified end to end.

## Architecture

```mermaid
flowchart TD
    A[Document Packet: SOF, Charter Party, Carrier Invoice] --> B[SHA-256 of raw documents]
    B --> C[Security Firewall: sanitize and scan]
    C -->|flags raised| F[Security Flags Logged and Redacted]
    C --> D{Extraction Provider}
    D -->|demo| E1[Zero-dependency Demo Parser]
    D -->|openai gpt-4o| E2[LLM Extraction]
    D -->|anthropic claude-3-5-sonnet| E3[LLM Extraction]
    E1 --> G[Strict Pydantic v2 Schema Validation]
    E2 --> G
    E3 --> G
    G --> H[Deterministic Decimal Laytime and Demurrage Engine]
    H --> I[HITL Policy Router]
    F --> I
    I -->|security flag, low confidence, undercharge, extraction failure| J[MANUAL_CONTROLLER_REVIEW]
    I -->|overcharge above 50.00| K[DISPUTE_RECOMMENDED plus Dispute Letter]
    I -->|variance within tolerance| L[AUTO_READY_FOR_APPROVAL]
    J --> M[Hash-Chained audit_trail.json]
    K --> M
    L --> M
```

## HITL Routing Rules

| Condition | Verdict |
|---|---|
| Any firewall flag | `MANUAL_CONTROLLER_REVIEW` |
| Extraction or validation failure | `MANUAL_CONTROLLER_REVIEW` |
| Extraction confidence below 0.8000 | `MANUAL_CONTROLLER_REVIEW` |
| Variance below 0.00 (undercharge) | `MANUAL_CONTROLLER_REVIEW` |
| Variance above $50.00 (overcharge) | `DISPUTE_RECOMMENDED` |
| Variance from $0.00 to $50.00 | `AUTO_READY_FOR_APPROVAL` |

## SOX, Security and Auditability Controls

| Control | Implementation |
|---|---|
| Calculation integrity | Decimal-only arithmetic, `ROUND_HALF_UP`, no floats, CI enforcement |
| Input integrity | Pre-sanitization SHA-256 per document and a bundle hash |
| Injection resistance | Pattern redaction, tag stripping, homoglyph normalization, zero-width removal, base64 detection |
| Schema boundary | `extra="forbid"`, frozen models, finite non-negative bounds, timestamp ordering |
| Segregation of duties | The system never approves a flagged packet. Humans decide on `MANUAL_CONTROLLER_REVIEW` and `DISPUTE_RECOMMENDED` |
| Evidence | Verbatim source citations for each extracted field |
| Immutability | Hash-chained ledger with `verify_audit_trail_chain()` |
| Secrets | API keys are read from the environment or the UI session and never written to the ledger |

## VS Code Setup

```bash
git clone <your-repo-url> demurrage-laytime-auditor
cd demurrage-laytime-auditor
python -m venv .venv
# macOS / Linux
source .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1
pip install -r requirements.txt

pytest -v
streamlit run app.py
```

Optional LLM extraction (the default `demo` provider needs no keys):

```bash
export OPENAI_API_KEY="sk-..."
export ANTHROPIC_API_KEY="sk-ant-..."
```

## Document Format for the Demo Parser

Plain `.txt` files use `KEY: value` lines and optional `[PAGE n]` markers. Recognised keys:

`VESSEL`, `PORT`, `COMMODITY`, `MODE` (OCEAN, BARGE or RAIL), `NOR_TENDERED`, `NOR_GRACE_HOURS`, `LOADING_COMPLETED`, `LAYTIME_ALLOWED_HOURS`, `DEMURRAGE_RATE_PER_DAY`, `CARRIER_BILLED_DEMURRAGE`, and `WEATHER_EXCLUSION: YYYY-MM-DD HH:MM to YYYY-MM-DD HH:MM | reason`.

Timestamps use `YYYY-MM-DD HH:MM`.
