"""Streamlit workbench for the Demurrage, Laytime & Freight Claim Auditor."""

import json
import os
from typing import Dict

import streamlit as st

from auditor_engine import (
    DEFAULT_MODELS,
    SAMPLE_PACKETS,
    run_full_audit_pipeline,
    verify_audit_trail_chain,
)

st.set_page_config(page_title="Demurrage & Laytime Auditor", page_icon="⚓", layout="wide")
st.title("⚓ Demurrage, Laytime & Freight Claim Auditor")
st.caption("Port of Tampa | Bulk fertilizer, anhydrous ammonia, nitric acid, caustic soda | Ocean, barge, rail")

UPLOAD_OPTION = "Upload .txt documents"

with st.sidebar:
    st.header("Controls")
    scenario = st.radio("Scenario", list(SAMPLE_PACKETS.keys()) + [UPLOAD_OPTION])
    provider = st.selectbox("Extraction provider", ["demo", "openai", "anthropic"])
    model_name = st.text_input("Model", value=DEFAULT_MODELS.get(provider, "built-in demo parser"), disabled=provider == "demo")
    api_key = st.text_input("API key (optional, session only)", type="password", disabled=provider == "demo")
    ledger_path = st.text_input("Audit trail path", value="audit_trail.json")
    uploads = st.file_uploader(".txt files (SOF, charter party, invoice)", type=["txt"], accept_multiple_files=True)
    run_clicked = st.button("Run Audit", type="primary", use_container_width=True)


def _load_documents() -> Dict[str, str]:
    if scenario == UPLOAD_OPTION:
        docs: Dict[str, str] = {}
        for uploaded in uploads or []:
            docs[uploaded.name] = uploaded.getvalue().decode("utf-8", errors="replace")
        return docs
    return dict(SAMPLE_PACKETS[scenario])


documents = _load_documents()

with st.expander("Input documents (raw, pre-sanitization)", expanded=False):
    if documents:
        for doc_name in documents:
            st.markdown("**" + doc_name + "**")
            st.code(documents[doc_name], language="text")
    else:
        st.info("Select a sample scenario or upload .txt files, then click Run Audit.")

if run_clicked:
    if not documents:
        st.error("No documents to audit. Upload at least one .txt file.")
    else:
        try:
            effective_model = None if provider == "demo" else (model_name or None)
            effective_key = (api_key or None) if provider != "demo" else None
            st.session_state["result"] = run_full_audit_pipeline(
                documents,
                provider=provider,
                model=effective_model,
                api_key=effective_key,
                audit_trail_path=ledger_path,
            )
        except Exception as exc:
            st.session_state.pop("result", None)
            st.error("Pipeline error: " + type(exc).__name__ + ": " + str(exc))

result = st.session_state.get("result")

if result is not None:
    decision = result.routing.decision
    banner = "VERDICT: " + decision.verdict + " - " + " ".join(decision.reasons)
    if decision.verdict == "AUTO_READY_FOR_APPROVAL":
        st.success(banner)
    elif decision.verdict == "DISPUTE_RECOMMENDED":
        st.error(banner)
    else:
        st.warning(banner)

    if result.scan["security_triggered"]:
        st.subheader("🛡️ Firewall Alerts")
        st.error(str(len(result.scan["flags"])) + " security flag(s) raised. Content was redacted and the packet was routed to manual review.")
        st.dataframe(
            [
                {"document": f["document"], "type": f["type"], "severity": f["severity"], "count": f["count"], "detail": f["detail"]}
                for f in result.scan["flags"]
            ],
            use_container_width=True,
        )
    else:
        st.info("🛡️ Firewall: no security flags raised.")

    if result.errors:
        st.error("Extraction/validation errors: " + "; ".join(result.errors))

    calc = result.calculation
    if calc is not None:
        st.subheader("KPI Metrics")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Carrier Billed", "$" + format(calc.carrier_billed_demurrage, ",.2f"))
        c2.metric("Computed Demurrage", "$" + format(calc.computed_demurrage, ",.2f"))
        variance_text = ("-" if calc.variance_amount < 0 else "") + "$" + format(abs(calc.variance_amount), ",.2f")
        c3.metric("Variance (Overcharge)", variance_text)
        c4.metric("Excess Hours", str(calc.excess_hours))

        st.subheader("Deterministic Calculation")
        st.table(
            [
                {"Step": "Laytime commenced (NOR + grace)", "Value": calc.laytime_commenced.strftime("%Y-%m-%d %H:%M")},
                {"Step": "Loading completed", "Value": calc.laytime_ended.strftime("%Y-%m-%d %H:%M")},
                {"Step": "Gross elapsed hours", "Value": str(calc.gross_elapsed_hours)},
                {"Step": "Weather hours excluded (merged)", "Value": str(calc.weather_excluded_hours)},
                {"Step": "Net laytime used (hours)", "Value": str(calc.net_laytime_used_hours)},
                {"Step": "Laytime allowed (hours)", "Value": str(calc.laytime_allowed_hours)},
                {"Step": "Excess demurrage hours", "Value": str(calc.excess_hours)},
                {"Step": "Excess demurrage days", "Value": str(calc.excess_days)},
                {"Step": "Rate per day", "Value": "$" + format(calc.demurrage_rate_per_day, ",.2f")},
                {"Step": "Pro-rata rate per hour", "Value": "$" + format(calc.rate_per_hour, ",.4f")},
                {"Step": "Computed demurrage", "Value": "$" + format(calc.computed_demurrage, ",.2f")},
                {"Step": "Variance (billed - computed)", "Value": variance_text},
            ]
        )

    if result.extraction is not None:
        st.subheader("Verbatim Source Citations")
        st.dataframe(
            [
                {
                    "field_name": c.field_name,
                    "source_document": c.source_document,
                    "page_number": c.page_number,
                    "verbatim_quote": c.verbatim_quote,
                }
                for c in result.extraction.citations
            ],
            use_container_width=True,
        )

    st.subheader("Document SHA-256 Hashes (pre-sanitization)")
    st.table(
        [{"document": n, "sha256": result.scan["documents"][n]["sha256"]} for n in result.scan["documents"]]
        + [{"document": "BUNDLE", "sha256": result.scan["bundle_sha256"]}]
    )

    letter = result.routing.dispute_letter_markdown
    if letter:
        st.subheader("Carrier Dispute Letter")
        st.markdown(letter)
        st.download_button(
            "Download Dispute Letter (.md)",
            data=letter,
            file_name="carrier_dispute_letter.md",
            mime="text/markdown",
        )

st.divider()
st.subheader("Hash-Chained Audit Trail")
verification = verify_audit_trail_chain(ledger_path)
if verification["valid"]:
    st.success("Chain verified: " + str(verification["entries_checked"]) + " entr" + ("y" if verification["entries_checked"] == 1 else "ies") + " intact.")
else:
    st.error("Chain verification FAILED: " + str(verification["error"]))

if os.path.exists(ledger_path):
    try:
        with open(ledger_path, "r", encoding="utf-8") as handle:
            st.json(json.load(handle), expanded=False)
    except (OSError, ValueError) as exc:
        st.error("Could not read ledger: " + str(exc))
else:
    st.info("No audit trail yet. Run an audit to create " + ledger_path + ".")
