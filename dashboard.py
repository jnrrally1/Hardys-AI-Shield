"""Local Streamlit dashboard for simulated UG iEnabler AI Shield data."""

import json

import streamlit as st

from app.dashboard_data import (
    FreshDatabaseRequired,
    configured_dashboard_database_path,
    daily_activity,
    load_dashboard_records,
    prepare_dashboard_database,
    severity_totals,
    generate_and_store_sample_batch,
    verified_simulated_alerts,
)
from app.evaluation_dashboard import evaluation_view_data, run_fixed_evaluation
from app.additional_rules_integration import detect_additional_rules
from app.additional_alert_triage import build_additional_triage_rows, AdditionalAlertTriageError
from app.rule_explanations import RULE_CATALOGUE, build_alert_explanations
from app.storage import StorageError


st.set_page_config(page_title="UG iEnabler AI Shield", page_icon="🛡️", layout="wide")
st.title("UG iEnabler AI Shield")
st.warning("SIMULATED DATA ONLY — this local dashboard is not connected to UG or iEnabler.")

try:
    database_path = configured_dashboard_database_path()
    prepare_dashboard_database(database_path)
except FreshDatabaseRequired as error:
    st.error(str(error))
    st.markdown(
        "The selected database was not changed. Schema version 2 requires a separate new database. "
        "Create it explicitly at a path that does not exist, then set the environment variable "
        "below before launching Streamlit. The current default database path is not changed automatically."
    )
    st.code(
        'python -m app.setup_database --database data/shield-v2.db\n'
        '$env:UG_IENABLER_SHIELD_DATABASE = (Resolve-Path .\\data\\shield-v2.db).Path\n'
        'python -m streamlit run dashboard.py --server.address 127.0.0.1',
        language="powershell",
    )
    st.stop()
except (StorageError, OSError):
    st.error("The local simulated-data database could not be prepared. Check its folder permissions.")
    st.stop()

st.caption("All counts, charts, alerts, and investigation records below are SIMULATED.")

st.subheader("SIMULATED additional-rule preview (v1–v4)")
st.warning(
    "Preview only: paste fictional events for exactly one contract version. "
    "The events and resulting alerts stay in memory and are not saved to the schema-v2 database."
)
st.caption(
    "Do not paste production logs, credentials, tokens, cookies, IP addresses, or personal records. "
    "The selected contract is dispatched independently; event schemas are never mixed."
)
additional_contract = st.selectbox(
    "Additional event contract",
    options=["v1", "v2", "v3", "v4"],
    key="additional_preview_contract",
)
additional_events_json = st.text_area(
    "Synthetic event batch (JSON array)",
    height=180,
    placeholder='[{"event_id":"SIM-...","event_type":"..."}]',
    key="additional_preview_events",
)
additional_baseline_json = ""
if additional_contract == "v2":
    additional_baseline_json = st.text_area(
        "Fictional v2 baseline (JSON object)",
        height=120,
        placeholder='{"...":"..."}',
        key="additional_preview_baseline",
    )
if st.button("Run additional-rule preview", key="run_additional_rule_preview"):
    try:
        parsed_events = json.loads(additional_events_json)
        if not isinstance(parsed_events, list) or not parsed_events:
            raise ValueError("The event batch must be a non-empty JSON array.")
        parsed_baseline = None
        if additional_contract == "v2":
            parsed_baseline = json.loads(additional_baseline_json)
            if not isinstance(parsed_baseline, dict):
                raise ValueError("The v2 baseline must be a JSON object.")
        preview_alerts = detect_additional_rules(
            additional_contract, parsed_events, baseline=parsed_baseline
        )
        st.session_state["additional_preview_rows"] = build_additional_triage_rows(preview_alerts)
        st.session_state["additional_preview_error"] = None
    except (ValueError, TypeError, json.JSONDecodeError, AdditionalAlertTriageError) as error:
        st.session_state["additional_preview_rows"] = None
        st.session_state["additional_preview_error"] = type(error).__name__
    except Exception as error:
        st.session_state["additional_preview_rows"] = None
        st.session_state["additional_preview_error"] = type(error).__name__

additional_preview_error = st.session_state.get("additional_preview_error")
if additional_preview_error:
    st.error(
        f"The synthetic preview was rejected ({additional_preview_error}). "
        "Check the selected contract and required fields; no records were saved."
    )
additional_preview_rows = st.session_state.get("additional_preview_rows")
if additional_preview_rows is not None:
    if additional_preview_rows:
        st.write(f"**Advisory alerts:** {len(additional_preview_rows)}")
        st.dataframe(
            [
                {key: row[key] for key in (
                    "rule_id", "priority", "contract_version", "severity",
                    "detection_timestamp", "related_event_count",
                    "review_guidance", "message",
                )}
                for row in additional_preview_rows
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No additional-rule alerts were emitted for this synthetic batch.")


if st.button("Generate and process fictional test events", type="primary"):
    try:
        generated_events, generated_alerts = generate_and_store_sample_batch(database_path)
        original_batches = st.session_state.setdefault("original_event_batches", {})
        for generated_alert in generated_alerts:
            original_batches[generated_alert["alert_id"]] = [dict(event) for event in generated_events]
        st.session_state["save_feedback"] = (
            f"Saved {len(generated_events)} simulated events and "
            f"{len(generated_alerts)} simulated alerts."
        )
        st.rerun()
    except ValueError:
        st.error("The simulated batch was invalid and was not saved. No event details were displayed.")
    except StorageError as error:
        if "conflict" in str(error).casefold():
            st.error("The batch conflicted with stored IDs and was not saved. Generate a new batch and retry.")
        else:
            st.error("The batch could not be saved. The transaction was rolled back; check local database access.")

save_feedback = st.session_state.pop("save_feedback", None)
if save_feedback:
    st.success(save_feedback)

try:
    stored_events, stored_alerts = load_dashboard_records(database_path)
except StorageError:
    st.error("Stored simulated records could not be read from the local database.")
    st.stop()

# The storage layer accepts only validated simulated events; keep the display filter
# explicit as an additional guard and a visible guarantee for dashboard viewers.
events = [event for event in stored_events if event.get("simulated") == 1]
alerts, excluded_alert_count = verified_simulated_alerts(stored_alerts, stored_events)
if excluded_alert_count:
    st.warning(
        f"{excluded_alert_count} alert record(s) were excluded because their simulated event relationships could not be verified."
    )

event_total, alert_total = st.columns(2)
event_total.metric("Total simulated events", len(events))
alert_total.metric("Total simulated alerts", len(alerts))

st.subheader("SIMULATED alert severity breakdown")
severity_rows = [
    {"severity": severity.title(), "alerts": count}
    for severity, count in severity_totals(alerts).items()
]
st.bar_chart(severity_rows, x="severity", y="alerts")

st.subheader("SIMULATED historical activity")
activity_rows, skipped_timestamp_count = daily_activity(events, alerts)
if skipped_timestamp_count:
    st.warning(
        f"{skipped_timestamp_count} record(s) with missing, malformed, or timezone-free timestamps were skipped in historical activity."
    )
if activity_rows:
    st.line_chart(activity_rows, x="date", y=["events", "alerts"])
else:
    st.info("No simulated activity is stored yet. Use the button above to create a sample batch.")

st.subheader("SIMULATED rule guide")
st.caption("These explainable rules describe fictional test patterns, not verified vulnerabilities or real incidents.")
for rule_id, rule in RULE_CATALOGUE.items():
    with st.expander(f"{rule_id} — {rule['name']}"):
        st.write(f"**What it detects:** {rule['detects']}")
        st.write(f"**Contributing event types:** {', '.join(rule['event_types'])}")
        if rule["threshold"] is not None:
            st.write(
                f"**Default condition:** at least {rule['threshold']} qualifying events/accounts "
                f"within {rule['window_seconds']} seconds."
            )
        st.write(f"**Default severity:** {rule['severity'].title()}")
        st.write(f"**Grouping and selection:** {rule['grouping']}")
        st.write(f"**Interpretation:** {rule['meaning']}")
        st.info(rule["does_not_prove"])

st.subheader("SIMULATED evaluation")
st.warning(
    "This fixed, authored scenario set contains fictional data only. Its metrics do not measure "
    "real-world UG/iEnabler effectiveness or establish that any real vulnerability exists."
)
if st.button("Run fixed fictional evaluation", key="run_fixed_evaluation"):
    try:
        st.session_state["fixed_evaluation_report"] = run_fixed_evaluation()
    except Exception as error:
        # This is an unexpected harness-level failure, distinct from detector
        # exceptions that the report identifies by scenario and rule.
        st.session_state["fixed_evaluation_error"] = type(error).__name__
        st.session_state.pop("fixed_evaluation_report", None)

evaluation_error = st.session_state.pop("fixed_evaluation_error", None)
if evaluation_error:
    st.error(f"The evaluation harness could not complete ({evaluation_error}). No evaluation data was saved.")

evaluation_report = st.session_state.get("fixed_evaluation_report")
if evaluation_report is not None:
    evaluation_view = evaluation_view_data(evaluation_report)
    if not evaluation_view["evaluation_complete"]:
        st.error("Evaluation is INCOMPLETE. Exception-affected pairs are excluded from metrics.")
    elif evaluation_view["passed"]:
        st.success("Evaluation completed and all fixed scenario expectations matched.")
    else:
        st.error("Evaluation completed, but one or more fixed scenario expectations failed.")
    st.write(
        f"Scenarios: {evaluation_view['scenario_count']} · "
        f"expected alerts: {evaluation_view['expected_alert_count']} · "
        f"actual alerts: {evaluation_view['actual_alert_count']}"
    )

    st.markdown("**Scenario-level metrics** — each scenario/rule pair is one observation; "
                "true negatives apply only to this authored catalogue.")
    st.dataframe(evaluation_view["scenario_level_per_rule"], use_container_width=True, hide_index=True)
    st.write("Overall scenario-level metrics:", evaluation_view["scenario_level_overall"])

    st.markdown("**Alert-level metrics** — expected alerts are matched one-to-one; extra and missing alerts are counted separately.")
    st.dataframe(evaluation_view["alert_level_per_rule"], use_container_width=True, hide_index=True)
    st.write("Overall alert-level metrics:", evaluation_view["alert_level_overall"])

    invalid_checks = evaluation_view["invalid_input_checks"]
    st.markdown("**Invalid-input checks** — reported separately from detection metrics.")
    st.write(f"{invalid_checks['passed']}/{invalid_checks['total']} rejected as expected; "
             f"{invalid_checks['failed']} failed.")

    if evaluation_view["exceptions"]:
        st.markdown("**Unexpected detector exceptions**")
        st.dataframe(evaluation_view["exceptions"], use_container_width=True, hide_index=True)

    with st.expander("Fixed scenario outcomes"):
        st.dataframe(evaluation_view["scenario_rows"], use_container_width=True, hide_index=True)

st.subheader("SIMULATED alert investigation")
if alerts:
    alert_by_id = {alert["alert_id"]: alert for alert in alerts}
    explanation_results = build_alert_explanations(
        alerts,
        stored_events,
        st.session_state.get("original_event_batches", {}),
    )
    explanation_by_id = {
        result["alert_id"]: result
        for result in explanation_results
        if isinstance(result.get("alert_id"), str)
    }
    duplicate_explanation_count = sum(
        result.get("status") == "duplicate" for result in explanation_results
    )
    if duplicate_explanation_count:
        st.warning(
            f"{duplicate_explanation_count} alert record(s) are part of semantic duplicate groups. "
            "No duplicate copy is selected as the genuine record, and explanations are withheld."
        )
    selected_id = st.selectbox(
        "Choose a simulated alert",
        options=list(alert_by_id),
        format_func=lambda alert_id: (
            f"{alert_id} — {alert_by_id[alert_id]['severity'].title()}"
        ),
    )
    selected = alert_by_id[selected_id]
    explanation = explanation_by_id.get(selected_id, {
        "available": False,
        "status": "context_unavailable",
        "reason": "Original detection context is unavailable; stored schema-v2 records do not preserve event-batch membership.",
    })
    st.markdown("**Record label:** `SIMULATED`")
    st.write(f"**Severity:** {selected['severity'].title()}")
    if explanation.get("available"):
        st.write(f"**Rule:** {explanation['rule_id']} — {explanation['rule_name']}")
        st.write(f"**What this rule checks:** {explanation['rule_explanation']}")
        st.write(f"**Why it qualified:** {explanation['qualification']}")
        st.write(f"**Contributor relationship:** {explanation['relationship']}")
        st.info(explanation["interpretation_limit"])
    elif explanation.get("status") == "duplicate":
        st.error(explanation["reason"])
    else:
        st.warning(explanation.get(
            "reason",
            "A replay-based explanation is unavailable for this alert.",
        ))
    st.write(f"**Detection timestamp:** {selected['detection_timestamp']}")
    st.write("**Related event IDs:**")
    st.code("\n".join(selected["related_event_ids"]) or "No related event IDs")

    st.write("**Matching simulated event records:**")
    if explanation.get("available") and explanation["related_events"]:
        st.dataframe(
            [
                {
                    "record label": "SIMULATED",
                    "event ID": event["event_id"],
                    "fictional username": event["username"],
                    "event type": event["event_type"],
                    "simulated source ID": event["simulated_source_id"],
                    "timestamp": event["timestamp"],
                }
                for event in explanation["related_events"]
            ],
            use_container_width=True,
            hide_index=True,
        )
    elif explanation.get("available"):
        st.info("No matching simulated event records were returned for this alert.")
else:
    st.info("No simulated alerts are stored yet. Generate a sample batch to investigate one.")

st.caption("Local-only prototype • SQLite storage • no UG systems, external APIs, or machine learning")
