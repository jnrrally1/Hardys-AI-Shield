"""Local Streamlit dashboard for simulated UG iEnabler AI Shield data."""

import streamlit as st

from app.dashboard_data import (
    FreshDatabaseRequired,
    configured_dashboard_database_path,
    daily_activity,
    event_records_for_alert,
    load_dashboard_records,
    prepare_dashboard_database,
    severity_totals,
    generate_and_store_sample_batch,
    verified_simulated_alerts,
)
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

if st.button("Generate and process fictional test events", type="primary"):
    try:
        generated_events, generated_alerts = generate_and_store_sample_batch(database_path)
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

st.subheader("SIMULATED alert investigation")
if alerts:
    alert_by_id = {alert["alert_id"]: alert for alert in alerts}
    selected_id = st.selectbox(
        "Choose a simulated alert",
        options=list(alert_by_id),
        format_func=lambda alert_id: (
            f"{alert_id} — {alert_by_id[alert_id]['severity'].title()}"
        ),
    )
    selected = alert_by_id[selected_id]
    st.markdown("**Record label:** `SIMULATED`")
    st.write(f"**Severity:** {selected['severity'].title()}")
    st.write(f"**Rule ID:** {selected['rule_id']}")
    if selected.get("description"):
        st.write(f"**Simulated finding:** {selected['description']}")
    if selected["rule_id"] == "AUTH-002":
        st.write(f"**Distinct fictional accounts:** {selected['distinct_account_count']}")
    st.write(f"**Detection timestamp:** {selected['detection_timestamp']}")
    st.write("**Related event IDs:**")
    st.code("\n".join(selected["related_event_ids"]) or "No related event IDs")

    related = event_records_for_alert(selected, events)
    st.write("**Matching simulated event records:**")
    if related:
        st.dataframe(
            [
                {
                    "record label": "SIMULATED",
                    "event ID": event["event_id"],
                    "event type": event["event_type"],
                    "simulated source ID": event["simulated_source_id"],
                    "timestamp": event["timestamp"],
                }
                for event in related
            ],
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No matching simulated event records were returned for this alert.")
else:
    st.info("No simulated alerts are stored yet. Generate a sample batch to investigate one.")

st.caption("Local-only prototype • SQLite storage • no UG systems, external APIs, or machine learning")
