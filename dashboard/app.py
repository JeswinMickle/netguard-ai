"""Interactive Streamlit dashboard for NetGuard AI.

Provides two input modes sharing the exact same parsing, translation, and ML
anomaly detection pipeline:
1. Demo Simulator: Generates synthetic Cisco-style syslog lines on demand.
2. File Upload: Accepts exported ``.txt``, ``.log``, or ``.cfg`` files from
   Cisco Packet Tracer labs or live Netmiko captures.
"""

from typing import List

import pandas as pd
import streamlit as st

from collector.log_parser import parse_syslog
from ml_engine.detector import detect_anomalies
from simulator.log_generator import generate_batch
from translator.explainer import explain_syslog


def ingest_raw_lines(lines: List[str]) -> int:
    """Parse raw syslog lines, enrich with explanations, and store in session state.

    Args:
        lines: Iterable of raw log strings from either the simulator or an
            uploaded Packet Tracer/Netmiko export file.

    Returns:
        The number of lines that were successfully parsed and added.
    """
    added = 0
    for line in lines:
        cleaned = line.strip()
        if not cleaned:
            continue
        parsed = parse_syslog(cleaned)
        if parsed:
            insight = explain_syslog(parsed.get("msg", ""))
            parsed["explanation"] = insight["explanation"]
            parsed["recommended_action"] = insight["recommended_action"]
            st.session_state.logs.insert(0, parsed)
            added += 1
    return added


def render_dashboard() -> None:
    """Render the main NetGuard AI monitoring interface."""
    st.set_page_config(page_title="NetGuard AI", layout="wide")
    st.title("NetGuard AI - Network Log Monitor")

    if "logs" not in st.session_state:
        st.session_state.logs = []

    with st.sidebar:
        st.header("Data Source")

        st.subheader("1. Demo Simulator")
        batch_size = st.number_input(
            "Logs to generate", min_value=1, max_value=50, value=10
        )
        if st.button("Generate Logs", type="primary"):
            raw_lines = generate_batch(int(batch_size))
            count = ingest_raw_lines(raw_lines)
            st.success(f"Added {count} simulated events.")

        st.divider()

        st.subheader("2. Upload Lab Export")
        uploaded_file = st.file_uploader(
            "Upload Packet Tracer / Netmiko log (.txt, .log, .cfg)",
            type=["txt", "log", "cfg"],
        )
        if uploaded_file is not None and st.button("Parse Uploaded File"):
            text = uploaded_file.getvalue().decode("utf-8", errors="replace")
            count = ingest_raw_lines(text.splitlines())
            if count > 0:
                st.success(f"Parsed {count} valid syslog events.")
            else:
                st.warning(
                    "No valid syslog lines matched the parser format in this file."
                )

        st.divider()

        if st.button("Clear All Events"):
            st.session_state.logs = []

    if not st.session_state.logs:
        st.info(
            "Use the sidebar to **Generate Logs** (demo mode) or "
            "**Upload a Lab Export** (.txt / .log / .cfg) to begin."
        )
        return

    scored_logs = detect_anomalies(st.session_state.logs)
    df = pd.DataFrame(scored_logs)

    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Total Events", len(df))
    m2.metric("Critical", int((df["severity"] == "Critical").sum()))
    m3.metric("Warning", int((df["severity"] == "Warning").sum()))
    m4.metric("Informational", int((df["severity"] == "Informational").sum()))
    m5.metric("Anomalies", int((df["anomaly_status"] == "Anomaly").sum()))

    st.subheader("Events by Severity")
    st.bar_chart(df["severity"].value_counts())

    severity_filter = st.multiselect(
        "Filter by severity",
        options=["Critical", "Warning", "Informational"],
        default=["Critical", "Warning", "Informational"],
    )
    filtered = df[df["severity"].isin(severity_filter)]

    st.subheader("Parsed Syslog Feed, Explanations & Anomaly Detection")
    st.dataframe(filtered, use_container_width=True)


if __name__ == "__main__":
    render_dashboard()
