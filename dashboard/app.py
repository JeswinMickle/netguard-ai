import pandas as pd
import streamlit as st

from collector.log_parser import parse_syslog
from simulator.log_generator import generate_batch

st.set_page_config(page_title="NetGuard AI", layout="wide")
st.title("NetGuard AI - Network Log Monitor")

if "logs" not in st.session_state:
    st.session_state.logs = []

col1, col2 = st.columns([1, 5])
with col1:
    batch_size = st.number_input("Logs to generate", min_value=1, max_value=50, value=10)
    if st.button("Generate Logs", type="primary"):
        raw_lines = generate_batch(int(batch_size))
        for line in raw_lines:
            parsed = parse_syslog(line)
            if parsed:
                st.session_state.logs.insert(0, parsed)
    if st.button("Clear"):
        st.session_state.logs = []

if not st.session_state.logs:
    st.info("Click **Generate Logs** to simulate incoming network events.")
else:
    df = pd.DataFrame(st.session_state.logs)

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Total Events", len(df))
    m2.metric("Critical", int((df["severity"] == "Critical").sum()))
    m3.metric("Warning", int((df["severity"] == "Warning").sum()))
    m4.metric("Informational", int((df["severity"] == "Informational").sum()))

    st.subheader("Events by Severity")
    st.bar_chart(df["severity"].value_counts())

    severity_filter = st.multiselect(
        "Filter by severity",
        options=["Critical", "Warning", "Informational"],
        default=["Critical", "Warning", "Informational"],
    )
    filtered = df[df["severity"].isin(severity_filter)]

    st.subheader("Parsed Syslog Feed")
    st.dataframe(filtered, use_container_width=True)
