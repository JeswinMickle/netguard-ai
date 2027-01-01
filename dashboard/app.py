"""Interactive Streamlit dashboard for NetGuard AI.

Integrates the full monitoring pipeline:
1. Input Sources: Demo Simulator, Packet Tracer/Netmiko file upload, and live
   Netmiko SSH pull (read-only).
2. Intelligence Layer: Syslog parser, offline plain-English translator, and
   IsolationForest ML anomaly detector.
3. Persistence & Topology: SQLite storage and CDP neighbor graph visualization.
"""

from typing import List

import matplotlib.pyplot as plt
import networkx as nx
import pandas as pd
import streamlit as st

from collector.log_parser import parse_syslog
from collector.netmiko_fetcher import build_device_params, fetch_syslog_lines
from collector.storage import clear_events, load_events, save_events
from collector.topology_parser import build_topology_graph, parse_cdp_neighbors
from ml_engine.detector import detect_anomalies
from simulator.log_generator import generate_batch
from translator.explainer import explain_syslog


def ingest_raw_lines(lines: List[str]) -> int:
    """Parse raw syslog lines, enrich with explanations, and persist to SQLite.

    Args:
        lines: Iterable of raw log strings from the simulator, file upload, or
            a live Netmiko SSH capture.

    Returns:
        The number of valid events parsed and stored.
    """
    batch = []
    for line in lines:
        cleaned = line.strip()
        if not cleaned:
            continue
        parsed = parse_syslog(cleaned)
        if parsed:
            insight = explain_syslog(parsed.get("msg", ""))
            parsed["explanation"] = insight["explanation"]
            parsed["recommended_action"] = insight["recommended_action"]
            batch.append(parsed)

    if batch:
        save_events(batch)
    return len(batch)


def render_topology_tab() -> None:
    """Render the Network Topology tab for CDP neighbor exports."""
    st.subheader("Network Topology Mapper (CDP Neighbors)")
    local_device = st.text_input("Local device hostname", value="SW-1")
    cdp_file = st.file_uploader(
        "Upload 'show cdp neighbors' output (.txt, .log)",
        type=["txt", "log"],
        key="cdp_uploader",
    )

    if cdp_file is None:
        st.info(
            "Upload a Packet Tracer or Netmiko `show cdp neighbors` text export "
            "to generate the device connection graph."
        )
        return

    raw_text = cdp_file.getvalue().decode("utf-8", errors="replace")
    links = parse_cdp_neighbors(raw_text, local_device=local_device)
    if not links:
        st.warning("No matching CDP neighbor rows found in this file.")
        return

    graph = build_topology_graph(links)
    st.success(
        f"Mapped {graph.number_of_nodes()} devices and "
        f"{graph.number_of_edges()} connections."
    )

    fig, ax = plt.subplots(figsize=(8, 4.5))
    pos = nx.spring_layout(graph, seed=42)
    nx.draw(
        graph,
        pos,
        with_labels=True,
        node_color="#4C8BF5",
        node_size=2000,
        font_color="white",
        font_weight="bold",
        edge_color="#666666",
        ax=ax,
    )
    edge_labels = nx.get_edge_attributes(graph, "label")
    nx.draw_networkx_edge_labels(graph, pos, edge_labels=edge_labels, font_size=8, ax=ax)
    st.pyplot(fig)

    st.dataframe(pd.DataFrame(links), use_container_width=True)


def render_dashboard() -> None:
    """Render the main NetGuard AI monitoring interface."""
    st.set_page_config(page_title="NetGuard AI", layout="wide")
    st.title("NetGuard AI - Network Log Monitor & Topology Analyzer")

    with st.sidebar:
        st.header("Data Source")

        st.subheader("1. Demo Simulator")
        batch_size = st.number_input(
            "Logs to generate", min_value=1, max_value=50, value=10
        )
        if st.button("Generate Logs", type="primary"):
            count = ingest_raw_lines(generate_batch(int(batch_size)))
            st.success(f"Saved {count} simulated events to SQLite.")

        st.divider()

        st.subheader("2. Upload Lab Export")
        uploaded_file = st.file_uploader(
            "Upload Packet Tracer / Netmiko log (.txt, .log, .cfg)",
            type=["txt", "log", "cfg"],
            key="log_uploader",
        )
        if uploaded_file is not None and st.button("Parse Uploaded File"):
            text = uploaded_file.getvalue().decode("utf-8", errors="replace")
            count = ingest_raw_lines(text.splitlines())
            if count > 0:
                st.success(f"Parsed and saved {count} syslog events.")
            else:
                st.warning("No valid syslog lines matched the parser format.")

        st.divider()

        st.subheader("3. Live Netmiko SSH Pull")
        host_ip = st.text_input("Device Host / IP", placeholder="192.168.1.1")
        if st.button("Fetch Live Logs via SSH"):
            if not host_ip.strip():
                st.warning("Enter a target device IP or hostname first.")
            else:
                try:
                    params = build_device_params(host=host_ip.strip())
                    lines = fetch_syslog_lines(params)
                    count = ingest_raw_lines(lines)
                    st.success(f"Fetched and saved {count} live events.")
                except Exception as exc:
                    st.error(f"SSH fetch failed: {exc}")

        st.divider()

        if st.button("Clear All Stored Events"):
            clear_events()
            st.success("Database cleared.")

    tab_logs, tab_topology = st.tabs(["Syslog Monitor & AI", "Network Topology"])

    with tab_logs:
        stored_logs = load_events(limit=500)
        if not stored_logs:
            st.info(
                "No events in SQLite yet. Use the sidebar to **Generate Logs**, "
                "**Upload a Lab Export**, or **Fetch Live Logs via SSH**."
            )
        else:
            scored_logs = detect_anomalies(stored_logs)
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

    with tab_topology:
        render_topology_tab()


if __name__ == "__main__":
    render_dashboard()
