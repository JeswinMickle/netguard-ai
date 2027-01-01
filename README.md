# NetGuard AI

An end-to-end network monitoring, syslog analysis, and topology visualization tool built with Python, Streamlit, scikit-learn, NetworkX, SQLite, and Netmiko.

## Features

- **Three Data Input Modes**
  - **Demo Simulator (`simulator/log_generator.py`):** Generates synthetic Cisco IOS-style syslog events across virtual devices (`SW-1`, `SW-2`, `RTR-CORE`, `AP-1`, `FW-EDGE`).
  - **Lab Export Upload (`dashboard/app.py`):** Accepts `.txt`, `.log`, and `.cfg` files exported from Cisco Packet Tracer labs.
  - **Live SSH Collector (`collector/netmiko_fetcher.py`):** Uses Netmiko to pull read-only `show` commands from physical or emulated devices (GNS3, EVE-NG, Containerlab) using environment-variable credentials.
- **Syslog Parsing & Triage (`collector/log_parser.py`):** Extracts timestamps, hosts, and messages, classifying events as Critical, Warning, or Informational.
- **Offline Plain-English Translator (`translator/explainer.py`):** Maps cryptic Cisco IOS mnemonics (such as `%SEC-2-ARP_SPOOF`, `%LINK-3-UPDOWN`, `%SYS-4-HIGH_CPU`, and `%LINK-4-FLAP`) into readable explanations and recommended troubleshooting steps.
- **ML Anomaly Detection (`ml_engine/detector.py`):** Uses `IsolationForest` from `scikit-learn` to flag unusual event bursts based on severity weight, message length, and host frequency.
- **Persistent Storage (`collector/storage.py`):** Stores enriched events locally in SQLite (`netguard_logs.db`) so history persists across reloads.
- **Network Topology Mapping (`collector/topology_parser.py`):** Parses `show cdp neighbors` exports into an interactive NetworkX graph rendered inside the dashboard.

## Project Structure

```text
netguard-ai/
├── collector/
│   ├── log_parser.py        # Raw syslog regex parser & severity classifier
│   ├── netmiko_fetcher.py   # Live SSH collector (read-only)
│   ├── storage.py           # SQLite persistence layer
│   └── topology_parser.py   # CDP neighbor parser & NetworkX graph builder
├── dashboard/
│   └── app.py               # Streamlit web UI
├── ml_engine/
│   └── detector.py          # IsolationForest anomaly detector
├── simulator/
│   └── log_generator.py     # Synthetic Cisco syslog generator
├── translator/
│   └── explainer.py         # Offline plain-English alert translator
├── tests/                   # Automated pytest suite
├── .env.example             # Template for Netmiko SSH environment variables
└── requirements.txt
```

## Quick Start (Windows PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Run the test suite
python -m pytest -v

# Launch the dashboard
python -m streamlit run dashboard\app.py
```

Open `http://localhost:8501` in your browser and use the sidebar to generate demo logs, upload exported Packet Tracer files, or pull live logs via SSH.

## Using With Cisco Packet Tracer

Because `.pkt` files use a proprietary binary format, export plain-text data from your lab:
1. **Syslog events:** Copy/export logs from your Packet Tracer Syslog Server (or device console) into a `.txt`/`.log` file and upload it in the **Syslog Monitor & AI** tab.
2. **Topology map:** Run `show cdp neighbors` on a router or switch, save the output as a `.txt` file, and upload it in the **Network Topology** tab.

## Live Network Usage (Netmiko)

Set credentials as environment variables (never commit real secrets):

```powershell
$env:NET_USER = "admin"
$env:NET_PASS = "your_password"
$env:NET_SECRET = "optional_enable_password"
```

Then enter the target device IP in the dashboard sidebar under **3. Live Netmiko SSH Pull**.

## Security Notes

- `.env`, `*.key`, `*.pem`, `secrets.json`, `*.log`, and `*.db` are excluded in `.gitignore`.
- All unit tests mock SSH connections so CI runs safely without real network credentials or hardware.
