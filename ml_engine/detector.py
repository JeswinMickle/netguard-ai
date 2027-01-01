"""Machine learning anomaly detection module for NetGuard AI.

Uses scikit-learn's IsolationForest to flag unusual network events based on
encoded severity level and message length/host frequency features. Works
completely offline with no external API dependencies.
"""

from typing import Dict, List

import pandas as pd
from sklearn.ensemble import IsolationForest

SEVERITY_SCORE: Dict[str, int] = {
    "Informational": 0,
    "Warning": 1,
    "Critical": 2,
}


def detect_anomalies(
    events: List[Dict[str, object]],
    contamination: float = 0.2,
    min_samples: int = 5,
) -> List[Dict[str, object]]:
    """Score parsed syslog events and tag potential anomalies.

    Args:
        events: List of parsed syslog dictionaries (each containing at least
            ``host``, ``severity``, and ``msg`` keys).
        contamination: Expected proportion of anomalies in the batch (default 0.2).
        min_samples: Minimum number of events required before fitting the model.
            Below this threshold, events are marked as ``"Normal"`` to avoid
            noisy predictions on tiny batches.

    Returns:
        A new list of event dictionaries with an added ``anomaly_status`` key
        (``"Anomaly"`` or ``"Normal"``).
    """
    if not events:
        return []

    # Avoid fitting IsolationForest on tiny batches where every point looks odd.
    if len(events) < min_samples:
        return [{**event, "anomaly_status": "Normal"} for event in events]

    df = pd.DataFrame(events)

    # Numeric feature matrix: severity weight, message length, and host count.
    host_counts = df["host"].value_counts()
    features = pd.DataFrame(
        {
            "severity_score": df["severity"].map(SEVERITY_SCORE).fillna(1),
            "msg_length": df["msg"].astype(str).str.len(),
            "host_frequency": df["host"].map(host_counts).fillna(1),
        }
    )

    model = IsolationForest(
        contamination=contamination,
        random_state=42,
    )
    preds = model.fit_predict(features)

    # IsolationForest returns -1 for anomalies and 1 for normal observations.
    return [
        {**event, "anomaly_status": "Anomaly" if int(pred) == -1 else "Normal"}
        for event, pred in zip(events, preds)
    ]
