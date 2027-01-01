"""Unit tests for the IsolationForest anomaly detector."""

from ml_engine.detector import detect_anomalies


def test_detect_anomalies_empty():
    """Empty input should return an empty list without raising errors."""
    assert detect_anomalies([]) == []


def test_detect_anomalies_small_batch():
    """Batches smaller than min_samples should default safely to Normal."""
    sample = [
        {"host": "SW-1", "severity": "Informational", "msg": "Client connected"},
        {"host": "SW-1", "severity": "Critical", "msg": "Interface down"},
    ]
    result = detect_anomalies(sample, min_samples=5)
    assert len(result) == 2
    assert all(item["anomaly_status"] == "Normal" for item in result)


def test_detect_anomalies_flags_batch():
    """A batch with enough events should assign valid anomaly_status labels."""
    sample = [
        {"host": "SW-1", "severity": "Informational", "msg": "Client IoT-1 connected successfully"}
        for _ in range(8)
    ] + [
        {
            "host": "FW-EDGE",
            "severity": "Critical",
            "msg": "%SEC-2-ARP_SPOOF: Potential ARP spoofing detected on VLAN 99",
        },
        {
            "host": "RTR-CORE",
            "severity": "Critical",
            "msg": "%LINK-3-UPDOWN: Interface Gi0/1, changed state to down",
        },
    ]
    result = detect_anomalies(sample, contamination=0.2, min_samples=5)
    statuses = {item["anomaly_status"] for item in result}
    assert statuses.issubset({"Normal", "Anomaly"})
    assert "Anomaly" in statuses
