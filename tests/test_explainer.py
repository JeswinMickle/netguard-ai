"""Unit tests for the plain-English syslog translator."""

from translator.explainer import explain_syslog


def test_explain_known_critical_event():
    """ARP spoof logs should return a clear security explanation and action."""
    result = explain_syslog(
        "%SEC-2-ARP_SPOOF: Potential ARP spoofing detected on VLAN 20"
    )
    assert "ARP" in result["explanation"]
    assert "show ip arp" in result["recommended_action"]


def test_explain_known_info_event():
    """Normal client connections should map to a benign explanation."""
    result = explain_syslog("Client IoT-12 connected successfully")
    assert "joined the network" in result["explanation"]
    assert "No action required" in result["recommended_action"]


def test_explain_unknown_event():
    """Unrecognized logs should fall back cleanly instead of raising errors."""
    result = explain_syslog("Something totally unexpected happened")
    assert "Unrecognized" in result["explanation"]
