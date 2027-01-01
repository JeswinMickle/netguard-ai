"""Unit tests for the Netmiko live device collector.

Uses mocking so tests run cleanly in GitHub Actions CI and local laptops
without requiring SSH access to physical network hardware.
"""

from unittest.mock import MagicMock, patch

import pytest

from collector.netmiko_fetcher import build_device_params, fetch_syslog_lines


def test_build_device_params_explicit():
    """Explicit credentials should populate the Netmiko dictionary properly."""
    params = build_device_params(
        host="10.0.0.1",
        username="admin",
        password="secret-password",
    )
    assert params["host"] == "10.0.0.1"
    assert params["device_type"] == "cisco_ios"
    assert params["username"] == "admin"
    assert params["password"] == "secret-password"
    assert params["port"] == 22


def test_build_device_params_missing_creds(monkeypatch):
    """Missing credentials must raise ValueError instead of failing silently."""
    monkeypatch.delenv("NET_USER", raising=False)
    monkeypatch.delenv("NET_PASS", raising=False)
    with pytest.raises(ValueError, match="Missing SSH credentials"):
        build_device_params(host="10.0.0.1")


@patch("collector.netmiko_fetcher.ConnectHandler")
def test_fetch_syslog_lines_mocked(mock_connect):
    """Mocked SSH session should return stripped, non-empty syslog lines."""
    mock_conn = MagicMock()
    mock_conn.send_command.return_value = (
        "Jan 01 10:00:00 SW-1 %LINK-3-UPDOWN: Interface Gi0/1 changed state to down\n"
        "\n"
        "Jan 01 10:00:05 SW-1 Client IoT-10 connected successfully\n"
    )
    mock_connect.return_value.__enter__.return_value = mock_conn

    params = build_device_params("10.0.0.1", "admin", "pw")
    lines = fetch_syslog_lines(params)

    assert len(lines) == 2
    assert "SW-1" in lines[0]
    mock_conn.send_command.assert_called_once_with("show logging")
