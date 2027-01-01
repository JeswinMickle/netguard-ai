from collector.log_parser import parse_syslog


def test_parse_syslog_critical():
    raw = "Dec 31 10:15:01 SW-1 %LINK-3-UPDOWN: Interface Gi0/4, changed state to down"
    parsed = parse_syslog(raw)
    assert parsed is not None
    assert parsed["host"] == "SW-1"
    assert parsed["severity"] == "Critical"


def test_parse_syslog_info():
    raw = "Dec 31 10:15:05 AP-1 Client IoT-04 connected successfully"
    parsed = parse_syslog(raw)
    assert parsed is not None
    assert parsed["severity"] == "Informational"


def test_parse_syslog_malformed():
    assert parse_syslog("not a valid syslog line") is None
