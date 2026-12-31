import pytest
from collector.log_parser import parse_log_line

def test_critical_line():
    line = "CRITICAL: This is a critical message"
    result = parse_log_line(line)
    assert result == {"level": "CRITICAL", "message": "This is a critical message"}

def test_informational_line():
    line = "INFO: This is an informational message"
    result = parse_log_line(line)
    assert result == {"level": "INFO", "message": "This is an informational message"}

def test_malformed_line():
    line = "This is a malformed line"
    result = parse_log_line(line)
    assert result is None
