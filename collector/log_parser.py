import re
from typing import Dict, Optional

SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+(?P<msg>.+)$"
)


def classify_severity(message: str) -> str:
    msg_upper = message.upper()
    if any(k in msg_upper for k in ["DOWN", "FLOOD", "SPOOF", "CRITICAL", "FAIL", "ERROR"]):
        return "Critical"
    if any(k in msg_upper for k in ["WARN", "FLAP", "HIGH", "RETRY"]):
        return "Warning"
    return "Informational"


def parse_syslog(line: str) -> Optional[Dict[str, str]]:
    match = SYSLOG_PATTERN.match(line.strip())
    if not match:
        return None
    data = match.groupdict()
    data["severity"] = classify_severity(data["msg"])
    return data
