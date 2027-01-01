import random
from datetime import datetime

HOSTS = ["SW-1", "SW-2", "RTR-CORE", "AP-1", "FW-EDGE"]

LOG_TEMPLATES = [
    "%LINK-3-UPDOWN: Interface Gi0/{port}, changed state to down",
    "%SEC-2-ARP_SPOOF: Potential ARP spoofing detected on VLAN {vlan}",
    "%SYS-4-HIGH_CPU: CPU utilization high at {pct}%",
    "%LINK-4-FLAP: Interface Gi0/{port} flapping detected",
    "Client IoT-{vlan} connected successfully",
    "%SEC-6-AUTH_SUCCESS: User admin authenticated via SSH",
]


def generate_syslog_line() -> str:
    timestamp = datetime.now().strftime("%b %d %H:%M:%S")
    host = random.choice(HOSTS)
    template = random.choice(LOG_TEMPLATES)
    message = template.format(
        port=random.randint(1, 24),
        vlan=random.randint(10, 99),
        pct=random.randint(80, 99),
    )
    return f"{timestamp} {host} {message}"


def generate_batch(count: int = 10) -> list[str]:
    return [generate_syslog_line() for _ in range(count)]
