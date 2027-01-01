"""Plain-English syslog translator for NetGuard AI.

Maps common Cisco IOS syslog mnemonics and message patterns into readable
root-cause summaries and recommended troubleshooting actions. Works completely
offline without external API keys.
"""

from typing import Dict

# Ordered lookup table of pattern -> (plain-English explanation, next step).
RULES: Dict[str, tuple[str, str]] = {
    "%LINK-3-UPDOWN": (
        "A network interface changed operational state (typically went down).",
        "Check physical cabling, SFP/port status, and run 'show interfaces status'.",
    ),
    "%SEC-2-ARP_SPOOF": (
        "Possible ARP spoofing/poisoning detected; a device may be impersonating the gateway.",
        "Inspect MAC-to-IP bindings with 'show ip arp' and verify Dynamic ARP Inspection (DAI).",
    ),
    "%SYS-4-HIGH_CPU": (
        "Device CPU utilization is elevated and could slow routing or control-plane traffic.",
        "Run 'show processes cpu sorted' to identify the top consuming process.",
    ),
    "%LINK-4-FLAP": (
        "An interface is repeatedly bouncing up and down, risking unstable links.",
        "Check for duplex mismatches, bad patch cables, or failing transceivers.",
    ),
    "%SEC-6-AUTH_SUCCESS": (
        "An administrator or user successfully authenticated to the device.",
        "No action needed if the login matches an authorized session.",
    ),
    "connected successfully": (
        "A client device joined the network normally.",
        "No action required.",
    ),
}


def explain_syslog(message: str) -> Dict[str, str]:
    """Translate a parsed syslog message into plain English and a suggested action.

    Args:
        message: The ``msg`` field extracted by ``collector.log_parser.parse_syslog``.

    Returns:
        A dictionary containing:
            - ``explanation``: Human-readable summary of what happened.
            - ``recommended_action``: Practical troubleshooting step.
    """
    if not message:
        return {
            "explanation": "No message content was provided.",
            "recommended_action": "Verify the raw log line before parsing.",
        }

    for pattern, (explanation, action) in RULES.items():
        if pattern.lower() in message.lower():
            return {
                "explanation": explanation,
                "recommended_action": action,
            }

    return {
        "explanation": "Unrecognized event pattern; review the raw message text.",
        "recommended_action": "Inspect the device locally or check vendor documentation.",
    }
