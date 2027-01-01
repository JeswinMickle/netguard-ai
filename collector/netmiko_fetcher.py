"""Live network device data collector powered by Netmiko.

This module connects to physical or emulated network devices (e.g., Cisco IOS,
GNS3, EVE-NG, Containerlab) over SSH to pull read-only operational outputs such
as syslogs, interface status, and neighbor tables.

Note:
    Credentials should never be hardcoded. Set environment variables such as
    ``NET_USER`` and ``NET_PASS`` (or pass them via a local ``.env`` file
    ignored by Git).
"""

import os
from typing import Dict, List, Optional

from netmiko import ConnectHandler


def build_device_params(
    host: str,
    username: Optional[str] = None,
    password: Optional[str] = None,
    device_type: str = "cisco_ios",
    port: int = 22,
    secret: Optional[str] = None,
) -> Dict[str, object]:
    """Build a Netmiko connection dictionary from arguments or env vars.

    Args:
        host: IP address or hostname of the target network device.
        username: SSH username. Falls back to the ``NET_USER`` env var.
        password: SSH password. Falls back to the ``NET_PASS`` env var.
        device_type: Netmiko platform identifier (default: ``"cisco_ios"``).
        port: SSH port number (default: ``22``).
        secret: Optional enable password. Falls back to ``NET_SECRET``.

    Returns:
        A dictionary ready to be unpacked into ``netmiko.ConnectHandler``.

    Raises:
        ValueError: If ``username`` or ``password`` is missing after checking
            both arguments and environment variables.
    """
    resolved_user = username or os.getenv("NET_USER")
    resolved_pass = password or os.getenv("NET_PASS")
    resolved_secret = secret or os.getenv("NET_SECRET")

    if not resolved_user or not resolved_pass:
        raise ValueError(
            "Missing SSH credentials. Pass username/password or set "
            "NET_USER and NET_PASS environment variables."
        )

    params: Dict[str, object] = {
        "device_type": device_type,
        "host": host,
        "username": resolved_user,
        "password": resolved_pass,
        "port": port,
    }
    if resolved_secret:
        params["secret"] = resolved_secret
    return params


def fetch_show_commands(
    device_params: Dict[str, object],
    commands: Optional[List[str]] = None,
) -> Dict[str, str]:
    """Execute read-only ``show`` commands on a remote device via SSH.

    Args:
        device_params: Connection dictionary built by ``build_device_params``.
        commands: List of CLI commands to execute. Defaults to common
            monitoring commands (``show logging``, ``show ip interface brief``,
            and ``show cdp neighbors``).

    Returns:
        Mapping of each executed command string to its raw CLI text output.
    """
    target_commands = commands or [
        "show logging",
        "show ip interface brief",
        "show cdp neighbors",
    ]

    results: Dict[str, str] = {}
    # Context manager guarantees the SSH session closes cleanly even on error.
    with ConnectHandler(**device_params) as conn:
        if "secret" in device_params:
            conn.enable()
        for cmd in target_commands:
            results[cmd] = conn.send_command(cmd)

    return results


def fetch_syslog_lines(device_params: Dict[str, object]) -> List[str]:
    """Fetch ``show logging`` output from a device as individual lines.

    Args:
        device_params: Connection dictionary built by ``build_device_params``.

    Returns:
        A list of stripped, non-empty syslog lines ready for ``parse_syslog``.
    """
    output = fetch_show_commands(device_params, commands=["show logging"])
    raw_text = output.get("show logging", "")
    return [line.strip() for line in raw_text.splitlines() if line.strip()]
