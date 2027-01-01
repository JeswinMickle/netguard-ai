"""Network topology parser for Cisco CDP neighbor outputs.

Parses plain-text ``show cdp neighbors`` exports (from Packet Tracer labs or
live Netmiko SSH captures) into a directed/undirected NetworkX graph.
"""

import re
from typing import Dict, List

import networkx as nx

# Matches typical CDP table rows, e.g.:
# SW-2   Gig 0/1   140   R S I   2960   Gig 0/2
CDP_LINE_PATTERN = re.compile(
    r"^(?P<neighbor>\S+)\s+"
    r"(?P<local_intf>(?:Gig|Fas|Eth|Ten|Ser|Fa|Gi|Te)\s*\d+(?:/\d+)*)\s+"
    r"(?P<holdtime>\d+)\s+"
    r".+?\s+"
    r"(?P<port_id>(?:Gig|Fas|Eth|Ten|Ser|Fa|Gi|Te)\s*\d+(?:/\d+)*)\s*$",
    re.IGNORECASE,
)


def parse_cdp_neighbors(raw_text: str, local_device: str) -> List[Dict[str, str]]:
    """Extract neighbor link records from ``show cdp neighbors`` output.

    Args:
        raw_text: Raw CLI text output from a Cisco device.
        local_device: Hostname of the device where the command was executed.

    Returns:
        List of link dictionaries with ``source``, ``target``, ``local_intf``,
        and ``remote_intf`` keys.
    """
    links: List[Dict[str, str]] = []
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        match = CDP_LINE_PATTERN.match(stripped)
        if match:
            links.append(
                {
                    "source": local_device.strip(),
                    "target": match.group("neighbor"),
                    "local_intf": match.group("local_intf").replace(" ", ""),
                    "remote_intf": match.group("port_id").replace(" ", ""),
                }
            )
    return links


def build_topology_graph(links: List[Dict[str, str]]) -> nx.Graph:
    """Build a NetworkX graph from parsed CDP neighbor links.

    Args:
        links: List of link dictionaries returned by ``parse_cdp_neighbors``.

    Returns:
        An undirected ``networkx.Graph`` representing devices and connections.
    """
    graph = nx.Graph()
    for link in links:
        graph.add_edge(
            link["source"],
            link["target"],
            label=f"{link['local_intf']} <-> {link['remote_intf']}",
        )
    return graph
