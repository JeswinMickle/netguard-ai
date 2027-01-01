"""Unit tests for the CDP neighbor topology parser."""

from collector.topology_parser import build_topology_graph, parse_cdp_neighbors


def test_parse_cdp_neighbors_and_graph():
    """Valid CDP rows should produce link dicts and a connected graph."""
    sample_output = """
Capability Codes: R - Router, T - Trans Bridge, B - Source Route Bridge
Device ID        Local Intrfce     Holdtme    Capability  Platform  Port ID
SW-2             Gig 0/1           140        S I         2960      Gig 0/2
RTR-CORE         Gig 0/24          120        R           2911      Gig 0/0
"""
    links = parse_cdp_neighbors(sample_output, local_device="SW-1")
    assert len(links) == 2
    assert links[0]["source"] == "SW-1"
    assert links[0]["target"] == "SW-2"

    graph = build_topology_graph(links)
    assert set(graph.nodes()) == {"SW-1", "SW-2", "RTR-CORE"}
    assert graph.number_of_edges() == 2
