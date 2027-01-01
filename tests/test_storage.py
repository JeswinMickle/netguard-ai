"""Unit tests for the SQLite persistence layer."""

from collector.storage import clear_events, load_events, save_events


def test_storage_save_load_clear(tmp_path):
    """Saved events should round-trip cleanly and clear without errors."""
    db_file = str(tmp_path / "test_netguard.db")
    sample = [
        {
            "timestamp": "Jan 01 10:00:00",
            "host": "SW-1",
            "severity": "Critical",
            "msg": "%LINK-3-UPDOWN: Interface Gi0/1 changed state to down",
            "explanation": "Interface went down.",
            "recommended_action": "Check cabling.",
        }
    ]

    assert save_events(sample, db_path=db_file) == 1
    loaded = load_events(limit=10, db_path=db_file)
    assert len(loaded) == 1
    assert loaded[0]["host"] == "SW-1"

    clear_events(db_path=db_file)
    assert load_events(limit=10, db_path=db_file) == []
