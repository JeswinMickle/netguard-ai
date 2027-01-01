from collector.log_parser import parse_syslog
from simulator.log_generator import generate_batch, generate_syslog_line


def test_generate_syslog_line_parses():
    line = generate_syslog_line()
    parsed = parse_syslog(line)
    assert parsed is not None
    assert parsed["severity"] in {"Critical", "Warning", "Informational"}


def test_generate_batch_count():
    batch = generate_batch(5)
    assert len(batch) == 5
    assert all(parse_syslog(line) is not None for line in batch)
