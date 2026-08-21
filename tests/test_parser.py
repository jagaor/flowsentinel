import pytest
from src.parser import parse_line, severity_label, EveEvent


def test_parse_line_alert_full():
    line = '{"timestamp": "2025-04-01T10:00:00.000000+0000", "event_type": "alert", "src_ip": "192.168.1.10", "dest_ip": "10.0.0.5", "proto": "TCP", "alert": {"signature": "ET MALWARE Suspicious", "severity": 1}}'
    event = parse_line(line)
    assert event is not None
    assert event.event_type == 'alert'
    assert event.src_ip == '192.168.1.10'
    assert event.dest_ip == '10.0.0.5'
    assert event.proto == 'TCP'
    assert event.alert_signature == 'ET MALWARE Suspicious'
    assert event.severity == 1


def test_parse_line_dns_event():
    line = '{"timestamp": "2025-04-01T10:00:01.000000+0000", "event_type": "dns", "src_ip": "192.168.1.10", "dest_ip": "8.8.8.8", "proto": "UDP", "dns": {"type": "query"}}'
    event = parse_line(line)
    assert event is not None
    assert event.event_type == 'dns'
    assert event.alert_signature is None
    assert event.severity is None


def test_parse_line_invalid_json():
    line = 'not a json'
    assert parse_line(line) is None


def test_parse_line_missing_timestamp():
    line = '{"event_type": "alert", "src_ip": "192.168.1.10", "dest_ip": "10.0.0.5", "proto": "TCP", "alert": {"signature": "Test", "severity": 2}}'
    assert parse_line(line) is None


def test_severity_label_valid_values():
    assert severity_label(1) == 'CRITICAL'
    assert severity_label(2) == 'HIGH'
    assert severity_label(3) == 'MEDIUM'
    assert severity_label(4) == 'LOW'


def test_severity_label_out_of_range():
    assert severity_label(5) == 'UNKNOWN'
    assert severity_label(0) == 'UNKNOWN'
