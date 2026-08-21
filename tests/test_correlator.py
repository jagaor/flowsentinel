import datetime

import pytest

from src.correlator import Correlator
from src.parser import EveEvent


def make_event(src_ip: str, timestamp: datetime.datetime, signature: str = "Alert") -> EveEvent:
    return EveEvent(
        timestamp=timestamp,
        event_type="alert",
        src_ip=src_ip,
        dest_ip="10.0.0.1",
        alert_signature=signature,
        severity=1,
        proto="TCP",
    )


def test_ingest_below_threshold_returns_none():
    correlator = Correlator(threshold=5, window_seconds=300)
    base_time = datetime.datetime(2025, 1, 1, 12, 0, 0)
    for i in range(4):
        event = make_event("192.168.1.10", base_time + datetime.timedelta(seconds=i))
        assert correlator.ingest(event) is None


def test_ingest_at_threshold_returns_correlation_hit():
    correlator = Correlator(threshold=3, window_seconds=300)
    base_time = datetime.datetime(2025, 1, 1, 12, 0, 0)
    signatures = ["S1", "S2", "S3"]
    for i, sig in enumerate(signatures):
        event = make_event("192.168.1.20", base_time + datetime.timedelta(seconds=i), sig)
        result = correlator.ingest(event)
        if i < 2:
            assert result is None
        else:
            assert result is not None
            assert result.src_ip == "192.168.1.20"
            assert result.alert_count == 3
            assert result.signatures == signatures


def test_ingest_outside_window_does_not_trigger():
    correlator = Correlator(threshold=3, window_seconds=300)
    base_time = datetime.datetime(2025, 1, 1, 12, 0, 0)
    # Two events inside window, one very old (outside window)
    correlator.ingest(make_event("192.168.1.30", base_time))
    correlator.ingest(make_event("192.168.1.30", base_time + datetime.timedelta(seconds=1)))
    old_event = make_event("192.168.1.30", base_time - datetime.timedelta(seconds=window_seconds + 1))
    assert correlator.ingest(old_event) is None


def test_ingest_different_src_ip_do_not_mix():
    correlator = Correlator(threshold=2, window_seconds=300)
    base_time = datetime.datetime(2025, 1, 1, 12, 0, 0)
    correlator.ingest(make_event("192.168.1.40", base_time, "A"))
    correlator.ingest(make_event("192.168.1.41", base_time, "B"))
    # Second event for first IP triggers hit
    result = correlator.ingest(make_event("192.168.1.40", base_time + datetime.timedelta(seconds=1), "C"))
    assert result is not None
    assert result.src_ip == "192.168.1.40"
    assert result.signatures == ["A", "C"]


def test_flush_expired_cleans_empty_buckets():
    correlator = Correlator(threshold=5, window_seconds=300)
    base_time = datetime.datetime(2025, 1, 1, 12, 0, 0)
    # Add one event, then simulate time passing
    correlator.ingest(make_event("192.168.1.50", base_time))
    assert "192.168.1.50" in correlator._buckets
    # Manually set the bucket's last_seen to an old time
    correlator._buckets["192.168.1.50"].last_seen = base_time - datetime.timedelta(seconds=301)
    correlator.flush_expired(current_time=base_time)
    assert "192.168.1.50" not in correlator._buckets
