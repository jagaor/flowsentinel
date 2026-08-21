import sqlite3
import pytest
from src.db import init_db, insert_alert, insert_context, insert_correlation, query_recent_alerts, query_top_correlations
from src.parser import EveEvent
from src.enricher import ContextRecord
from src.correlator import CorrelationHit

@pytest.fixture
def db_conn():
    conn = sqlite3.connect(':memory:')
    init_db(conn)
    yield conn
    conn.close()

def test_init_db_creates_tables(db_conn):
    cursor = db_conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
    tables = {row[0] for row in cursor.fetchall()}
    assert {'alerts', 'context_events', 'correlation_groups'} <= tables

def test_insert_alert_and_query_recent(db_conn):
    event = EveEvent(
        timestamp='2025-04-01T10:00:00Z',
        event_type='alert',
        src_ip='192.168.1.1',
        dest_ip='10.0.0.2',
        alert_signature='ET MALWARE Suspicious',
        severity=1,
        proto='TCP'
    )
    insert_alert(db_conn, event)
    alerts = query_recent_alerts(db_conn, since='2025-01-01T00:00:00Z')
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert['src_ip'] == '192.168.1.1'
    assert alert['alert_signature'] == 'ET MALWARE Suspicious'

def test_insert_context(db_conn):
    ctx = ContextRecord(
        src_ip='192.168.1.1',
        event_type='dns',
        timestamp='2025-04-01T10:00:05Z',
        query='example.com'
    )
    insert_context(db_conn, ctx)
    row = db_conn.execute("SELECT * FROM context_events WHERE src_ip=?", ('192.168.1.1',)).fetchone()
    assert row is not None
    assert row[1] == 'dns'  # event_type column

def test_insert_correlation(db_conn):
    hit = CorrelationHit(
        src_ip='192.168.1.1',
        alert_count=5,
        signatures=['ET MALWARE A', 'ET MALWARE B'],
        first_seen='2025-04-01T10:00:00Z',
        last_seen='2025-04-01T10:05:00Z'
    )
    insert_correlation(db_conn, hit)
    row = db_conn.execute("SELECT * FROM correlation_groups WHERE src_ip=?", ('192.168.1.1',)).fetchone()
    assert row is not None
    import json
    signatures = json.loads(row[2])
    assert signatures == ['ET MALWARE A', 'ET MALWARE B']

def test_query_top_correlations_ordering(db_conn):
    hit1 = CorrelationHit(src_ip='10.0.0.1', alert_count=2, signatures=['sig1'], first_seen='2025-04-01T00:00:00Z', last_seen='2025-04-01T00:01:00Z')
    hit2 = CorrelationHit(src_ip='10.0.0.2', alert_count=5, signatures=['sig2'], first_seen='2025-04-01T00:00:00Z', last_seen='2025-04-01T00:01:00Z')
    insert_correlation(db_conn, hit1)
    insert_correlation(db_conn, hit2)
    results = query_top_correlations(db_conn, limit=10)
    assert len(results) == 2
    assert results[0]['src_ip'] == '10.0.0.2'
    assert results[1]['src_ip'] == '10.0.0.1'

def test_query_top_correlations_since_filter(db_conn):
    hit_old = CorrelationHit(src_ip='10.0.0.1', alert_count=3, signatures=['sig1'], first_seen='2025-03-01T00:00:00Z', last_seen='2025-03-01T00:01:00Z')
    hit_new = CorrelationHit(src_ip='10.0.0.2', alert_count=4, signatures=['sig2'], first_seen='2025-04-01T00:00:00Z', last_seen='2025-04-01T00:01:00Z')
    insert_correlation(db_conn, hit_old)
    insert_correlation(db_conn, hit_new)
    results = query_top_correlations(db_conn, since='2025-03-15T00:00:00Z')
    assert len(results) == 1
    assert results[0]['src_ip'] == '10.0.0.2'
