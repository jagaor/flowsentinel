#!/usr/bin/env python3
"""Módulo de persistencia SQLite para FlowSentinel.

Este módulo encapsula toda la lógica de acceso a la base de datos SQLite
utilizando únicamente la biblioteca estándar `sqlite3`. Proporciona funciones
para inicializar el esquema, insertar alertas, eventos de contexto y grupos de
correlación, así como consultas para el modo reporte.
"""

import json
import sqlite3
from typing import Optional

from parser import EveEvent
from enricher import ContextRecord
from correlator import CorrelationHit


def init_db(db_path: str) -> sqlite3.Connection:
    """Crea la base de datos y las tablas si no existen.

    Args:
        db_path: Ruta al fichero SQLite. Si no existe, se crea.

    Returns:
        Conexión SQLite activa con `row_factory` configurado para devolver
        diccionarios en las consultas.
    """
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    # Tabla de alertas individuales de Suricata
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            dest_ip TEXT NOT NULL,
            src_port INTEGER,
            dest_port INTEGER,
            proto TEXT,
            signature TEXT,
            severity INTEGER,
            category TEXT
        )
    """)

    # Tabla de eventos de contexto (DNS, HTTP, TLS) asociados a IPs
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS context_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            src_ip TEXT NOT NULL,
            event_type TEXT NOT NULL,
            detail TEXT
        )
    """)

    # Tabla de grupos de correlación (IPs que superan el umbral)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS correlation_groups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip TEXT NOT NULL,
            alert_count INTEGER NOT NULL,
            window_seconds INTEGER NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            signatures TEXT
        )
    """)

    conn.commit()
    return conn


def insert_alert(conn: sqlite3.Connection, event: EveEvent) -> None:
    """Inserta una alerta individual en la tabla `alerts`.

    Args:
        conn: Conexión SQLite activa.
        event: Evento EveEvent normalizado procedente del parser.
    """
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO alerts (
            timestamp, src_ip, dest_ip, src_port, dest_port,
            proto, signature, severity, category
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.timestamp,
            event.src_ip,
            event.dest_ip,
            event.src_port,
            event.dest_port,
            event.proto,
            event.alert_signature,
            event.severity,
            event.category
        )
    )
    conn.commit()


def insert_context(conn: sqlite3.Connection, record: ContextRecord) -> None:
    """Inserta un evento de contexto en la tabla `context_events`.

    Args:
        conn: Conexión SQLite activa.
        record: ContextRecord generado por el enriquecedor.
    """
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO context_events (timestamp, src_ip, event_type, detail)
        VALUES (?, ?, ?, ?)
        """,
        (record.timestamp, record.src_ip, record.event_type, record.detail)
    )
    conn.commit()


def insert_correlation(conn: sqlite3.Connection, hit: CorrelationHit) -> None:
    """Inserta un grupo de correlación en la tabla `correlation_groups`.

    Las firmas de las alertas se serializan como JSON string para almacenarlas
    en una única columna TEXT.

    Args:
        conn: Conexión SQLite activa.
        hit: CorrelationHit generado por el correlador.
    """
    signatures_json = json.dumps(hit.signatures)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO correlation_groups (
            src_ip, alert_count, window_seconds,
            first_seen, last_seen, signatures
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            hit.src_ip,
            hit.alert_count,
            hit.window_seconds,
            hit.first_seen,
            hit.last_seen,
            signatures_json
        )
    )
    conn.commit()


def query_top_correlations(
    conn: sqlite3.Connection,
    top: int = 10,
    since: Optional[str] = None
) -> list[dict]:
    """Devuelve los grupos de correlación con mayor número de alertas.

    Args:
        conn: Conexión SQLite activa.
        top: Número máximo de grupos a devolver.
        since: Filtro opcional por `last_seen` (formato ISO). Si se especifica,
            solo se devuelven grupos con `last_seen >= since`.

    Returns:
        Lista de diccionarios con las columnas de `correlation_groups`.
    """
    cursor = conn.cursor()
    if since:
        cursor.execute(
            """
            SELECT src_ip, alert_count, window_seconds,
                   first_seen, last_seen, signatures
            FROM correlation_groups
            WHERE last_seen >= ?
            ORDER BY alert_count DESC
            LIMIT ?
            """,
            (since, top)
        )
    else:
        cursor.execute(
            """
            SELECT src_ip, alert_count, window_seconds,
                   first_seen, last_seen, signatures
            FROM correlation_groups
            ORDER BY alert_count DESC
            LIMIT ?
            """,
            (top,)
        )
    rows = cursor.fetchall()
    return [dict(row) for row in rows]


def query_recent_alerts(
    conn: sqlite3.Connection,
    limit: int = 50
) -> list[dict]:
    """Devuelve las últimas alertas registradas, ordenadas por timestamp descendente.

    Args:
        conn: Conexión SQLite activa.
        limit: Número máximo de alertas a devolver.

    Returns:
        Lista de diccionarios con las columnas de `alerts`.
    """
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT timestamp, src_ip, dest_ip, src_port, dest_port,
               proto, signature, severity, category
        FROM alerts
        ORDER BY timestamp DESC
        LIMIT ?
        """,
        (limit,)
    )
    rows = cursor.fetchall()
    return [dict(row) for row in rows]
