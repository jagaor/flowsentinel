import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional


@dataclass
class EveEvent:
    """Evento normalizado extraído de una línea del EVE log de Suricata."""
    timestamp: datetime
    event_type: str
    src_ip: str
    dest_ip: str
    src_port: int
    dest_port: int
    proto: str
    alert_signature: Optional[str] = None
    alert_severity: Optional[int] = None
    alert_category: Optional[str] = None
    raw: dict = field(default_factory=dict)


def parse_line(line: str) -> Optional[EveEvent]:
    """
    Parsea una línea del EVE log de Suricata y devuelve un EveEvent.

    Si la línea no es JSON válido o carece de 'timestamp', devuelve None.
    Convierte el timestamp ISO 8601 de Suricata a datetime con timezone.
    """
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None

    # El timestamp es obligatorio para poder correlacionar.
    ts_str = data.get('timestamp')
    if not ts_str:
        return None

    try:
        # Suricata usa formato ISO 8601 con 'Z' como sufijo UTC.
        # Lo reemplazamos por '+00:00' para que fromisoformat lo entienda.
        ts = datetime.fromisoformat(ts_str.replace('Z', '+00:00'))
    except ValueError:
        return None

    event_type = data.get('event_type', '')
    src_ip = data.get('src_ip', '')
    dest_ip = data.get('dest_ip', '')
    src_port = data.get('src_port', 0)
    dest_port = data.get('dest_port', 0)
    proto = data.get('proto', '')

    # Campos de alerta solo presentes cuando event_type == 'alert'.
    alert_signature = None
    alert_severity = None
    alert_category = None
    if event_type == 'alert':
        alert = data.get('alert', {})
        alert_signature = alert.get('signature')
        alert_severity = alert.get('severity')
        alert_category = alert.get('category')

    return EveEvent(
        timestamp=ts,
        event_type=event_type,
        src_ip=src_ip,
        dest_ip=dest_ip,
        src_port=src_port,
        dest_port=dest_port,
        proto=proto,
        alert_signature=alert_signature,
        alert_severity=alert_severity,
        alert_category=alert_category,
        raw=data
    )


def severity_label(n: int) -> str:
    """
    Devuelve la etiqueta textual para un nivel de severidad de Suricata.

    Mapeo: 1 -> CRITICAL, 2 -> HIGH, 3 -> MEDIUM, 4 -> LOW.
    Cualquier otro valor se devuelve como 'UNKNOWN'.
    """
    mapping = {
        1: 'CRITICAL',
        2: 'HIGH',
        3: 'MEDIUM',
        4: 'LOW'
    }
    return mapping.get(n, 'UNKNOWN')
