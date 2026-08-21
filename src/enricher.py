from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Any

from parser import EveEvent


@dataclass
class ContextRecord:
    """Registro de contexto asociado a una IP de origen."""
    src_ip: str
    event_type: str
    detail: str
    timestamp: datetime


def enrich(event: EveEvent) -> Optional[ContextRecord]:
    """
    Enriquece un evento EveEvent extrayendo información contextual
    de los tipos dns, http y tls.

    Args:
        event: Evento normalizado proveniente del parser.

    Returns:
        Un ContextRecord si el evento es enriquecedor, o None si no.
    """
    # Solo procesamos eventos de tipo dns, http o tls
    if event.event_type not in ("dns", "http", "tls"):
        return None

    raw: dict[str, Any] = event.raw
    detail: Optional[str] = None

    if event.event_type == "dns":
        # Extraemos el nombre de dominio consultado
        dns_data = raw.get("dns", {})
        rrname = dns_data.get("rrname")
        if rrname:
            detail = f"dns:{rrname}"

    elif event.event_type == "http":
        # Extraemos hostname y URI de la petición HTTP
        http_data = raw.get("http", {})
        hostname = http_data.get("hostname")
        uri = http_data.get("uri")
        if hostname and uri:
            detail = f"http:{hostname}{uri}"
        elif hostname:
            detail = f"http:{hostname}"

    elif event.event_type == "tls":
        # Extraemos el SNI (Server Name Indication) del handshake TLS
        tls_data = raw.get("tls", {})
        sni = tls_data.get("sni")
        if sni:
            detail = f"tls:{sni}"

    if detail is None:
        return None

    return ContextRecord(
        src_ip=event.src_ip,
        event_type=event.event_type,
        detail=detail,
        timestamp=event.timestamp
    )
