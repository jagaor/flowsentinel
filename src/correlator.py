from collections import defaultdict
from datetime import datetime, timedelta
from dataclasses import dataclass, field
from typing import Optional, List

from .parser import EveEvent


@dataclass
class CorrelationHit:
    """Representa una correlación detectada para una IP de origen."""
    src_ip: str
    alert_count: int
    window_seconds: int
    first_seen: datetime
    last_seen: datetime
    signatures: List[str] = field(default_factory=list)


class Correlator:
    """Motor de correlación con ventana temporal deslizante."""

    def __init__(self, window_seconds: int = 300, threshold: int = 5):
        """Inicializa el correlador con la ventana y el umbral configurados."""
        self.window_seconds = window_seconds
        self.threshold = threshold
        self._buckets: defaultdict[str, List[EveEvent]] = defaultdict(list)

    def ingest(self, event: EveEvent) -> Optional[CorrelationHit]:
        """Procesa un evento y devuelve un CorrelationHit si se supera el umbral."""
        # Añadir el evento al bucket de su IP de origen
        bucket = self._buckets[event.src_ip]
        bucket.append(event)

        # Calcular el límite temporal de la ventana
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=self.window_seconds)

        # Eliminar eventos antiguos (ventana deslizante)
        bucket[:] = [e for e in bucket if e.timestamp >= cutoff]

        # Si el bucket alcanza el umbral, generar un hit
        if len(bucket) >= self.threshold:
            # Ordenar por timestamp para obtener first_seen y last_seen
            bucket.sort(key=lambda e: e.timestamp)
            first_seen = bucket[0].timestamp
            last_seen = bucket[-1].timestamp
            signatures = [e.alert_signature for e in bucket if e.alert_signature]

            hit = CorrelationHit(
                src_ip=event.src_ip,
                alert_count=len(bucket),
                window_seconds=self.window_seconds,
                first_seen=first_seen,
                last_seen=last_seen,
                signatures=signatures
            )
            return hit

        return None

    def flush_expired(self) -> None:
        """Limpia buckets vacíos o con eventos antiguos para liberar memoria."""
        now = datetime.utcnow()
        cutoff = now - timedelta(seconds=self.window_seconds)
        expired_keys = []

        for ip, bucket in self._buckets.items():
            # Filtrar eventos antiguos
            bucket[:] = [e for e in bucket if e.timestamp >= cutoff]
            # Si el bucket queda vacío, marcarlo para eliminar
            if not bucket:
                expired_keys.append(ip)

        # Eliminar los buckets vacíos
        for ip in expired_keys:
            del self._buckets[ip]
