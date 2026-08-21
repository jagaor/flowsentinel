#!/usr/bin/env python3
"""Módulo de monitorización del fichero EVE JSON de Suricata.

Usa watchdog para observar cambios en el fichero eve.json y procesa las
nuevas líneas en tiempo real.
"""

import json
import os
import time
from typing import Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from . import db, enricher, parser, correlator
from .correlator import CorrelationHit
from .enricher import ContextRecord
from .parser import EveEvent


class EveHandler(FileSystemEventHandler):
    """Manejador de eventos del sistema de ficheros para eve.json.

    Mantiene un puntero al final del fichero y lee las líneas nuevas
    cuando se modifica.
    """

    def __init__(self, db_path: str, window: int = 300, threshold: int = 5, verbose: bool = False):
        """Inicializa el manejador.

        Args:
            db_path: Ruta al fichero SQLite.
            window: Ventana temporal en segundos para correlación.
            threshold: Número de alertas para considerar correlación.
            verbose: Si True, muestra información detallada.
        """
        super().__init__()
        self.db_path = db_path
        self.window = window
        self.threshold = threshold
        self.verbose = verbose

        # Inicializa la base de datos
        db.init_db(db_path)

        # Crea el correlador
        self.correlator = correlator.Correlator(window=window, threshold=threshold)

        # Abre el fichero en modo lectura y mueve el puntero al final
        self._fp = None
        self._file_path: Optional[str] = None

    def _open_file(self, path: str):
        """Abre el fichero y posiciona el puntero al final."""
        self._file_path = path
        self._fp = open(path, 'r', encoding='utf-8')
        # seek al final para no releer líneas antiguas
        self._fp.seek(0, os.SEEK_END)

    def on_modified(self, event):
        """Se llama cuando el fichero observado se modifica."""
        if event.is_directory:
            return
        if self._fp is None:
            # Primera modificación: abrir el fichero
            self._open_file(event.src_path)
        elif event.src_path != self._file_path:
            # Si cambia la ruta, abrir el nuevo fichero
            self._fp.close()
            self._open_file(event.src_path)

        self._process_new_lines()

    def _process_new_lines(self):
        """Lee y procesa las líneas nuevas del fichero."""
        while True:
            line = self._fp.readline()
            if not line:
                break
            self._process_line(line)

    def _process_line(self, line: str):
        """Procesa una línea del fichero EVE JSON."""
        # Parsea la línea
        event: Optional[EveEvent] = parser.parse_line(line)
        if event is None:
            return

        # Inserta la alerta en la base de datos
        db.insert_alert(self.db_path, event)

        # Enriquecimiento
        context: Optional[ContextRecord] = enricher.enrich(event)
        if context is not None:
            db.insert_context(self.db_path, context)

        # Correlación
        hit: Optional[CorrelationHit] = self.correlator.ingest(event)
        if hit is not None:
            db.insert_correlation(self.db_path, hit)
            # Mostrar aviso con Rich (aunque no se importa Rich aquí, se podría hacer)
            # Por simplicidad, usamos print, pero en una versión real se usaría Rich
            print(f"[ALERTA] Correlación detectada: {hit.src_ip} con {hit.alert_count} alertas")

        if self.verbose:
            print(f"Evento ingestado: {event.event_type} de {event.src_ip}")

    def stop(self):
        """Cierra el fichero abierto."""
        if self._fp:
            self._fp.close()


def start_watching(eve_path: str, db_path: str, window: int = 300, threshold: int = 5, verbose: bool = False):
    """Inicia la monitorización del fichero eve.json.

    Args:
        eve_path: Ruta al fichero eve.json.
        db_path: Ruta al fichero SQLite.
        window: Ventana temporal en segundos para correlación.
        threshold: Número de alertas para considerar correlación.
        verbose: Si True, muestra información detallada.
    """
    # Crea el manejador
    handler = EveHandler(db_path, window, threshold, verbose)

    # Crea el observer
    observer = Observer()
    # Observa el directorio del fichero, no el fichero directamente
    # para detectar rotaciones o reemplazos
    watch_dir = os.path.dirname(os.path.abspath(eve_path)) or '.'
    observer.schedule(handler, watch_dir, recursive=False)

    # Inicia el observer
    observer.start()
    print(f"Monitorizando {eve_path} (DB: {db_path})")

    try:
        # Bucle principal: espera eventos
        while observer.is_alive():
            observer.join(timeout=1)
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        handler.stop()
        observer.join()
