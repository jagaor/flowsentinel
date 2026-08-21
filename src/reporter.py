#!/usr/bin/env python3
"""Generador de informes CLI con Rich."""

from __future__ import annotations

from typing import Optional

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from db import query_recent_alerts, query_top_correlations

console = Console()


def print_report(db_path: str, top: int = 10, since: Optional[str] = None) -> None:
    """
    Imprime un informe de correlaciones y alertas recientes.

    Args:
        db_path: Ruta al fichero SQLite.
        top: Número máximo de correlaciones a mostrar.
        since: Filtro temporal opcional (formato ISO).
    """
    # Obtener datos de la base de datos
    correlations = query_top_correlations(db_path, limit=top, since=since)
    alerts = query_recent_alerts(db_path, limit=20, since=since)

    # Si no hay datos, mostrar panel informativo
    if not correlations and not alerts:
        console.print(Panel(
            "[bold yellow]No hay datos disponibles.[/bold yellow]\n"
            "Ejecuta primero el comando 'watch' para recolectar alertas.",
            title="FlowSentinel Report",
            border_style="yellow"
        ))
        return

    # Tabla de correlaciones
    if correlations:
        corr_table = Table(title="Top Correlaciones", show_lines=True)
        corr_table.add_column("Rank", style="cyan", no_wrap=True)
        corr_table.add_column("Source IP", style="magenta")
        corr_table.add_column("Alert Count", justify="right", style="green")
        corr_table.add_column("Severity", style="yellow")
        corr_table.add_column("Last Seen", style="blue")
        corr_table.add_column("Status", style="bold")

        for i, row in enumerate(correlations, start=1):
            last_seen = row["last_seen"]
            # Determinar estado según antigüedad (10 minutos)
            status = "ACTIVE" if last_seen > (datetime.now() - timedelta(minutes=10)).isoformat() else "STALE"
            corr_table.add_row(
                str(i),
                row["src_ip"],
                str(row["alert_count"]),
                row["severity_label"],
                last_seen,
                status
            )
        console.print(corr_table)
        console.print()  # separación entre tablas

    # Tabla de alertas recientes
    if alerts:
        alert_table = Table(title="Alertas Recientes", show_lines=True)
        alert_table.add_column("Timestamp", style="cyan", no_wrap=True)
        alert_table.add_column("Src IP", style="magenta")
        alert_table.add_column("Dest IP", style="magenta")
        alert_table.add_column("Signature", style="green")
        alert_table.add_column("Severity", style="yellow")

        for alert in alerts:
            alert_table.add_row(
                alert["timestamp"],
                alert["src_ip"],
                alert["dest_ip"],
                alert["signature"],
                alert["severity"]
            )
        console.print(alert_table)


from datetime import datetime, timedelta
