#!/usr/bin/env python3
"""FlowSentinel CLI entry point."""

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from db import init_db
from watcher import start_watching
from reporter import print_report

app = typer.Typer(add_completion=False)
console = Console()
VERSION = "1.0.0"


def version_callback(value: bool) -> None:
    """Muestra la versión y sale si se solicita."""
    if value:
        console.print(f"FlowSentinel v{VERSION}")
        raise typer.Exit()


@app.callback()
def main(
    version: bool = typer.Option(
        None,
        "--version",
        callback=version_callback,
        is_eager=True,
        help="Muestra la versión y sale.",
    ),
) -> None:
    """FlowSentinel: correlación de alertas Suricata en tiempo real."""
    pass


@app.command()
def watch(
    eve: Path = typer.Argument(..., help="Ruta al fichero eve.json de Suricata."),
    db: Path = typer.Argument(..., help="Ruta al fichero SQLite de salida."),
    window: int = typer.Option(300, help="Ventana temporal en segundos."),
    threshold: int = typer.Option(5, help="Umbral de alertas para correlación."),
    verbose: bool = typer.Option(False, help="Muestra eventos procesados en vivo."),
) -> None:
    """Vigila el fichero EVE en tiempo real y correlaciona alertas."""
    if not eve.exists():
        console.print(f"[red]Error: El fichero {eve} no existe.[/red]")
        raise typer.Exit(code=1)

    try:
        init_db(db)
        console.print(f"[green]Base de datos inicializada en {db}[/green]")
        console.print(f"Vigilando {eve} (ventana={window}s, umbral={threshold})...")
        start_watching(eve, db, window, threshold, verbose)
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Detenido por el usuario.[/bold yellow]")
    except Exception as exc:
        console.print(f"[red]Error fatal: {exc}[/red]")
        raise typer.Exit(code=1)


@app.command()
def report(
    db: Path = typer.Argument(..., help="Ruta al fichero SQLite."),
    top: int = typer.Option(10, help="Número de correlaciones a mostrar."),
    since: Optional[str] = typer.Option(None, help="Filtro temporal (ISO 8601)."),
) -> None:
    """Genera un informe de correlaciones y alertas recientes."""
    if not db.exists():
        console.print(f"[red]Error: La base de datos {db} no existe.[/red]")
        raise typer.Exit(code=1)

    try:
        print_report(db, top, since)
    except Exception as exc:
        console.print(f"[red]Error al generar el informe: {exc}[/red]")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
