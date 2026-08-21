![banner](docs/banner.png)

## Arquitectura

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

# FlowSentinel

> 🇬🇧 Read this in [English](README.en.md).

FlowSentinel es una herramienta ligera de correlación de alertas en tiempo real para Suricata. Observa el fichero EVE JSON, correlaciona eventos por IP de origen en una ventana temporal deslizante y persiste tanto alertas individuales como grupos de correlación en una base de datos SQLite local, todo ello desde una interfaz de línea de comandos (CLI) rápida y auditable.

## Badges

![Python](https://img.shields.io/badge/Python-3.11-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Platform](https://img.shields.io/badge/Platform-Linux-lightgrey)

## El problema

Los equipos de SOC (Security Operations Center) que despliegan Suricata en entornos pequeños o aislados a menudo carecen de una capa de correlación ligera que agrupe alertas relacionadas. Las soluciones SIEM completas (como Elasticsearch, Splunk o QRadar) son pesadas, requieren infraestructura adicional y suponen una curva de aprendizaje pronunciada. Como resultado, los analistas se ven obligados a revisar cientos de alertas individuales sin contexto, perdiendo tiempo valioso y dejando pasar patrones de ataque que solo son evidentes cuando se observan en conjunto.

FlowSentinel nace para cubrir ese hueco: proporciona una capa de correlación local, sencilla y sin dependencias externas, que se integra directamente con el flujo EVE JSON de Suricata. Con una instalación mínima y un comando, el analista obtiene una vista priorizada de las actividades sospechosas agrupadas por IP origen, con contexto adicional de eventos DNS, HTTP y TLS.

## Motivación

Soy Javier Garrido Ortiz, ingeniero de ciberseguridad especializado en monitorización de redes. Durante años he trabajado en entornos donde desplegar un SIEM completo era inviable por restricciones de recursos o por políticas de aislamiento. Necesitaba una herramienta que:

- Se ejecutara en un solo nodo sin servicios externos.
- Usara únicamente la biblioteca estándar de Python y un par de utilidades CLI.
- Permitiese auditar toda la actividad mediante una base de datos SQLite fácil de consultar.
- Fuese fácil de extender y de mantener.

FlowSentinel es el resultado de esa necesidad. Lo he diseñado con un enfoque modular y minimalista, pensando en que cualquier analista pueda adaptarlo a su entorno sin fricción.

## Arquitectura

El siguiente diagrama muestra el flujo de datos desde el fichero EVE JSON de Suricata hasta la CLI de consulta.

```
+----------------+     +----------------+     +----------------+     +----------------+     +----------------+
|                |     |                |     |                |     |                |     |                |
|  eve.json      | --> |  Watchdog      | --> |  Parser        | --> |  Correlator    | --> |  SQLite        |
|  (Suricata)    |     |  (monitor)     |     |  (normaliza)   |     |  (agrupa)      |     |  (persistencia)|
|                |     |                |     |                |     |                |     |                |
+----------------+     +----------------+     +----------------+     +----------------+     +----------------+
                                                      |                                              |
                                                      v                                              v
                                               +----------------+                               +----------------+
                                               |  Enricher      |                               |  CLI (Typer)   |
                                               |  (contexto)    |                               |  (report)      |
                                               +----------------+                               +----------------+
```

El pipeline es lineal en su núcleo: cada línea nueva del fichero EVE JSON es detectada por Watchdog, parseada, correlacionada y almacenada. El módulo `enricher.py` actúa como una rama que intercepta eventos DNS, HTTP y TLS para construir contexto alrededor de las alertas.

## Requisitos previos

- Python 3.11 o superior.
- Suricata configurado para escribir en formato EVE JSON. Asegúrate de que en `suricata.yaml` tengas una salida similar a:

```yaml
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            payload: yes
        - dns:
            enabled: yes
        - http:
            enabled: yes
        - tls:
            enabled: yes
```

- Sistema operativo Linux (por el uso de inotify, aunque Watchdog también soporta polling).

## Instalación

Clona el repositorio y crea un entorno virtual:

```bash
git clone https://github.com/javiergarrido/flowSentinel.git
cd flowSentinel
python3 -m venv venv
source venv/bin/activate
```

Instala las dependencias:

```bash
pip install -r requirements.txt
```

## Uso

FlowSentinel expone dos subcomandos principales: `watch` y `report`.

### Modo watch (tiempo real)

El subcomando `watch` monitoriza el fichero EVE JSON y procesa las alertas en tiempo real. Opciones disponibles:

- `--eve-file`: ruta al fichero eve.json (por defecto `/var/log/suricata/eve.json`).
- `--db`: ruta al fichero de base de datos SQLite (por defecto `flowsentinel.db`).
- `--window`: ventana temporal en segundos para la correlación (por defecto 300).
- `--threshold`: número mínimo de alertas para considerar una correlación (por defecto 5).

Ejemplo:

```bash
flowsentinel watch --eve-file /var/log/suricata/eve.json --db /var/lib/flowsentinel.db --window 300 --threshold 5
```

### Modo report (consulta)

El subcomando `report` genera vistas tabulares de las alertas y correlaciones almacenadas. Opciones:

- `--db`: ruta a la base de datos (por defecto `flowsentinel.db`).
- `--limit`: número de filas a mostrar (por defecto 50).
- `--correlations`: si se incluye, muestra solo los grupos de correlación.

Ejemplo:

```bash
flowsentinel report --db /var/lib/flowsentinel.db --limit 20
flowsentinel report --db /var/lib/flowsentinel.db --correlations --limit 10
```

## Base de datos SQLite

La base de datos se crea automáticamente en la primera ejecución. Contiene tres tablas:

- `alerts`: almacena cada alerta individual de Suricata. Campos: `id`, `timestamp`, `event_type`, `src_ip`, `dest_ip`, `alert_signature`, `severity`, `proto`.
- `context_events`: guarda eventos de contexto (DNS, HTTP, TLS) asociados a una IP de origen. Campos: `id`, `timestamp`, `src_ip`, `event_type`, `dest_ip`, `query` (para DNS), `host` (para HTTP), `sni` (para TLS).
- `correlation_groups`: agrupa alertas que superan el umbral en la ventana temporal. Campos: `id`, `src_ip`, `start_time`, `end_time`, `alert_count`, `signatures` (lista separada por comas).

## Mapeo MITRE ATT&CK

FlowSentinel ayuda a detectar las siguientes técnicas de MITRE ATT&CK:

- **T1046 - Network Service Scanning**: la correlación por IP origen con múltiples alertas en poco tiempo puede indicar un escaneo de puertos o servicios.
- **T1071 - Application Layer Protocol**: los eventos de contexto HTTP, DNS y TLS permiten enriquecer las alertas y detectar comunicaciones con canales de aplicación anómalos.
- **TA0011 - Command and Control**: la combinación de alertas con patrones de DNS o HTTP sospechosos puede revelar infraestructura de C2.

## Casos de uso en entornos reales

- **Detección de escaneos**: un analista puede lanzar `flowsentinel watch` en un servidor perimetral y recibir en la CLI los grupos de IPs que superan el umbral de alertas, lo que facilita la identificación de escaneos automatizados.
- **Investigación de incidentes**: con `flowsentinel report --correlations`, el analista puede revisar rápidamente los grupos de correlación más recientes y profundizar en las alertas individuales.
- **Auditoría ligera**: gracias a SQLite, es posible exportar la base de datos para su análisis posterior o para alimentar otros sistemas.

## Licencia

Este proyecto está licenciado bajo la [MIT License](LICENSE).

## Autor

Javier Garrido Ortiz
