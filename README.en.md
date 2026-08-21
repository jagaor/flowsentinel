![banner](docs/banner.png)

## Architecture

![architecture](docs/architecture.png)

## Demo

![demo](docs/demo.png)

> 🇪🇸 Lee esto en [español](README.md).

# FlowSentinel

FlowSentinel is an open-source cybersecurity tool that correlates Suricata alerts in real time and prioritizes them intelligently, storing everything in an auditable SQLite database. It is designed for SOC teams that need a lightweight, portable, and transparent solution without external dependencies.

## Badges

![Python](https://img.shields.io/badge/Python-3.11-blue)
![SQLite](https://img.shields.io/badge/SQLite-3-green)
![License](https://img.shields.io/badge/License-MIT-yellow)

## Problem Description

Suricata generates a high volume of alerts, many of them false positives or low-priority events. Security analysts often waste time triaging each alert individually, missing the bigger picture. FlowSentinel addresses this by:

- Monitoring the Suricata EVE JSON log file in real time.
- Parsing and normalizing each alert.
- Enriching alerts with contextual DNS, HTTP, and TLS data from the same source IP.
- Correlating alerts from the same source IP within a sliding time window.
- Storing both individual alerts and correlation hits in SQLite for later analysis.
- Providing a command-line report tool to query the database.

## Motivation

We believe that effective threat detection should be accessible and transparent. Many commercial SIEMs are expensive and complex. FlowSentinel is a simple, open-source alternative that can be deployed in any environment with Python 3.11 and a Suricata instance. It is designed to be auditable: every alert and correlation is stored in a local SQLite file, making it easy to review, export, or integrate with other tools.

## Pipeline Diagram

```
+----------+     +--------+     +----------+     +-----------+     +----------+
| Suricata | --> | Watcher | --> | Parser   | --> | Enricher  | --> | Correlator |
+----------+     +--------+     +----------+     +-----------+     +----------+
                                                       |                    |
                                                       v                    v
                                                   +--------+          +--------+
                                                   |  DB    | <-------- |  DB    |
                                                   +--------+          +--------+
```

## Prerequisites

- Python 3.11 or higher
- Suricata configured to output EVE JSON (usually at `/var/log/suricata/eve.json`)
- No external database server required; SQLite is built into Python

## Installation

1. Clone the repository:

```bash
git clone https://github.com/yourusername/FlowSentinel.git
cd FlowSentinel
```

2. (Optional) Create a virtual environment:

```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. Install dependencies:

```bash
pip install -r requirements.txt
```

## Usage

FlowSentinel exposes two subcommands: `watch` and `report`.

### Watch Mode

In watch mode, FlowSentinel monitors the Suricata EVE log file in real time, processes new alerts, and stores them in the SQLite database.

```bash
python -m src.main watch --eve /var/log/suricata/eve.json --db flowsentinel.db
```

Options:
- `--eve`: Path to the Suricata EVE JSON file (default: `/var/log/suricata/eve.json`)
- `--db`: Path to the SQLite database file (default: `flowsentinel.db`)
- `--window`: Correlation window in seconds (default: 300)
- `--threshold`: Minimum number of alerts from the same IP to trigger a correlation hit (default: 5)

### Report Mode

In report mode, you can query the database to view alerts, correlation groups, or context events.

```bash
python -m src.main report --db flowsentinel.db --type alerts
```

Options:
- `--db`: Path to the SQLite database file (default: `flowsentinel.db`)
- `--type`: Type of report: `alerts`, `correlations`, or `context` (default: `alerts`)
- `--limit`: Maximum number of rows to display (default: 50)

Example output (using Rich tables):

```
+---------------------+----------+-----------+----------+---------------------+----------+
| timestamp           | event_type| src_ip   | dest_ip  | alert_signature     | severity |
+---------------------+----------+-----------+----------+---------------------+----------+
| 2025-03-20T10:00:00 | alert    | 192.168.1.1 | 10.0.0.5 | ET MALWARE Suspicious| 1        |
+---------------------+----------+-----------+----------+---------------------+----------+
```

## SQLite Schema

The database contains three tables:

### `alerts`

Stores individual alert events.

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PRIMARY KEY | Auto-increment ID |
| timestamp | TEXT | Event timestamp (ISO 8601) |
| event_type | TEXT | Event type (e.g., 'alert') |
| src_ip | TEXT | Source IP address |
| dest_ip | TEXT | Destination IP address |
| alert_signature | TEXT | Alert signature from Suricata |
| severity | INTEGER | Severity level (1-4) |
| proto | TEXT | Protocol (e.g., 'TCP', 'UDP') |

### `context_events`

Stores enriched context events (DNS, HTTP, TLS) related to source IPs.

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PRIMARY KEY | Auto-increment ID |
| timestamp | TEXT | Event timestamp |
| src_ip | TEXT | Source IP address |
| event_type | TEXT | Type of context event (dns, http, tls) |
| data | TEXT | JSON string with event details |

### `correlation_groups`

Stores correlation hits when an IP exceeds the threshold within the window.

| Column | Type | Description |
|--------|------|-------------|
| id | INTEGER PRIMARY KEY | Auto-increment ID |
| src_ip | TEXT | Source IP address |
| alert_count | INTEGER | Number of alerts in the window |
| window_start | TEXT | Start of the sliding window |
| window_end | TEXT | End of the sliding window |
| alert_ids | TEXT | Comma-separated list of alert IDs |

## MITRE ATT&CK Mapping

FlowSentinel helps detect patterns that map to several MITRE ATT&CK techniques. For example:

- **T1071 - Application Layer Protocol**: Correlating DNS, HTTP, and TLS events with alerts can reveal command-and-control traffic.
- **T1568 - Dynamic Resolution**: A high number of DNS queries from a single IP followed by alerts may indicate domain generation algorithms.
- **T1046 - Network Service Scanning**: Multiple alerts from the same source IP to different destination ports within a short window can indicate scanning activity.

## Real-World Use Cases

- **Incident Triage**: Analysts can quickly identify which source IPs are generating the most alerts and prioritize investigations.
- **Threat Hunting**: The context events allow analysts to see what DNS queries or HTTP requests preceded an alert, helping to identify malicious behavior.
- **Compliance Auditing**: The SQLite database provides a tamper-evident log of all alerts and correlations, useful for compliance requirements.
- **Integration**: The database can be easily exported or queried by other tools (e.g., Elasticsearch, Splunk) for further analysis.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.

## Author

Javier Garrido Ortiz