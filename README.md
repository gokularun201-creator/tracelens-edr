# TraceLens-EDR — AI-Assisted Cybersecurity Investigation Platform

**TraceLens-EDR** is a lightweight, cross-platform (Windows & Linux) SOC alert triage and endpoint investigation dashboard built using AI-assisted development.

Instead of showing raw, isolated alerts, TraceLens correlates endpoint events into an **Attack Story Graph**, maps suspicious behaviors to **MITRE ATT&CK**, filters **False Positives**, extracts **IOCs** deterministically, and provides **Explainable Alerts** with a **Safe Simulation Response Center**.

## Architecture

```mermaid
flowchart LR
    A[Windows / Linux Endpoint Logs] --> B[Deterministic IOC & Log Parser]
    B --> C[Sigma-Style Rule Engine]
    C --> D[MITRE ATT&CK Mapper & FP Filter]
    D --> E[Attack Story Graph SVG]
    D --> F[Explainable Alerts & Safe Simulation]
```

## Key Features
* **Cross-Platform Log Ingestion:** Built-in Windows (PowerShell, LSASS, C2) and Linux (SSH Brute Force, Cron Persistence) scenarios plus custom log pasting.
* **Attack Story Graph:** Visualizes connected endpoint events across kill-chain stages.
* **Explainable Alerts & False Positive Analyzer:** Shows *why* an alert triggered, exact raw log evidence, and distinguishes actionable True Positives from routine maintenance.
* **Deterministic IOC Extraction:** Extracts IPv4 addresses, URLs, SHA-256, and MD5 hashes.
* **1-Click Incident Report:** Exports investigation findings as Markdown.

## Quick Start

```bash
python server.py
# Open http://127.0.0.1:8095 in your browser
```

## Run Unit Tests

```bash
python -m unittest discover -s tests -v
```

## Limitations & Roadmap
* Uses deterministic Sigma-style pattern matching locally (no external API keys required).
* Planned: live `osquery` & `eBPF`/`ETW` agent streaming integration.
