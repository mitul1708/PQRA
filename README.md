# PQRA — Post-Quantum Readiness Auditor

A desktop cybersecurity assessment tool for identifying cryptographic risks and supporting the transition to post-quantum cryptography.

**Version:** 1.0.0  
**Platform:** Windows  
**Language:** Python

## Overview

PQRA helps developers and security professionals assess cryptographic readiness by analyzing source code, cryptographic APIs, dependencies, configurations, and supported cryptographic artifacts.

## Key Features

- Cryptographic algorithm discovery
- Multi-language cryptographic API detection
- Dependency and configuration analysis
- Optional OSV vulnerability checking
- Cryptographic weakness detection
- Certificate, key, archive, and binary inspection
- Security risk scoring
- Post-quantum Migration Advisor
- JSON and PDF security reports
- Graphical desktop dashboard

## Technology

- Python and Tkinter
- Cryptography
- Pillow
- ReportLab
- PyInstaller
- pytest

## Installation

Install Python 3.13 or compatible version.

Clone the repository:

    git clone https://github.com/mitul1708/PQRA.git
    cd PQRA

Create and activate a virtual environment:

    python -m venv venv
    .\venv\Scripts\Activate.ps1

Install dependencies:

    pip install -r requirements.txt

Launch PQRA:

    python pqra_gui.py

## Command-Line Usage

    python run_scanner.py .

For optional online vulnerability checking:

    python run_scanner.py . --online-vuln

## Testing

    pip install -r requirements-dev.txt
    python -m pytest -q

## Project Structure

- `pqra_gui.py` — Desktop application
- `run_scanner.py` — Command-line scanner
- `src/core/` — Cryptographic classification
- `src/scanner/` — Scanning and detection modules
- `src/analyzer/` — Risk analysis, migration guidance, and reporting
- `tests/` — Automated tests
- `assets/` — Application icons and branding

## Security Notice

PQRA is an assessment and decision-support tool. Its results depend on implemented detection rules and available analysis information. It does not guarantee complete vulnerability detection, security, compliance, or quantum safety.

Only scan systems and files you are authorized to assess.

## Release

PQRA v1.0.0 — Windows release.

---

Built to support post-quantum cryptographic readiness.

