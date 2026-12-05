# NetAudit

A Python command-line tool for basic network service auditing. It summarizes hosts, TCP services, and risk classifications in a report that can support a manual review of an authorized test environment.

## What the report covers

- Hosts detected in the supplied address range.
- Open TCP ports and identified services.
- Basic risk classifications for review.

The application entry point is [NetAudit.py](NetAudit.py). It accepts a start and an end address. Use results as an inventory and triage aid and verify any findings before acting on them.

## Contributors

David Lopes and Lucas Levy.
