# Security Runner

This is an internal-only scan execution adapter for the existing project scanner scripts.

It is intentionally separate from the dashboard backend so that the Node dashboard remains non-privileged.

The runner executes the project’s existing workflows without rewriting them:

- /scripts/scan_and_import.py for Nmap
- /scanners/openvas_run_scan.py for OpenVAS
- /scripts/import_openvas_to_dojo.py for OpenVAS XML import

The runner is not exposed publicly and is intended to be reachable only over Docker internal networks.
