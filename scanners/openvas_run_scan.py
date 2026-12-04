#!/usr/bin/env python3
"""
Lance un scan OpenVAS via GMP (python-gvm), attend la fin, exporte le rapport en XML.
À exécuter à l'intérieur du conteneur gvm-tools (accès au socket gvmd).
"""
import os
_envf = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.env')
if os.path.exists(_envf):
    for _l in open(_envf):
        if '=' in _l and not _l.startswith('#'):
            _k, _v = _l.rstrip('\n').split('=', 1); os.environ.setdefault(_k, _v)

import re
import sys
import time
from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp
from gvm.transforms import EtreeCheckCommandTransform

try:  # enum location changed across python-gvm versions
    from gvm.protocols.gmp.requests.v224 import AliveTest
except ImportError:  # pragma: no cover
    try:
        from gvm.protocols.gmpv224 import AliveTest
    except ImportError:
        AliveTest = None

SOCKET_PATH = os.getenv("OPENVAS_SOCKET_PATH", "/run/gvmd/gvmd.sock")
USERNAME = os.getenv("OPENVAS_USERNAME", "admin")
PASSWORD = os.getenv("GVM_PASSWORD") or os.getenv("OPENVAS_PASSWORD", "")
REPORTS_DIR = os.getenv("REPORTS_PATH", "/reports")

# UUIDs standards Greenbone (stables sur toutes les installations Community Edition)
SCAN_CONFIG_FULL_AND_FAST = "daba56c8-73ec-11df-a475-002264764cea"
REPORT_FORMAT_XML = "a994b278-1f62-11e1-96ac-406186ea4fc5"
OPENVAS_DEFAULT_SCANNER = "08b69003-5fc2-4037-a479-93b440211c73"
PORT_LIST_ALL_IANA_TCP = "33d0cd82-57c6-11e1-8ed1-406186ea4fc5"

IP_OR_HOST = re.compile(r"^[A-Za-z0-9.-]+$")
PORTS = re.compile(r"^(\d+|\d+-\d+)(,(\d+|\d+-\d+))*$")

if len(sys.argv) < 3:
    print("Usage: python3 openvas_run_scan.py <target_name_or_ip> <output_xml_filename> [ports]")
    sys.exit(1)

target_arg = sys.argv[1]
output_file = os.path.join(REPORTS_DIR, os.path.basename(sys.argv[2]))
ports = sys.argv[3] if len(sys.argv) > 3 and sys.argv[3] else None
if not IP_OR_HOST.match(target_arg) or (ports and not PORTS.match(ports)):
    print("[!] Invalid target or ports.")
    sys.exit(1)


def find_or_create_target(gmp):
    """Accepts an existing GSA target name, or an IP/hostname (target created on the fly)."""
    for flt in (f'name="{target_arg}"', f'hosts="{target_arg}"'):
        elem = gmp.get_targets(filter_string=flt).find(".//target")
        if elem is not None and (not ports or flt.startswith("name")):
            print(f"[*] Cible trouvée: {elem.findtext('name')} (ID {elem.get('id')})")
            return elem.get("id")
    port_list_id = PORT_LIST_ALL_IANA_TCP
    if ports:
        pl_name = f"VULNOPS-{ports}"[:80]
        existing = gmp.get_port_lists(filter_string=f'name="{pl_name}"').find(".//port_list")
        port_list_id = existing.get("id") if existing is not None else gmp.create_port_list(
            name=pl_name, port_range="T:" + ports).get("id")
    name = f"VULNOPS-{target_arg}-{ports or 'iana-tcp'}-{int(time.time())}"
    kwargs = {"name": name, "hosts": [target_arg], "port_list_id": port_list_id}
    if AliveTest is not None:
        # Containers often drop ICMP: consider the host alive instead of skipping it (seen in the lab).
        kwargs["alive_test"] = AliveTest.CONSIDER_ALIVE
    target_id = gmp.create_target(**kwargs).get("id")
    print(f"[*] Cible créée: {name} (ID {target_id})")
    return target_id


connection = UnixSocketConnection(path=SOCKET_PATH)
transform = EtreeCheckCommandTransform()

with Gmp(connection=connection, transform=transform) as gmp:
    gmp.authenticate(USERNAME, PASSWORD)
    target_id = find_or_create_target(gmp)

    # --- Créer la tâche ---
    task_name = f"AutoScan-{target_arg}-{int(time.time())}"
    task_resp = gmp.create_task(
        name=task_name,
        config_id=SCAN_CONFIG_FULL_AND_FAST,
        target_id=target_id,
        scanner_id=OPENVAS_DEFAULT_SCANNER,
    )
    task_id = task_resp.get("id")
    print(f"[*] Tâche créée: {task_name} (ID {task_id})")

    # --- Démarrer le scan ---
    gmp.start_task(task_id)
    print("[*] Scan démarré, attente de la fin...")

    # --- Attendre la fin du scan ---
    while True:
        time.sleep(15)
        status_resp = gmp.get_task(task_id)
        status = status_resp.find(".//status").text
        progress_elem = status_resp.find(".//progress")
        progress = progress_elem.text if progress_elem is not None else "?"
        print(f"    Statut: {status} ({progress}%)", flush=True)
        if status == "Done":
            break
        if status in ("Stopped", "Interrupted"):
            print(f"[!] Scan interrompu de manière inattendue: {status}")
            sys.exit(1)

    print("[*] Scan terminé.")

    # --- Récupérer l'ID du rapport ---
    task_final = gmp.get_task(task_id)
    report_id = task_final.find(".//last_report/report").get("id")
    print(f"[*] Rapport disponible: {report_id}")

    # --- Exporter le rapport en XML ---
    report = gmp.get_report(
        report_id,
        report_format_id=REPORT_FORMAT_XML,
        ignore_pagination=True,
        details=True
    )

    import lxml.etree as ET

    real_report = report.find(".//report/report")

    if real_report is None:
        print("[!] Structure XML inattendue")
        sys.exit(1)

    # "Done" with 0 hosts scanned is a silent failure (host considered dead, wrong network...): report it.
    hosts_count = real_report.findtext("hosts/count")
    if hosts_count is not None and hosts_count.strip() == "0":
        print("[!] Scan terminé mais 0 hôte scanné (hôte injoignable ou considéré comme mort). Rapport non importé.")
        sys.exit(4)

    root = ET.Element("get_reports_response")
    root.append(real_report)

    xml_bytes = ET.tostring(root, pretty_print=True)

    with open(output_file, "wb") as f:
        f.write(xml_bytes)

    results = real_report.findtext("result_count/full") or real_report.findtext("result_count/filtered") or "?"
    print(f"[✔] Rapport exporté: {output_file} (hosts={hosts_count}, results={results})")
