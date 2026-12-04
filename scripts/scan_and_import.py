#!/usr/bin/env python3
import os
_envf = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.env')
if os.path.exists(_envf):
    for _l in open(_envf):
        if '=' in _l and not _l.startswith('#'):
            _k, _v = _l.rstrip('\n').split('=', 1); os.environ.setdefault(_k, _v)

import subprocess
import xml.etree.ElementTree as ET
import requests
import sys
import re
from datetime import date

# Inside the security-runner container DefectDojo is reached as nginx:8080 (DD_API_URL); on the host, localhost:8080.
DOJO_URL = (os.getenv("DOJO_URL") or os.getenv("DD_API_URL", "http://localhost:8080")).replace("/api/v2", "").rstrip("/")
API_KEY = os.getenv("API_KEY") or os.getenv("DD_API_TOKEN") or os.getenv("DOJO_API_TOKEN", "")
ENGAGEMENT_NAME = "Metasploitable2-Lab"
HEADERS = {"Authorization": f"Token {API_KEY}", "Content-Type": "application/json"}

if len(sys.argv) < 3:
    print("Usage: python3 scan_and_import.py <target> <ports> [test_name]")
    print("Exemple: python3 scan_and_import.py 192.168.47.129 21,22,23,139,445,3306,5432,6667 'Metasploitable2 Scan'")
    sys.exit(1)

target = sys.argv[1]
ports = sys.argv[2]
test_name = sys.argv[3] if len(sys.argv) > 3 else f"Nmap Scan - {target}:{ports}"
xml_path = f"/tmp/scan_{target.replace('.', '_')}_{ports.replace(',', '_')}.xml"

# --- Étape 1 : Lancer Nmap avec vulners ---
print(f"[*] Scan de {target}:{ports} en cours...")
cmd = ["nmap", "-sV", "--script", "vulners", "-p", ports, target, "-oX", xml_path]
if os.geteuid() != 0:
    cmd.insert(0, "sudo")  # on the host; the runner container already runs nmap as root
result = subprocess.run(cmd, capture_output=True, text=True)
print(result.stdout[-1500:])  # affiche la fin de la sortie console
if result.returncode != 0 or not os.path.exists(xml_path):
    print(f"[!] Nmap a échoué (code {result.returncode}): {result.stderr[-500:]}")
    sys.exit(2)

# --- Étape 2 : Parser le XML ---
tree = ET.parse(xml_path)
root = tree.getroot()
findings = []

for host in root.findall("host"):
    addr_el = host.find("address[@addrtype='ipv4']")
    if addr_el is None:
        addr_el = host.find("address")
    host_addr = addr_el.get("addr") if addr_el is not None else target
    for port in host.findall(".//port"):
        portid = port.get("portid")
        service = port.find("service")
        service_name = service.get("product", service.get("name", "unknown")) if service is not None else "unknown"
        service_version = service.get("version", "") if service is not None else ""

        for script in port.findall("script[@id='vulners']"):
            for table in script.findall(".//table"):
                for elem in table.findall("elem"):
                    key = elem.get("key")

                # Reparse via regex sur le texte brut car la structure vulners est imbriquée
        script_vulners = port.find("script[@id='vulners']")
        if script_vulners is not None:
            output = script_vulners.get("output", "")
            # Chaque ligne: IDENTIFIANT   SCORE   URL
            for line in output.splitlines():
                m = re.match(r"\s*(\S+)\s+([\d.]+)\s+(https?://\S+)", line)
                if m:
                    vuln_id, score, url = m.groups()
                    score = float(score)
                    if score >= 9.0:
                        severity = "Critical"
                    elif score >= 7.0:
                        severity = "High"
                    elif score >= 4.0:
                        severity = "Medium"
                    elif score > 0:
                        severity = "Low"
                    else:
                        severity = "Info"

                    cve = vuln_id if vuln_id.startswith("CVE-") else None
                    findings.append({
                        "title": f"{service_name} {service_version} - {vuln_id} (port {portid})",
                        # **Host** / **Port** / CVSS lines are read by the VOC AI engine (asset, exposure, CVSS factors)
                        "description": (f"**Host**: {host_addr}\n**Port**: {portid}/tcp\nCVSS: {score}\n"
                                        f"Detected via Nmap+vulners on port {portid}. Service: {service_name} {service_version}. Reference: {url}"),
                        "severity": severity,
                        "cve": cve,
                        "cwe": None,
                        "mitigation": f"Review and patch {service_name} {service_version}, or restrict network access to port {portid}.",
                        "date": str(date.today())
                    })

print(f"[*] {len(findings)} findings extraits du scan.")
if not findings:
    print("[!] Aucun finding trouvé (service peut-être sans vulnérabilité connue). Fin.")
    sys.exit(0)

# --- Étape 3 : Récupérer l'Engagement ---
r = requests.get(f"{DOJO_URL}/api/v2/engagements/?name={ENGAGEMENT_NAME}", headers=HEADERS)
results = r.json()["results"]
if not results:
    print(f"[!] Engagement '{ENGAGEMENT_NAME}' introuvable.")
    sys.exit(1)
engagement_id = results[0]["id"]

test_types = requests.get(f"{DOJO_URL}/api/v2/test_types/?name=Generic Findings Import", headers=HEADERS).json()
envs = requests.get(f"{DOJO_URL}/api/v2/development_environments/?name=Development", headers=HEADERS).json()
test_type_id = test_types["results"][0]["id"] if test_types["count"] > 0 else 1
env_id = envs["results"][0]["id"] if envs["count"] > 0 else 1

# --- Étape 4 : Créer le Test ---
test_payload = {
    "engagement": engagement_id, "title": test_name, "test_type": test_type_id,
    "environment": env_id, "target_start": str(date.today()), "target_end": str(date.today())
}
resp = requests.post(f"{DOJO_URL}/api/v2/tests/", headers=HEADERS, json=test_payload)
test_id = resp.json()["id"]
print(f"[*] Test créé: ID {test_id}")

# --- Étape 5 : Pousser les Findings ---
sev_map = {"Critical": "S0", "High": "S1", "Medium": "S2", "Low": "S3", "Info": "S4"}
created = 0
for f in findings:
    payload = {
        "title": f["title"], "description": f["description"], "severity": f["severity"],
        "mitigation": f["mitigation"], "test": test_id, "found_by": [], "active": True,
        "verified": True, "date": f["date"], "numerical_severity": sev_map[f["severity"]]
    }
    if f["cve"]:
        payload["cve"] = f["cve"]
    r = requests.post(f"{DOJO_URL}/api/v2/findings/", headers=HEADERS, json=payload)
    if r.status_code == 201:
        created += 1
    else:
        print(f"  ✘ {f['title']}: {r.status_code}")

print(f"\n[✔] {created}/{len(findings)} findings imported into DefectDojo (test_id={test_id}).")
if created == 0:
    sys.exit(3)
