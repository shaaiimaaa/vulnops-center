#!/usr/bin/env python3
import os
_envf = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.env')
if os.path.exists(_envf):
    for _l in open(_envf):
        if '=' in _l and not _l.startswith('#'):
            _k, _v = _l.rstrip('\n').split('=', 1); os.environ.setdefault(_k, _v)

import requests
import json
import sys
from datetime import date

DOJO_URL = "http://localhost:8080"
API_KEY = os.getenv("API_KEY", "")
ENGAGEMENT_NAME = "Metasploitable2-Lab"

HEADERS = {
    "Authorization": f"Token {API_KEY}",
    "Content-Type": "application/json"
}

if len(sys.argv) != 2:
    print("Usage: python3 import_json_to_dojo.py <fichier.json>")
    sys.exit(1)

json_file = sys.argv[1]

# --- Récupérer l'ID de l'Engagement par son nom ---
r = requests.get(f"{DOJO_URL}/api/v2/engagements/?name={ENGAGEMENT_NAME}", headers=HEADERS)
results = r.json()["results"]
if not results:
    print(f"Engagement '{ENGAGEMENT_NAME}' introuvable.")
    sys.exit(1)
engagement_id = results[0]["id"]
print(f"Engagement trouvé: ID {engagement_id}")

# --- Récupérer test_type et environment ---
test_types = requests.get(f"{DOJO_URL}/api/v2/test_types/?name=Generic Findings Import", headers=HEADERS).json()
envs = requests.get(f"{DOJO_URL}/api/v2/development_environments/?name=Development", headers=HEADERS).json()
test_type_id = test_types["results"][0]["id"] if test_types["count"] > 0 else 1
env_id = envs["results"][0]["id"] if envs["count"] > 0 else 1

# --- Charger le JSON de findings ---
with open(json_file) as f:
    data = json.load(f)

test_name = data.get("name", json_file)

# --- Créer le Test ---
test_payload = {
    "engagement": engagement_id,
    "title": test_name,
    "test_type": test_type_id,
    "environment": env_id,
    "target_start": str(date.today()),
    "target_end": str(date.today())
}
resp = requests.post(f"{DOJO_URL}/api/v2/tests/", headers=HEADERS, json=test_payload)
if resp.status_code != 201:
    print("Erreur création Test:", resp.status_code, resp.text)
    sys.exit(1)
test_id = resp.json()["id"]
print(f"Test créé: ID {test_id} ('{test_name}')")

# --- Pousser les Findings ---
sev_map = {"Critical": "S0", "High": "S1", "Medium": "S2", "Low": "S3", "Info": "S4"}
created = 0
for f in data["findings"]:
    payload = {
        "title": f["title"],
        "description": f["description"],
        "severity": f["severity"],
        "mitigation": f.get("mitigation", ""),
        "cwe": f.get("cwe"),
        "test": test_id,
        "found_by": [],
        "active": True,
        "verified": True,
        "date": f.get("date", str(date.today())),
        "numerical_severity": sev_map[f["severity"]]
    }
    if f.get("cve"):
        payload["cve"] = f["cve"]

    r = requests.post(f"{DOJO_URL}/api/v2/findings/", headers=HEADERS, json=payload)
    if r.status_code == 201:
        created += 1
        print(f"  ✔ {f['title']}")
    else:
        print(f"  ✘ {f['title']}: {r.status_code} - {r.text}")

print(f"\n{created}/{len(data['findings'])} findings créés avec succès.")
