#!/usr/bin/env python3
import os
_envf = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '.env')
if os.path.exists(_envf):
    for _l in open(_envf):
        if '=' in _l and not _l.startswith('#'):
            _k, _v = _l.rstrip('\n').split('=', 1); os.environ.setdefault(_k, _v)

import requests
import sys

DOJO_URL = (os.getenv("DOJO_URL") or os.getenv("DD_API_URL", "http://localhost:8080")).replace("/api/v2", "").rstrip("/")
API_KEY = os.getenv("API_KEY") or os.getenv("DD_API_TOKEN") or os.getenv("DOJO_API_TOKEN", "")
ENGAGEMENT_NAME = "Metasploitable2-Lab"
HEADERS = {"Authorization": f"Token {API_KEY}"}

if len(sys.argv) not in (2, 3):
    print("Usage: python3 import_openvas_to_dojo.py <fichier.xml> [test_title]")
    sys.exit(1)

xml_path = sys.argv[1]
test_title = sys.argv[2] if len(sys.argv) == 3 else None

r = requests.get(f"{DOJO_URL}/api/v2/engagements/?name={ENGAGEMENT_NAME}", headers=HEADERS)
results = r.json()["results"]
if not results:
    print(f"Engagement '{ENGAGEMENT_NAME}' introuvable.")
    sys.exit(1)
engagement_id = results[0]["id"]

with open(xml_path, "rb") as f:
    files = {"file": f}
    data = {
        "engagement": engagement_id,
        "scan_type": "OpenVAS Parser",
        "active": True,
        "verified": True
    }
    if test_title:
        data["test_title"] = test_title
    resp = requests.post(f"{DOJO_URL}/api/v2/import-scan/", headers=HEADERS, data=data, files=files, timeout=300)

print(f"Status: {resp.status_code}")
if resp.status_code not in (200, 201):
    print(resp.text[:1000])
    sys.exit(2)
body = resp.json()
test_id = body.get("test_id") or body.get("test")
stats = (body.get("statistics") or {}).get("after", {}).get("total", {})
total = stats.get("total") if isinstance(stats, dict) else None
if total is None and test_id:
    count = requests.get(f"{DOJO_URL}/api/v2/findings/?test={test_id}&limit=1", headers=HEADERS, timeout=30).json().get("count")
    total = count
print(f"[+] {total} findings imported (test_id={test_id})")
