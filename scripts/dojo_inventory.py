#!/usr/bin/env python3
"""Read-only inventory of the DefectDojo data used by VulnOps Center, to plan a cleanup.

Lists every product > engagement > test with its findings per host, the tests
without findings, the findings without a host and the findings with more than
one [VOC-AI] note. It only sends GET requests: nothing is changed or deleted.

Usage (from the repo root):
    python3 scripts/dojo_inventory.py              # reads dashboard/backend/.env
    DD_API_URL=http://localhost:8080/api/v2 DD_API_TOKEN=... python3 scripts/dojo_inventory.py
"""
import json
import os
import re
import sys
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

ENV_FILE = Path(__file__).resolve().parent.parent / "dashboard" / "backend" / ".env"


def load_env():
    values = {}
    if ENV_FILE.exists():
        for line in ENV_FILE.read_text().splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    url = os.getenv("DD_API_URL") or values.get("DD_API_URL") or "http://localhost:8080/api/v2"
    token = os.getenv("DD_API_TOKEN") or values.get("DD_API_TOKEN")
    # Inside docker the backend uses service names; from the VM, DefectDojo is on localhost:8080.
    url = re.sub(r"//(nginx|host\.docker\.internal)(:\d+)?", "//localhost:8080", url).rstrip("/")
    if not token:
        sys.exit("DD_API_TOKEN not found (env or dashboard/backend/.env)")
    return url, token


API, TOKEN = load_env()


def get_all(endpoint, **params):
    params.setdefault("limit", 250)
    query = "&".join(f"{k}={v}" for k, v in params.items())
    url = f"{API}{endpoint}?{query}"
    results = []
    while url:
        req = urllib.request.Request(url, headers={"Authorization": f"Token {TOKEN}", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            page = json.load(resp)
        results.extend(page.get("results", []))
        url = page.get("next")
    return results


IP_RE = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
AI_RE = re.compile(r"VOC-AI-DATA: (\{.*\})")


ENDPOINT_HOSTS = {}


def host_of(finding, ai_hosts):
    if ai_hosts.get(finding["id"]):
        return ai_hosts[finding["id"]]
    for endpoint_id in finding.get("endpoints") or []:
        host = ENDPOINT_HOSTS.get(endpoint_id if isinstance(endpoint_id, int) else (endpoint_id or {}).get("id"))
        if host:
            return host
    match = IP_RE.search(finding.get("title") or "")
    if match:
        return match.group(1)
    file_path = finding.get("file_path") or ""
    match = re.match(r"^([A-Za-z0-9.-]+)(?::\d+)?$", file_path)
    return match.group(1) if match else "unknown"


def is_open(f):
    return f.get("active") and not f.get("is_mitigated") and not f.get("false_p") and not f.get("duplicate") and not f.get("risk_accepted")


def main():
    products = {p["id"]: p["name"] for p in get_all("/products/")}
    engagements = {e["id"]: e for e in get_all("/engagements/")}
    tests = get_all("/tests/")
    findings = get_all("/findings/")
    notes = get_all("/notes/")
    ENDPOINT_HOSTS.update({e["id"]: e.get("host") for e in get_all("/endpoints/") if e.get("host")})

    ai_notes = defaultdict(list)
    ticket_notes = Counter()
    ai_hosts = {}
    for note in notes:
        entry = note.get("entry") or ""
        if "[VOC-TICKET]" in entry:
            match = re.search(r"VOC-TICKET-DATA: (\{.*\})", entry)
            if match:
                try:
                    ticket_notes[int(json.loads(match.group(1)).get("findingId"))] += 1
                except (ValueError, TypeError):
                    pass
        match = AI_RE.search(entry) if "[VOC-AI]" in entry else None
        if match:
            try:
                data = json.loads(match.group(1))
            except ValueError:
                continue
            fid = int(data.get("finding_id"))
            ai_notes[fid].append(note["id"])
            if data.get("host") and fid not in ai_hosts:
                ai_hosts[fid] = data["host"]

    by_test = defaultdict(list)
    for f in findings:
        by_test[f["test"]].append(f)

    print(f"DefectDojo: {API}")
    print(f"Totals: {len(products)} products, {len(engagements)} engagements, {len(tests)} tests, "
          f"{len(findings)} findings ({sum(1 for f in findings if is_open(f))} open), {len(notes)} notes\n")

    host_totals = Counter()
    for f in findings:
        host_totals[host_of(f, ai_hosts)] += 1
    print("Findings per host (all / open):")
    for host, count in host_totals.most_common():
        open_count = sum(1 for f in findings if is_open(f) and host_of(f, ai_hosts) == host)
        print(f"  {host:<18} {count:>4} / {open_count}")
    print()

    print("PRODUCT > ENGAGEMENT > TEST  (test id, scan type, date, findings all/open, hosts)")
    tests_by_eng = defaultdict(list)
    for t in tests:
        tests_by_eng[t["engagement"]].append(t)
    for eng_id in sorted(engagements):
        eng = engagements[eng_id]
        print(f"\n[{products.get(eng['product'], eng['product'])}] engagement {eng_id} '{eng.get('name')}'")
        if not tests_by_eng.get(eng_id):
            print("    (no tests)")
        for t in sorted(tests_by_eng.get(eng_id, []), key=lambda x: x["id"]):
            fs = by_test.get(t["id"], [])
            hosts = Counter(host_of(f, ai_hosts) for f in fs)
            host_text = ", ".join(f"{h}:{n}" for h, n in hosts.most_common()) or "-"
            scan_type = t.get("scan_type") or t.get("test_type_name") or t.get("test_type")
            date = (t.get("target_start") or t.get("created") or "")[:10]
            title = t.get("title") or ""
            print(f"    test {t['id']:>3}  {str(scan_type)[:28]:<28} {date}  {len(fs):>3}/{sum(1 for f in fs if is_open(f)):<3} {title[:30]:<30} {host_text}")

    empty = [t["id"] for t in tests if not by_test.get(t["id"])]
    print(f"\nTests without findings: {empty or 'none'}")

    unknown = [f for f in findings if host_of(f, ai_hosts) == "unknown"]
    print(f"\nFindings without a host ({len(unknown)}):")
    for f in unknown:
        print(f"  #{f['id']:<4} test {f['test']:<3} {f.get('severity', ''):<8} {'open' if is_open(f) else 'closed':<6} {(f.get('title') or '')[:70]}")

    dupes = {fid: ids for fid, ids in ai_notes.items() if len(ids) > 1}
    extra = sum(len(ids) - 1 for ids in dupes.values())
    print(f"\nFindings with more than one [VOC-AI] note: {len(dupes)} ({extra} older notes; the dashboard uses the newest)")
    orphan_ai = [fid for fid in ai_notes if fid not in {f['id'] for f in findings}]
    print(f"[VOC-AI] notes pointing to deleted findings: {len(orphan_ai)}")
    print(f"Findings with ticket notes: {sorted(ticket_notes)}")


if __name__ == "__main__":
    main()
