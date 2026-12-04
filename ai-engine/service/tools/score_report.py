"""Score an OpenVAS XML report offline with the matrix-v3 method (no DefectDojo, no LLM).

Useful to check the risk method on a real scan before importing it:

    cd ai-engine/service
    python -m tools.score_report ../../samples/openvas-metasploitable2.xml            # top 15 table
    python -m tools.score_report REPORT.xml --top 0 --markdown > ranking.md         # every result

Each OpenVAS <result> is turned into the same shape as a DefectDojo finding imported by
scripts/import_openvas_to_dojo.py, so the factors are extracted exactly as in production.
"""
import argparse
import sys
import xml.etree.ElementTree as ET

from app import features as feat, scoring

THREAT_TO_SEVERITY = {"Critical": "Critical", "High": "High", "Medium": "Medium", "Low": "Low", "Log": "Info"}


def _tag(tags: str, key: str) -> str:
    for part in (tags or "").split("|"):
        if part.startswith(key + "="):
            return part[len(key) + 1:]
    return ""


def findings_from_report(path: str) -> list[dict]:
    root = ET.parse(path).getroot()
    out = []
    for i, res in enumerate(root.iter("result"), start=1):
        nvt = res.find("nvt")
        if nvt is None:
            continue
        name = (res.findtext("name") or "").strip()
        host = (res.findtext("host") or "").strip()
        port = (res.findtext("port") or "").strip()
        threat = (res.findtext("threat") or "Log").strip()
        severity = (res.findtext("severity") or "0").strip()
        tags = nvt.findtext("tags") or ""
        cves = [ref.get("id") for ref in nvt.iter("ref") if ref.get("type") == "cve"]
        description = "\n".join([
            f"**Name**: {name}", f"**Host**: {host}", f"**Port**: {port}",
            f"**Threat**: {threat}", f"**Severity**: {severity}",
            f"**Summary**: {_tag(tags, 'summary')}", f"**Insight**: {_tag(tags, 'insight')}",
            f"**Detection result**: {(res.findtext('description') or '').strip()}",
        ])
        out.append({
            "id": i,
            "title": f"{name}_{host}_{port}",
            "severity": THREAT_TO_SEVERITY.get(threat, "Info"),
            "description": description,
            "mitigation": (nvt.findtext("solution") or "").strip(),
            "vulnerability_ids": [{"vulnerability_id": c} for c in cves],
            "known_exploited": False,
            "epss_score": None,
        })
    return out


def rank(findings: list[dict], overrides: dict | None = None) -> list[dict]:
    rows = []
    for f in findings:
        x = feat.build_features(f, None, overrides or {})
        s = scoring.score_finding(x)
        m = s["matrix"]
        rows.append({"name": f["title"].rsplit("_", 2)[0], "port": x["port"], "cvss": x["cvss"],
                     "likelihood": m["likelihood_level"], "impact": m["impact_level"], "cell": m["cell"],
                     "score": s["risk_score"], "priority": s["priority"],
                     "why": s["factor_sources"]["exploitability"]})
    order = {"P1": 0, "P2": 1, "P3": 2, "P4": 3}
    return sorted(rows, key=lambda r: (order[r["priority"]], -r["score"], -r["cvss"]))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("report")
    ap.add_argument("--top", type=int, default=15, help="rows to print (0 = all)")
    ap.add_argument("--markdown", action="store_true", help="print a Markdown table")
    ap.add_argument("--asset-criticality", default="", help="host criticality JSON (see ai-engine/data)")
    args = ap.parse_args(argv)

    rows = rank(findings_from_report(args.report), feat.load_asset_overrides(args.asset_criticality))
    shown = rows if args.top == 0 else rows[:args.top]
    counts = {p: sum(r["priority"] == p for r in rows) for p in ("P1", "P2", "P3", "P4")}
    if args.markdown:
        print("| # | Vulnérabilité | Port | CVSS | V × I | Score | Priorité |")
        print("|---|---|---|---|---|---|---|")
        for n, r in enumerate(shown, 1):
            print(f"| {n} | {r['name']} | {r['port'] or '-'} | {r['cvss']} | {r['likelihood']} × {r['impact']} = {r['cell']} "
                  f"| {r['score']} | **{r['priority']}** |")
        print(f"\n{len(rows)} résultats : " + ", ".join(f"{p} {c}" for p, c in counts.items()))
    else:
        for n, r in enumerate(shown, 1):
            print(f"{n:>3} {r['priority']} {r['score']:>5} L{r['likelihood']}xI{r['impact']}={r['cell']:<2} "
                  f"cvss {r['cvss']:>4} port {str(r['port'] or '-'):>5}  {r['name'][:70]}  [{r['why']}]")
        print(f"\n{len(rows)} results: " + ", ".join(f"{p} {c}" for p, c in counts.items()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
