"""Export active DefectDojo findings with their scoring features to a CSV.

The column `manual_priority` is left EMPTY on purpose: an analyst (you) fills it with
P1/P2/P3/P4 by hand. That manual classification is the ground truth used by train_model.py
to measure accuracy (CDC KPI: > 75 %).

Usage (inside the ai-engine container):
    python -m tools.export_dataset /data/dataset.csv
"""
import csv
import sys

from app import features as feat, scoring
from app.config import ASSET_CRITICALITY_FILE
from app.dojo import DojoClient

COLUMNS = ["finding_id", "title", "severity", "host", "port", "cves", "cvss", "exploitability",
           "asset_criticality", "exposure", "severity_num", "rules_score", "rules_v1_priority", "rules_priority", "manual_priority"]


def main(path: str):
    dojo = DojoClient()
    overrides = feat.load_asset_overrides(ASSET_CRITICALITY_FILE)
    rows = []
    for f in dojo.findings(active="true"):
        x = feat.build_features(f, dojo.product_criticality(f), overrides)
        s = scoring.rules_score(x)
        rows.append({"finding_id": f["id"], "title": f.get("title", "")[:150], "severity": f.get("severity"),
                     "host": x["host"], "port": x["port"], "cves": " ".join(x["cves"]),
                     **{k: x[k] for k in scoring.FEATURE_ORDER},
                     "rules_score": s, "rules_v1_priority": scoring.priority_from_score(s),
                     "rules_priority": scoring.rules_priority(x, s), "manual_priority": ""})
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print(f"[+] {len(rows)} findings exported to {path}. Fill the manual_priority column (P1-P4).")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/data/dataset.csv")
