"""Blind labelling helper, so the manual classification is not influenced by the engine's score.

  make : dataset.csv -> label_sheet.csv (only what an analyst sees: title, severity, host, port, CVEs)
  merge: label_sheet.csv (manual_priority filled) + dataset.csv -> dataset_labelled.csv

Usage (inside the ai-engine container):
    python -m tools.label_sheet make  /data/dataset.csv /data/label_sheet.csv
    python -m tools.label_sheet merge /data/dataset.csv /data/label_sheet.csv /data/dataset_labelled.csv
"""
import csv
import sys

BLIND = ["finding_id", "title", "severity", "host", "port", "cves", "manual_priority"]


def _read(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        sample = fh.read(4096)
        fh.seek(0)
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")  # LibreOffice may save with ';'
        return list(csv.DictReader(fh, dialect=dialect))


def make(dataset, sheet):
    rows = _read(dataset)
    with open(sheet, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=BLIND, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(f"[+] {len(rows)} rows written to {sheet} (scores hidden). Fill manual_priority with P1/P2/P3/P4.")


def merge(dataset, sheet, out):
    labels = {r["finding_id"]: (r.get("manual_priority") or "").strip().upper() for r in _read(sheet)}
    rows = _read(dataset)
    for r in rows:
        r["manual_priority"] = labels.get(r["finding_id"], "")
    with open(out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    done = sum(1 for r in rows if r["manual_priority"] in ("P1", "P2", "P3", "P4"))
    print(f"[+] {done}/{len(rows)} labelled rows written to {out}")


if __name__ == "__main__":
    cmd, *args = sys.argv[1:]
    {"make": make, "merge": merge}[cmd](*args)
