"""Terminal labelling tool (no spreadsheet needed). Shows only what an analyst sees, never the engine score.

Findings with the same title (host/port suffix removed) are asked once as a group; type 's' to
label that group row by row instead. Progress is saved after every answer, so you can stop
with Ctrl+C and run it again to continue.

Usage:
    docker exec -it vulnops-ai-engine python -m tools.label_cli /data/label_sheet.csv /data/label_sheet_done.csv
"""
import csv
import os
import re
import sys
from collections import OrderedDict

from tools.label_sheet import BLIND, _read

HELP = ("P1 = fix < 7 days (remote, no auth/default creds, public exploit)  P2 = < 30 days (High, exploit needs conditions)\n"
        "P3 = < 90 days (Medium, CVE without exploit)  P4 = monitor/accept (informational)\n"
        "Answer 1-4, s = split this group row by row, q = save and quit")


def group_key(title: str) -> str:
    return re.sub(r"_\d{1,3}(\.\d{1,3}){3}.*$", "", title or "").strip().lower()


def save(rows, path):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=BLIND, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def ask(prompt):
    while True:
        a = input(prompt).strip().lower()
        if a in ("1", "2", "3", "4", "s", "q"):
            return a
        print("  -> 1, 2, 3, 4, s or q")


def show(r):
    print(f"  #{r['finding_id']} [{r.get('severity')}] {r.get('title')}")
    print(f"     host {r.get('host') or '-'}  port {r.get('port') or '-'}  CVE {r.get('cves') or '-'}")


def main(src, dst):
    rows = _read(dst if os.path.exists(dst) else src)
    groups = OrderedDict()
    for r in rows:
        groups.setdefault(group_key(r.get("title")), []).append(r)
    todo = [g for g in groups.values() if any(not (r.get("manual_priority") or "").strip() for r in g)]
    done = sum(1 for r in rows if (r.get("manual_priority") or "").strip())
    print(HELP)
    print(f"\n{done}/{len(rows)} rows already labelled, {len(todo)} groups to go.\n")
    for i, g in enumerate(todo, 1):
        print(f"--- group {i}/{len(todo)} ({len(g)} finding(s)) ---")
        for r in g[:3]:
            show(r)
        if len(g) > 3:
            print(f"  ... and {len(g) - 3} more with the same title")
        a = ask("Priority for this group [1-4/s/q]: ") if len(g) > 1 else ask("Priority [1-4/q]: ")
        if a == "q":
            break
        if a == "s":
            stop = False
            for r in g:
                show(r)
                b = ask("  Priority [1-4/q]: ")
                if b == "q":
                    stop = True
                    break
                if b != "s":
                    r["manual_priority"] = f"P{b}"
                save(rows, dst)
            if stop:
                break
            continue
        for r in g:
            r["manual_priority"] = f"P{a}"
        save(rows, dst)
    save(rows, dst)
    done = sum(1 for r in rows if (r.get("manual_priority") or "").strip())
    print(f"\n[+] {done}/{len(rows)} rows labelled, saved to {dst}")


if __name__ == "__main__":
    try:
        main(*sys.argv[1:3])
    except KeyboardInterrupt:
        print("\n[!] stopped - answers given so far are saved; run again to continue")
