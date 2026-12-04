import sys
import time
from config import TARGETS


def select_target():

    if len(sys.argv) != 2:
        print("Usage: python3 orchestrator.py " + "|".join(TARGETS))
        exit()

    target=sys.argv[1]

    if target not in TARGETS:
        print("Unknown target")
        exit()

    return TARGETS[target]


def create_scan(target):

    print("[+] Creating OpenVAS scan")

    ip=target["ip"]

    print(f"[+] Target IP: {ip}")

    # later:
    # create target using GVM API
    # create task
    # start task

    print("[+] Scan started")


def wait_scan():

    print("[+] Waiting OpenVAS result")

    time.sleep(5)

    print("[+] Scan finished")


def export_report():

    print("[+] Exporting XML report")

    # call your existing:
    # export_full_report.py

    print("[+] XML exported")


def send_defectdojo():

    print("[+] Sending results to DefectDojo")

    import subprocess

    import os
    xml_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "openvas", "openvas_report.xml")

    result = subprocess.run(
        [
            "python3",
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts", "import_openvas_to_dojo.py"),
            xml_file
        ],
        capture_output=True,
        text=True
    )

    print(result.stdout)

    if result.returncode != 0:
        print(result.stderr)
        raise Exception("DefectDojo import failed")

    print("[+] Imported")


def run_ai():

    print("[+] Starting AI analysis")

    # call ai-engine

    print("[+] AI completed")


if __name__=="__main__":

    target=select_target()

    create_scan(target)

    wait_scan()

    export_report()

    send_defectdojo()

    run_ai()

    print("\n[+] Pipeline completed")
