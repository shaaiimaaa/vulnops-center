import subprocess
import xml.etree.ElementTree as ET


import os

# GMP credentials come from the environment (see .env.example), never from the code.
USER = os.getenv("OPENVAS_USERNAME", "admin")
PASSWORD = os.getenv("OPENVAS_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("OPENVAS_PASSWORD is not set (see .env.example)")


def gvm(xml):
    cmd=f"""docker exec --user gvm greenbone-community-edition-gvm-tools-1 \
gvm-cli --gmp-username {USER} --gmp-password {PASSWORD} socket --xml '{xml}'"""

    return subprocess.check_output(
        cmd,
        shell=True,
        text=True
    )


print("[+] Getting reports")


data=gvm("""
<get_reports/>
""")


root=ET.fromstring(data)


reports=root.findall(".//report")


if not reports:
    print("[-] No reports found")
    exit()


# take latest report
report=reports[-1]


report_id=report.attrib["id"]


print("[+] Report ID:")
print(report_id)


print("[+] Exporting full report")


xml=gvm(f"""
<get_reports
 report_id="{report_id}"
 details="1"
 filter="apply_overrides=0 min_qod=70 rows=1000"
/>
""")


with open(
    "full_openvas_report.xml",
    "w"
) as f:
    f.write(xml)


print("[+] Full XML exported")
