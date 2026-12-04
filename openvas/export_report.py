import os
import subprocess

# GMP credentials come from the environment (see .env.example), never from the code.
USER = os.getenv("OPENVAS_USERNAME", "admin")
PASSWORD = os.getenv("OPENVAS_PASSWORD", "")
if not PASSWORD:
    raise SystemExit("OPENVAS_PASSWORD is not set (see .env.example)")


xml = subprocess.check_output(
[
"docker",
"exec",
"--user",
"gvm",
"greenbone-community-edition-gvm-tools-1",
"gvm-cli",
"--gmp-username",
USER,
"--gmp-password",
PASSWORD,
"socket",
"--xml",
"<get_reports/>"
]
)

with open("openvas_report.xml","wb") as f:
    f.write(xml)


print("Report exported")
