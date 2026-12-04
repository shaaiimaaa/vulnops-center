#!/usr/bin/env python3
import xml.etree.ElementTree as ET
import sys

if len(sys.argv) != 3:
    print("Usage: python3 fix_openvas_xml.py input.xml output.xml")
    sys.exit(1)

input_file = sys.argv[1]
output_file = sys.argv[2]

tree = ET.parse(input_file)
root = tree.getroot()

# DefectDojo OpenVAS parser expects get_reports_response/report
if root.tag == "get_reports_response":
    print("[+] XML already compatible with OpenVAS parser")
    tree.write(
        output_file,
        encoding="utf-8",
        xml_declaration=True
    )

else:
    print("[-] Unexpected XML format")
    sys.exit(1)

print("[+] Created:")
print(output_file)

