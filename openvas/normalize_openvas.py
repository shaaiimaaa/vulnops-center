#!/usr/bin/env python3
import xml.etree.ElementTree as ET
import sys

if len(sys.argv) != 3:
    print("Usage: python3 normalize_openvas.py input.xml output.xml")
    sys.exit(1)

input_file = sys.argv[1]
output_file = sys.argv[2]

tree = ET.parse(input_file)
root = tree.getroot()

# Remove OpenVAS API wrapper
if root.tag == "get_reports_response":
    report = root.find("report")
else:
    report = root

if report is None:
    print("[-] Report not found")
    sys.exit(1)

new_tree = ET.ElementTree(report)

ET.indent(new_tree, space="  ")

new_tree.write(
    output_file,
    encoding="utf-8",
    xml_declaration=True
)

print(f"[+] Normalized XML saved: {output_file}")

