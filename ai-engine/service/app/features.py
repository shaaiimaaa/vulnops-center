"""Extract scoring features from a DefectDojo finding (CDC Phase 3: CVSS, exploitability,
asset criticality, network exposure). Pure functions, no network calls."""
import json
import os
import re

SEVERITY_TO_CVSS = {"Critical": 9.5, "High": 8.0, "Medium": 5.5, "Low": 3.0, "Info": 0.0}
SEVERITY_NUM = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}

# Sensitive services of the lab victim (Metasploitable 2) and other services that are frequently
# exposed without authentication: FTP (vsftpd 2.3.4, ProFTPD), Telnet, r-services, SMB (Samba 3.0.20),
# Java RMI, ingreslock bind shell, NFS, MySQL, distccd, PostgreSQL, VNC, X11, UnrealIRCd, AJP, Tomcat.
HIGH_RISK_PORTS = {21, 23, 139, 445, 512, 513, 514, 1099, 1524, 2049, 2121, 3306, 3389, 3632,
                   5432, 5900, 6000, 6667, 6697, 8009, 8180, 8787, 2375, 6379, 9200, 11211, 27017}

EXPLOIT_PATTERNS = re.compile(
    r"\*EXPLOIT\*|EDB-ID|exploit-db|exploitdb|metasploit|known exploit|public exploit|"
    r"packetstorm|1337day|exploitpack",
    re.I,
)
TRIVIAL_PATTERNS = re.compile(
    r"no password|without password|unauthenticated|no authentication|default credential|anonymous|"
    r"no credential|default password|default login|default account|weak password|brute force login",
    re.I,
)
BACKDOOR_PATTERNS = re.compile(
    r"backdoor|bind ?shell|root shell|ingreslock|command execution as root",
    re.I,
)
# OpenVAS "Active Check" VTs actually trigger the flaw on the target: the exploit is proven.
ACTIVE_CHECK_PATTERNS = re.compile(r"active check", re.I)
RCE_PATTERNS = re.compile(r"remote code execution|\bRCE\b|command execution|arbitrary command|execute arbitrary", re.I)
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.I)

CRITICALITY_LEVELS = {"very high": 10.0, "high": 8.0, "medium": 5.0, "low": 3.0, "very low": 1.0, "none": 1.0}


def _text(finding: dict) -> str:
    parts = [finding.get("title"), finding.get("description"), finding.get("references"),
             finding.get("mitigation"), finding.get("impact")]
    return "\n".join(str(p) for p in parts if p)


def extract_cvss(finding: dict) -> tuple[float, str]:
    """Return (score 0-10, source). Prefers real CVSS data over the severity label."""
    for key in ("cvssv3_score", "cvssv4_score"):
        if finding.get(key) is not None:
            return float(finding[key]), key
    desc = finding.get("description") or ""
    m = re.search(r"\*\*Severity\*\*:\s*([0-9]+(?:\.[0-9]+)?)", desc)  # OpenVAS parser output
    if m:
        return min(float(m.group(1)), 10.0), "openvas_severity"
    m = re.search(r"CVSS(?:\s*score)?[:=\s]+([0-9]+(?:\.[0-9]+)?)", desc, re.I)  # Nmap/vulners import
    if m:
        return min(float(m.group(1)), 10.0), "description_cvss"
    return SEVERITY_TO_CVSS.get(finding.get("severity", "Info"), 0.0), "severity_label"


def extract_port(finding: dict) -> int | None:
    text = _text(finding)
    for pattern in (r"\*\*Port\*\*:\s*(\d+)", r"\bon port (\d+)", r"\(port (\d+)\)", r"_(\d+)/(?:tcp|udp)"):
        m = re.search(pattern, text)
        if m:
            return int(m.group(1))
    return None


def extract_host(finding: dict) -> str | None:
    text = _text(finding)
    m = re.search(r"\*\*Host\*\*:\s*([0-9a-zA-Z.:-]+)", text) or re.search(r"_(\d{1,3}(?:\.\d{1,3}){3})_", text)
    return m.group(1) if m else None


def extract_cves(finding: dict) -> list[str]:
    ids = [v.get("vulnerability_id") for v in finding.get("vulnerability_ids") or [] if isinstance(v, dict)]
    ids += CVE_PATTERN.findall(_text(finding))
    seen, out = set(), []
    for cve in ids:
        if cve and cve.upper() not in seen:
            seen.add(cve.upper())
            out.append(cve.upper())
    return out


def exploitability(finding: dict) -> tuple[float, str]:
    """0-10: KEV / backdoor > active check > no auth > public exploit > RCE > EPSS > CVE known > nothing."""
    if finding.get("known_exploited"):
        return 10.0, "CISA KEV"
    text = _text(finding)
    if BACKDOOR_PATTERNS.search(text):
        return 10.0, "backdoor / bind shell (no exploit development needed)"
    if ACTIVE_CHECK_PATTERNS.search(finding.get("title") or ""):
        return 9.5, "proven by an active check of the scanner"
    candidates = []
    if EXPLOIT_PATTERNS.search(text):
        candidates.append((8.5, "public exploit referenced"))
    if RCE_PATTERNS.search(text):
        candidates.append((8.0, "remote code / command execution"))
    if TRIVIAL_PATTERNS.search(text):
        candidates.append((9.0, "trivially exploitable (no authentication)"))
    epss = finding.get("epss_score")
    if epss is not None:
        candidates.append((round(2.0 + 8.0 * float(epss), 2), f"EPSS {float(epss):.3f}"))
    if candidates:
        return max(candidates)
    if extract_cves(finding):
        return 4.0, "CVE without known exploit"
    return 2.0, "no exploitability data"


def load_asset_overrides(path: str) -> dict:
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            return {str(k): str(v).lower() for k, v in json.load(fh).items()}
    return {}


def asset_criticality(finding: dict, product_criticality: str | None, overrides: dict) -> tuple[float, str]:
    host = extract_host(finding)
    if host and host in overrides:
        level = overrides[host]
        return CRITICALITY_LEVELS.get(level, 5.0), f"asset file: {host}={level}"
    if product_criticality:
        level = product_criticality.lower()
        return CRITICALITY_LEVELS.get(level, 5.0), f"DefectDojo product: {level}"
    return 5.0, "default (medium)"


def exposure(finding: dict) -> tuple[float, str]:
    port = extract_port(finding)
    if port is None:
        return 3.0, "host-level / no network service"
    if port in HIGH_RISK_PORTS:
        return 9.0, f"port {port}: sensitive service reachable on the network"
    return 6.0, f"port {port}: network service"


def build_features(finding: dict, product_criticality: str | None = None, overrides: dict | None = None) -> dict:
    overrides = overrides or {}
    cvss, cvss_src = extract_cvss(finding)
    expl, expl_src = exploitability(finding)
    asset, asset_src = asset_criticality(finding, product_criticality, overrides)
    expo, expo_src = exposure(finding)
    return {
        "cvss": round(cvss, 2),
        "exploitability": expl,
        "asset_criticality": asset,
        "exposure": expo,
        "severity_num": SEVERITY_NUM.get(finding.get("severity", "Info"), 0),
        "sources": {"cvss": cvss_src, "exploitability": expl_src, "asset_criticality": asset_src, "exposure": expo_src},
        "port": extract_port(finding),
        "host": extract_host(finding),
        "cves": extract_cves(finding),
    }
