"""Remediation suggestions from a local LLM served by Ollama (CDC 3.3, Phase 4).
Never calls a cloud API. Falls back to static templates when Ollama is unavailable."""
import re
import time

import requests

from . import config

# Kept short on purpose: on a CPU-only host, every prompt token costs ~50 ms (measured).
# The fixed instructions come first so Ollama's prompt cache can reuse them across findings.
# Grounded prompt: the model rewrites a validated reference fix for this finding instead of
# inventing versions or commands (a small CPU model hallucinated non-existent versions without it).
PROMPT = """Bank SOC analyst. Write exactly 2 short lines, max 45 words total:
Risk: why this finding is dangerous on this host (1 sentence).
Fix: the reference fix below, adapted to this host (1 sentence). Do not invent versions or commands.

Reference fix: {reference}
Finding: {title} | {severity}, CVSS {cvss}, {priority} | CVE: {cves} | host {host} port {port}
Details: {details}
"""

VERIFY_DEFAULT = "Re-scan the host and port and confirm DefectDojo closes the finding."

TEMPLATES = [
    # Metasploitable 2 services first: a backdoored build is fixed by replacing it, never by "patching".
    (("vsftpd",), "Remove the backdoored vsftpd 2.3.4 build, reinstall vsftpd from a verified package (2.3.5 or later), "
                  "disable anonymous login, and block port 6200/tcp (backdoor shell) at the firewall."),
    (("unrealircd", "unreal ircd"), "Replace the backdoored UnrealIRCd 3.2.8.1 with a build whose checksum is verified, "
                                    "or remove the IRC service; treat the host as compromised and rebuild it."),
    (("ingreslock", "bind shell", "bindshell"), "Remove the ingreslock entry from inetd.conf, kill the root shell on "
                                                        "port 1524, and rebuild the host: an open root shell means full compromise."),
    (("samba", "usermap", "smb"), "Upgrade Samba to 3.0.25 or later, remove the 'username map script' option, "
                                  "disable SMBv1 and restrict ports 139/445 to trusted hosts."),
    (("distcc",), "Disable distccd or start it with --allow restricted to the build hosts, and block port 3632 from other networks."),
    (("php-cgi", "php cgi", "cve-2012-1823"), "Upgrade PHP to 5.3.12 / 5.4.2 or later and stop running PHP in CGI mode "
                                              "(use mod_php or PHP-FPM)."),
    (("tomcat",), "Change the Tomcat manager credentials (tomcat-users.xml), restrict /manager to administrator hosts, "
                  "and upgrade Tomcat to a supported version."),
    (("mysql",), "Set a strong password for the MySQL root account, remove anonymous users, and bind MySQL to 127.0.0.1."),
    (("postgres",), "Change the default postgres password, restrict pg_hba.conf to trusted hosts, and bind to an internal interface."),
    (("vnc",), "Set a strong VNC password or disable the VNC server, and only allow it through an SSH tunnel."),
    (("telnet", "rlogin", "rshd", "rsh service", "rexec"),
     "Disable Telnet and the r-services (rexec, rlogin, rsh) in inetd.conf and use SSH with key authentication instead."),
    (("nfs export", "nfs share", "mountd"), "Restrict /etc/exports to named hosts, never export / , and add root_squash."),
    (("java rmi", "rmi registry"), "Disable the Java RMI registry or bind it to localhost, and block port 1099 from untrusted networks."),
    # generic cases
    (("default credentials", "default / no credentials", "no credentials", "brute force logins", "default password",
      "no password", "without password"),
     "Change the default account passwords, remove unused default accounts, and allow the admin interface only from administrator hosts."),
    (("http", "header", "cleartext"), "Serve the application over HTTPS only, add HSTS and the missing security headers, "
                                       "and disable unused HTTP methods."),
    (("tcp timestamp", "icmp timestamp"), "Disable TCP/ICMP timestamps on the host (sysctl net.ipv4.tcp_timestamps=0) "
                                          "or filter them at the firewall."),
]
DEFAULT_TEMPLATE = ("Apply the vendor patch or upgrade the affected component, restrict network access to the service "
                    "to trusted hosts, and re-scan to confirm the finding is closed.")


def build_prompt(finding: dict, features: dict, score: dict) -> str:
    details = (finding.get("description") or "")
    details = details.split("================ AI SECURITY ANALYSIS")[0]
    # drop OpenVAS header lines already given above (saves prompt tokens)
    details = "\n".join(l for l in details.splitlines()
                         if not re.match(r"\s*\*\*(Name|Host|Port|Threat|Severity)\*\*", l)).strip()[:200]  # shorter prompt = faster CPU prompt evaluation
    return PROMPT.format(
        reference=template_remediation(finding),
        title=finding.get("title", ""),
        severity=finding.get("severity", ""),
        cvss=features["cvss"],
        priority=score["priority"],
        cves=", ".join(features["cves"][:3]) or "none",
        host=features.get("host") or "unknown",
        port=features.get("port") or "n/a",
        details=details,
    )


def template_remediation(finding: dict) -> str:
    title = (finding.get("title") or "").lower() + " " + (finding.get("description") or "").lower()[:400]
    for keywords, text in TEMPLATES:
        if any(k in title for k in keywords):
            return text
    return DEFAULT_TEMPLATE


def complete_sections(text: str, finding: dict, truncated: bool = False) -> tuple[str, bool]:
    """Make sure the plan always has Risk / Fix / Verify. The model writes Risk and Fix; a missing
    or cut one (token cap) is filled from the validated template. Verify is always the validated check. Returns (text, completed_from_template)."""
    sections, current = {}, None
    for line in text.splitlines():
        m = re.match(r"\s*\**\s*(Risk|Fix|Verify|Workaround)\s*\**\s*:\s*\**\s*(.*)", line, re.IGNORECASE)
        if m:
            current = m.group(1).capitalize()
            sections[current] = m.group(2).strip()
        elif current and line.strip():
            sections[current] = (sections[current] + " " + line.strip()).strip()

    # drop empty numbered items left by the token cap ("... 2.")
    sections = {k: re.sub(r"(\s+\d+\.)+\s*$", "", v).strip() for k, v in sections.items()}
    last = current

    def usable(value: str | None, name: str = "") -> bool:
        if not value or len(re.sub(r"[\W\d_]", "", value)) < 12:
            return False
        # the last section the model wrote must end like a finished sentence (token cap or early stop
        # can leave "... block access to port"): otherwise the validated template is used
        return not (name == last and not re.search(r"[.!?`)\]]$", value))

    completed = False
    if not usable(sections.get("Risk"), "Risk"):
        sections["Risk"], completed = f"{finding.get('title') or 'This finding'} is reachable on the network.", True
    if not usable(sections.get("Fix"), "Fix"):
        sections["Fix"], completed = template_remediation(finding), True
    # Verify is not asked from the model (saves ~25 output tokens on CPU): always the validated check
    sections["Verify"] = VERIFY_DEFAULT
    return f"Risk: {sections['Risk']}\nFix: {sections['Fix']}\nVerify: {sections['Verify']}", completed


def ollama_available() -> bool:
    try:
        r = requests.get(f"{config.OLLAMA_URL}/api/tags", timeout=3)
        return r.ok
    except requests.RequestException:
        return False


def _ollama(model: str, prompt: str, timeout: float) -> str:
    r = requests.post(
        f"{config.OLLAMA_URL}/api/generate",
        json={"model": model, "prompt": prompt, "stream": False, "keep_alive": config.OLLAMA_KEEP_ALIVE,
              "options": {"temperature": 0.2, "num_predict": config.OLLAMA_NUM_PREDICT,
                          "num_ctx": config.OLLAMA_NUM_CTX,
                          **({"num_thread": config.OLLAMA_NUM_THREAD} if config.OLLAMA_NUM_THREAD else {})}},
        timeout=timeout,
    )
    r.raise_for_status()
    data = r.json()
    text = (data.get("response") or "").strip()
    if not text:
        raise ValueError("empty LLM response")
    if data.get("eval_count") and data["eval_count"] >= config.OLLAMA_NUM_PREDICT:
        # hit the token cap: drop the unfinished last line instead of showing a cut sentence
        cut = max(text.rfind("\n"), text.rfind(". "))
        if cut > len(text) // 2:
            text = text[: cut + 1].rstrip()
    _ollama.last_stats = {  # Ollama's own timing breakdown, for the KPI report
        "prompt_tokens": data.get("prompt_eval_count"), "output_tokens": data.get("eval_count"),
        "prompt_seconds": round((data.get("prompt_eval_duration") or 0) / 1e9, 2),
        "generation_seconds": round((data.get("eval_duration") or 0) / 1e9, 2),
        "load_seconds": round((data.get("load_duration") or 0) / 1e9, 2),
    }
    return text


_ollama.last_stats = {}


def warmup(model: str | None = None) -> dict:
    """Load the model into RAM so the first finding is not charged the load time."""
    model = model or config.OLLAMA_MODEL
    started = time.perf_counter()
    r = requests.post(f"{config.OLLAMA_URL}/api/generate",
                      json={"model": model, "prompt": "", "keep_alive": config.OLLAMA_KEEP_ALIVE},
                      timeout=config.OLLAMA_TIMEOUT * 2)
    r.raise_for_status()
    return {"model": model, "load_seconds": round(time.perf_counter() - started, 2)}


def generate_remediation(finding: dict, features: dict, score: dict) -> dict:
    """Main model -> optional lighter fallback model -> static template (CDC section 6)."""
    prompt = build_prompt(finding, features, score)
    errors = []
    t0 = time.perf_counter()
    models = [config.OLLAMA_MODEL]
    if config.OLLAMA_FALLBACK_MODEL and config.OLLAMA_FALLBACK_MODEL not in (config.OLLAMA_MODEL, "none"):
        models.append(config.OLLAMA_FALLBACK_MODEL)
    for i, model in enumerate(models):
        started = time.perf_counter()
        try:
            raw = _ollama(model, prompt, config.OLLAMA_TIMEOUT)
            stats = getattr(_ollama, "last_stats", {}) or {}
            truncated = bool(stats.get("output_tokens")) and stats["output_tokens"] >= config.OLLAMA_NUM_PREDICT
            text, completed = complete_sections(raw, finding, truncated)
            return {"text": text, "source": f"ollama:{model}", "seconds": round(time.perf_counter() - started, 2),
                    "stats": stats, "completed_from_template": completed,
                    "fallback": i > 0, **({"error": "; ".join(errors)} if errors else {})}
        except (requests.RequestException, ValueError) as exc:
            errors.append(f"{model}: {str(exc)[:150]}")
    # seconds = total time spent before falling back, so KPI reports include failed attempts
    return {"text": template_remediation(finding), "source": "static-template",
            "seconds": round(time.perf_counter() - t0, 2),
            "fallback": True, "error": "; ".join(errors)[:300]}
