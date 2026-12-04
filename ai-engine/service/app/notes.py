"""Format the AI analysis as a DefectDojo note, and parse it back (used by the dashboard)."""
import json
import re

from . import config

DATA_PREFIX = "VOC-AI-DATA: "


def build_note(finding: dict, score: dict, remediation: dict | None, features: dict | None = None) -> str:
    f = score["factors"]
    m = score["matrix"]
    src = score["factor_sources"]
    lines = [
        f"{config.NOTE_MARKER} Risk score {score['risk_score']}/10 - {score['risk_level']} - "
        f"Priority {score['priority']} ({score['priority_label']})",
        "",
        f"Method: {score['method']} (rules priority {score['rules_priority']}"
        + (f", ML priority {score['ml_priority']})" if score.get("ml_priority") else ")"),
        f"Matrix: likelihood {m['likelihood_level']}/5 x impact {m['impact_level']}/5 = {m['cell']}/25",
        f"Likelihood {m['likelihood']}/10:",
        f"- Exploitability {f['exploitability']} ({src['exploitability']})",
        f"- Network exposure {f['exposure']} ({src['exposure']})",
        f"Impact {m['impact']}/10:",
        f"- CVSS {f['cvss']} ({src['cvss']})",
        f"- Asset criticality {f['asset_criticality']} ({src['asset_criticality']})",
    ]
    if remediation:
        lines += ["", f"Remediation ({remediation['source']}, {remediation['seconds']} s):", remediation["text"]]
    else:
        lines += ["", f"No LLM remediation: score below threshold {config.LLM_MIN_SCORE}."]
    data = {
        "finding_id": finding.get("id"),
        "risk_score": score["risk_score"],
        "risk_level": score["risk_level"],
        "priority": score["priority"],
        "method": score["method"],
        "host": (features or {}).get("host"),
        "port": (features or {}).get("port"),
        "factors": f,
        "likelihood": m["likelihood_level"],
        "impact": m["impact_level"],
        "llm_source": remediation["source"] if remediation else None,
        "llm_seconds": remediation["seconds"] if remediation else None,
    }
    lines += ["", DATA_PREFIX + json.dumps(data, separators=(",", ":"))]
    return "\n".join(lines)


def parse_note(entry: str) -> dict | None:
    if not entry or config.NOTE_MARKER not in entry:
        return None
    m = re.search(re.escape(DATA_PREFIX) + r"(\{.*\})", entry)
    if not m:
        return None
    try:
        data = json.loads(m.group(1))
    except json.JSONDecodeError:
        return None
    rem = re.search(r"Remediation \(([^,]+), [^)]*\):\n([\s\S]*?)\n\n" + re.escape(DATA_PREFIX), entry)
    data["remediation"] = rem.group(2).strip() if rem else None
    return data


def latest_ai_note(notes: list[dict]) -> dict | None:
    for note in sorted(notes, key=lambda n: n.get("date") or "", reverse=True):
        parsed = parse_note(note.get("entry", ""))
        if parsed:
            parsed["note_id"] = note.get("id")
            parsed["date"] = note.get("date")
            return parsed
    return None
