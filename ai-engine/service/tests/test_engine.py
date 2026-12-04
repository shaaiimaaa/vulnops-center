import json

import pytest

from app import features as feat, llm, notes, scoring

VICTIM = "192.168.47.129"  # Metasploitable 2 in the VMware lab (same IP as samples/)

OPENVAS_VSFTPD = {
    "id": 186, "severity": "High", "test": 49, "known_exploited": False, "epss_score": None,
    "title": f"vsftpd Compromised Source Packages Backdoor Vulnerability_{VICTIM}_21/tcp",
    "description": f"**Name**: vsftpd Compromised Source Packages Backdoor Vulnerability\n**Host**: {VICTIM}\n"
                   "**Port**: 21/tcp\n**Threat**: High\n**Severity**: 7.5\n"
                   "**Description**: vsftpd 2.3.4 contains a backdoor which opens a shell on port 6200/tcp.",
    "vulnerability_ids": [{"vulnerability_id": "CVE-2011-2523"}],
}
NMAP_SAMBA = {
    "id": 300, "severity": "High", "known_exploited": False, "epss_score": None,
    "title": "Samba smbd 3.0.20-Debian - CVE-2007-2447 (port 445)",
    "description": "Detected via Nmap+vulners on port 445. Service: Samba smbd 3.0.20-Debian. "
                   "Reference: https://vulners.com/cve/CVE-2007-2447",
    "vulnerability_ids": [{"vulnerability_id": "CVE-2007-2447"}],
}
OPENVAS_MYSQL = {
    "id": 301, "severity": "High", "known_exploited": False, "epss_score": None,
    "title": f"MySQL / MariaDB weak password_{VICTIM}_3306/tcp",
    "description": f"**Host**: {VICTIM}\n**Port**: 3306/tcp\n**Severity**: 9.0\n"
                   "It was possible to login into the remote MySQL as root with no password.",
}
INFO = {"id": 1, "severity": "Info", "title": f"OS Detection Consolidation and Reporting_{VICTIM}_general/tcp",
        "description": f"**Host**: {VICTIM}\n**Port**: general/tcp\n**Severity**: 0.0"}


def test_openvas_features():
    x = feat.build_features(OPENVAS_VSFTPD)
    assert x["cvss"] == 7.5 and x["sources"]["cvss"] == "openvas_severity"
    assert x["port"] == 21 and x["host"] == VICTIM
    assert x["exploitability"] == 10.0 and "backdoor" in x["sources"]["exploitability"]
    assert x["exposure"] == 9.0


def test_no_password_is_trivially_exploitable():
    x = feat.build_features(OPENVAS_MYSQL)
    assert x["exploitability"] == 9.0 and x["port"] == 3306 and x["exposure"] == 9.0


def test_nmap_features_cve_and_severity_fallback():
    x = feat.build_features(NMAP_SAMBA)
    assert x["cves"] == ["CVE-2007-2447"]
    assert x["sources"]["cvss"] == "severity_label" and x["cvss"] == 8.0
    assert x["exploitability"] == 4.0


def test_kev_wins():
    x = feat.build_features({**NMAP_SAMBA, "known_exploited": True})
    assert x["exploitability"] == 10.0


def test_asset_override_and_product():
    assert feat.asset_criticality(OPENVAS_VSFTPD, None, {VICTIM: "very high"})[0] == 10.0
    assert feat.asset_criticality(OPENVAS_VSFTPD, "low", {})[0] == 3.0
    assert feat.asset_criticality(OPENVAS_VSFTPD, None, {})[0] == 5.0


def test_matrix_score_and_priority():
    s = scoring.score_finding(feat.build_features(OPENVAS_VSFTPD))
    # likelihood = 0.6*10 + 0.4*9 = 9.6 (level 5); impact = 7.5 * (0.5 + 0.05*5) = 5.625 -> 5.62 (level 3)
    # score = sqrt(9.6 * 5.62) = 7.35 ; cell 5x3 = 15 -> P2, but backdoor on exposed port -> P1
    assert s["matrix"]["likelihood"] == 9.6 and s["matrix"]["impact"] == 5.62
    assert s["matrix"]["cell"] == 15 and s["risk_score"] == 7.35
    assert s["priority"] == "P1" and s["rules_priority"] == "P1" and s["method"] == scoring.RULES_VERSION


def test_asset_criticality_raises_impact():
    x = feat.build_features(NMAP_SAMBA)
    low, high = {**x, "asset_criticality": 1.0}, {**x, "asset_criticality": 10.0}
    assert scoring.impact(low) < scoring.impact(high) == 8.0
    assert scoring.rules_score(low) < scoring.rules_score(high)


def test_geometric_mean_punishes_unreachable_findings():
    # same factors in total, but one is reachable and exploitable, the other is not
    exposed = {"cvss": 6.0, "exploitability": 9.0, "asset_criticality": 5.0, "exposure": 9.0, "severity_num": 2}
    hidden = {"cvss": 10.0, "exploitability": 2.0, "asset_criticality": 5.0, "exposure": 3.0, "severity_num": 4}
    assert scoring.rules_score(exposed) > scoring.rules_score(hidden)


def test_info_is_capped():
    s = scoring.score_finding(feat.build_features(INFO))
    assert s["risk_score"] <= 3.9 and s["priority"] == "P4"


def test_note_roundtrip():
    x = feat.build_features(OPENVAS_VSFTPD)
    s = scoring.score_finding(x)
    rem = {"text": "1. Reinstall vsftpd\n2. Block 6200/tcp", "source": "ollama:mistral", "seconds": 12.3, "fallback": False}
    entry = notes.build_note(OPENVAS_VSFTPD, s, rem)
    parsed = notes.parse_note(entry)
    assert parsed["risk_score"] == 7.35 and parsed["priority"] == "P1"
    assert parsed["likelihood"] == 5 and parsed["impact"] == 3
    assert parsed["remediation"].startswith("1. Reinstall vsftpd")
    latest = notes.latest_ai_note([{"id": 1, "entry": "human note", "date": "2026-11-29T10:00"},
                                   {"id": 2, "entry": entry, "date": "2026-11-29T11:00"}])
    assert latest["note_id"] == 2


def test_llm_fallback_template(monkeypatch):
    monkeypatch.setattr(llm.config, "OLLAMA_URL", "http://127.0.0.1:9")  # nothing listens there
    x = feat.build_features(OPENVAS_VSFTPD)
    out = llm.generate_remediation(OPENVAS_VSFTPD, x, scoring.score_finding(x))
    assert out["fallback"] is True and "vsftpd" in out["text"]


def test_prompt_contains_context():
    x = feat.build_features(NMAP_SAMBA)
    p = llm.build_prompt(NMAP_SAMBA, x, scoring.score_finding(x))
    assert "CVE-2007-2447" in p and "445" in p and "Reference fix:" in p


def test_api_analyze_writes_note(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main

    written = []
    monkeypatch.setattr(main.dojo, "finding", lambda fid: OPENVAS_VSFTPD)
    monkeypatch.setattr(main.dojo, "product_criticality", lambda f: None)
    monkeypatch.setattr(main.dojo, "notes", lambda fid: [])
    monkeypatch.setattr(main.dojo, "add_note", lambda fid, entry: written.append(entry) or {"id": 99})
    monkeypatch.setattr(main.llm, "generate_remediation",
                        lambda f, x, s: {"text": "patch", "source": "ollama:mistral", "seconds": 1.0, "fallback": False})
    client = TestClient(main.app)
    r = client.post("/findings/186/analyze")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["note_id"] == 99 and body["priority"] == "P1" and body["llm"]["source"] == "ollama:mistral"
    assert "[VOC-AI]" in written[0]
    # second call is skipped because a note already exists
    monkeypatch.setattr(main.dojo, "notes", lambda fid: [{"id": 99, "entry": written[0], "date": "x"}])
    assert client.post("/findings/186/analyze").json()["status"].startswith("skipped")


def test_api_key(monkeypatch):
    from fastapi.testclient import TestClient
    from app import main
    monkeypatch.setattr(main.config, "API_KEY", "s3cret")
    monkeypatch.setattr(main.dojo, "finding", lambda fid: OPENVAS_VSFTPD)
    monkeypatch.setattr(main.dojo, "product_criticality", lambda f: None)
    client = TestClient(main.app)
    assert client.get("/findings/186/score").status_code == 401
    assert client.get("/findings/186/score", headers={"X-API-Key": "s3cret"}).status_code == 200


def test_train_model(tmp_path):
    import csv, random
    from tools import train_model
    random.seed(1)
    path = tmp_path / "d.csv"
    with open(path, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["cvss", "exploitability", "asset_criticality", "exposure",
                                           "severity_num", "rules_priority", "manual_priority"])
        w.writeheader()
        for _ in range(60):
            x = {"cvss": round(random.uniform(0, 10), 1), "exploitability": random.choice([2, 4, 8.5, 9, 10]),
                 "asset_criticality": random.choice([3, 5, 8]), "exposure": random.choice([3, 6, 9])}
            x["severity_num"] = 4 if x["cvss"] >= 9 else 3 if x["cvss"] >= 7 else 2 if x["cvss"] >= 4 else 1
            p = scoring.priority_from_score(scoring.rules_score(x))
            w.writerow({**x, "rules_priority": p, "manual_priority": p})
    model_path = str(tmp_path / "m.joblib")
    train_model.main(str(path), model_path)
    report = json.load(open(model_path.replace(".joblib", "_report.json")))
    assert report["rules_accuracy"] == 1.0 and 0 <= report["rf_accuracy"] <= 1


def test_default_credentials_count_as_trivially_exploitable():
    f = {"title": "Apache Tomcat Manager Default / No Credentials", "severity": "Critical",
         "description": "**Severity**: 10.0\nThe manager uses default credentials tomcat:tomcat.", "file_path": "192.168.47.129:8180"}
    score, src = feat.exploitability(f)
    assert score == 9.0 and "no authentication" in src


def test_llm_uses_fallback_model(monkeypatch):
    calls = []

    def fake(model, prompt, timeout):
        calls.append(model)
        if model == "mistral":
            raise llm.requests.Timeout("read timeout")
        return "1. Upgrade"
    monkeypatch.setattr(llm, "_ollama", fake)
    monkeypatch.setattr(llm.config, "OLLAMA_MODEL", "mistral")
    monkeypatch.setattr(llm.config, "OLLAMA_FALLBACK_MODEL", "phi3:mini")
    x = feat.build_features(OPENVAS_VSFTPD)
    out = llm.generate_remediation(OPENVAS_VSFTPD, x, scoring.score_finding(x))
    assert calls == ["mistral", "phi3:mini"] and out["source"] == "ollama:phi3:mini" and out["fallback"] is True


def test_label_sheet_roundtrip(tmp_path):
    from tools import label_sheet
    ds = tmp_path / "dataset.csv"
    ds.write_text("finding_id,title,severity,host,port,cves,cvss,rules_score,manual_priority\n"
                  "1,Samba,High,h,445,,7.5,7.6,\n2,ICMP,Info,h,,,0,2.8,\n", encoding="utf-8")
    sheet = tmp_path / "sheet.csv"
    label_sheet.make(str(ds), str(sheet))
    text = sheet.read_text(encoding="utf-8")
    assert "rules_score" not in text and "cvss" not in text
    sheet.write_text(text.replace("Samba,High,h,445,,", "Samba,High,h,445,,p2").replace(",h,,,\n", ",h,,,P4\n"), encoding="utf-8")
    out = tmp_path / "out.csv"
    label_sheet.merge(str(ds), str(sheet), str(out))
    assert "P2" in out.read_text() and "P4" in out.read_text() and "7.6" in out.read_text()


def test_label_cli_groups_and_saves(tmp_path, monkeypatch):
    from tools import label_cli
    src = tmp_path / "sheet.csv"
    src.write_text("finding_id,title,severity,host,port,cves,manual_priority\n"
                   "1,TCP Timestamps_192.168.47.129_general/tcp,Info,192.168.47.129,,,\n"
                   "2,TCP Timestamps_192.168.47.130_general/tcp,Info,192.168.47.130,,,\n"
                   "3,MySQL root without password,High,192.168.47.129,3306,,\n", encoding="utf-8")
    answers = iter(["4", "1"])
    monkeypatch.setattr("builtins.input", lambda _: next(answers))
    dst = tmp_path / "done.csv"
    label_cli.main(str(src), str(dst))
    out = dst.read_text()
    assert out.count("P4") == 2 and "P1" in out


def test_matrix_guardrails():
    backdoor = {"cvss": 5.0, "exploitability": 10.0, "asset_criticality": 3.0, "exposure": 9.0, "severity_num": 2}
    assert scoring.priority_from_cell(scoring.matrix(backdoor)["cell"]) == "P3"
    assert scoring.rules_priority(backdoor) == "P1"                      # backdoor on exposed port
    critical = {"cvss": 9.8, "exploitability": 2.0, "asset_criticality": 3.0, "exposure": 3.0, "severity_num": 4}
    assert scoring.priority_from_cell(scoring.matrix(critical)["cell"]) == "P3"
    assert scoring.rules_priority(critical) == "P2"                      # CVSS >= 9 never below P2
    info = {**backdoor, "severity_num": 0}
    assert scoring.rules_priority(info) == "P4"                          # info never escalated


def test_matrix_levels():
    assert [scoring.to_level(v) for v in (0, 1.99, 2, 5.9, 6, 8, 10)] == [1, 1, 2, 3, 4, 5, 5]


def test_prompt_is_grounded_on_reference_fix():
    x = feat.build_features(OPENVAS_VSFTPD)
    p = llm.build_prompt(OPENVAS_VSFTPD, x, scoring.score_finding(x))
    assert "Reference fix: Remove the backdoored vsftpd 2.3.4" in p and "Do not invent versions" in p


def test_truncated_llm_plan_is_completed_from_template():
    cut = "Risk: vsftpd 2.3.4 opens a root shell to anyone.\n\nFix:\n1. Update vsftpd to\n2."
    text, completed = llm.complete_sections(cut, OPENVAS_VSFTPD, truncated=True)
    assert completed is True
    assert text.startswith("Risk: vsftpd 2.3.4 opens a root shell to anyone.")
    assert "verified package" in text and "Verify: Re-scan" in text


def test_complete_llm_plan_is_kept():
    full = ("**Risk:** The vsftpd backdoor gives a root shell to anyone.\n"
            "**Fix:** Reinstall vsftpd from the Debian archive and firewall the backdoor shell.\n"
            "**Verify:** nc host 6200 must be refused.")
    text, completed = llm.complete_sections(full, OPENVAS_VSFTPD)
    assert completed is False and "firewall the backdoor shell" in text and "Verify: Re-scan" in text


def test_default_credentials_template_for_unknown_product():
    from app.llm import template_remediation
    text = template_remediation({"title": "Web admin console Default / No Credentials (HTTP)_192.168.47.129_8080/tcp"})
    assert "default account passwords" in text and "Upgrade" not in text


def test_metasploitable_templates():
    from app.llm import template_remediation
    assert "username map script" in template_remediation({"title": "Samba MS-RPC Remote Shell Command Execution"})
    assert "UnrealIRCd" in template_remediation({"title": "Check for Backdoor in UnrealIRCd_192.168.47.129_6667/tcp"})
    assert "--allow" in template_remediation({"title": "DistCC Remote Code Execution Vulnerability"})
    assert "ingreslock" in template_remediation({"title": "Possible Backdoor: Ingreslock", "description": "bind shell"})


def test_unfinished_fix_sentence_is_replaced_by_template():
    from app.llm import complete_sections
    finding = {"title": "Apache Tomcat Manager Default Credentials"}
    text, completed = complete_sections("Risk: Default credentials give full manager access.\nFix: Upgrade and block access to port", finding)
    assert completed and "Tomcat manager credentials" in text and "to port\n" not in text


def test_active_check_and_rce_raise_exploitability():
    ghostcat = {"title": f"Apache Tomcat AJP RCE Vulnerability (Ghostcat) - Active Check_{VICTIM}_8009/tcp",
                "severity": "Critical", "description": f"**Host**: {VICTIM}\n**Port**: 8009/tcp\n**Severity**: 9.8"}
    x = feat.build_features(ghostcat)
    assert x["exploitability"] == 9.5 and x["exposure"] == 9.0
    assert scoring.score_finding(x)["priority"] == "P1"
    distcc = {"title": "DistCC RCE Vulnerability (CVE-2004-2687)", "severity": "Critical",
              "description": "**Port**: 3632/tcp\n**Severity**: 9.3\nRemote code execution through distccd."}
    assert feat.exploitability(distcc) == (8.0, "remote code / command execution")


def test_real_metasploitable2_report_ranking():
    import pathlib
    from tools import score_report
    report = pathlib.Path(__file__).resolve().parents[3] / "samples" / "openvas-metasploitable2.xml"
    rows = score_report.rank(score_report.findings_from_report(str(report)))
    assert len(rows) == 58
    top = " ".join(r["name"] for r in rows[:8])
    assert "Ingreslock" in top and "vsftpd" in top
    assert all(r["priority"] == "P1" for r in rows[:5])
    assert rows[-1]["priority"] == "P4"
