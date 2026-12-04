import json
import os
import re
import shutil
import signal
import subprocess
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import requests
from flask import Flask, jsonify, request

PORT = int(os.getenv("PORT", "8082"))
DD_API_URL = os.getenv("DD_API_URL", "http://nginx:8080/api/v2").rstrip("/")
DD_API_TOKEN = os.getenv("DD_API_TOKEN")
OPENVAS_USERNAME = os.getenv("OPENVAS_USERNAME", "admin")
OPENVAS_PASSWORD = os.getenv("OPENVAS_PASSWORD", "")
OPENVAS_SOCKET_PATH = os.getenv("OPENVAS_SOCKET_PATH", "/run/gvmd/gvmd.sock")
REPORTS_PATH = os.getenv("REPORTS_PATH", "/reports")
SCRIPTS_ROOT = os.getenv("SCRIPTS_ROOT", "/scripts")
SCANNERS_ROOT = os.getenv("SCANNERS_ROOT", "/scanners")
NMAP_TIMEOUT_SECONDS = int(os.getenv("NMAP_TIMEOUT_SECONDS", "600"))
OPENVAS_TIMEOUT_SECONDS = int(os.getenv("OPENVAS_TIMEOUT_SECONDS", "900"))
MAX_CONCURRENT_JOBS = int(os.getenv("MAX_CONCURRENT_JOBS", "2"))
AI_ENGINE_URL = os.getenv("AI_ENGINE_URL", "http://vulnops-ai-engine:8000").rstrip("/")
VOC_AI_API_KEY = os.getenv("VOC_AI_API_KEY", "")
AI_ANALYSIS_ENABLED = os.getenv("AI_ANALYSIS_ENABLED", "true").lower() in {"1", "true", "yes"}
AI_TIMEOUT_SECONDS = int(os.getenv("AI_TIMEOUT_SECONDS", "900"))

NMAP_SCRIPT = os.path.join(SCRIPTS_ROOT, "scan_and_import.py")
OPENVAS_SCRIPT = os.path.join(SCANNERS_ROOT, "openvas_run_scan.py")
OPENVAS_IMPORT_SCRIPT = os.path.join(SCRIPTS_ROOT, "import_openvas_to_dojo.py")

app = Flask(__name__)

JOB_STORE = {}
ACTIVE_PROCESSES = {}
JOB_LOCK = threading.Lock()

VALID_SCAN_TYPES = {"nmap", "openvas"}
JOB_STATUS = {
    "PENDING": "PENDING",
    "RUNNING": "RUNNING",
    "IMPORTING": "IMPORTING",
    "AI_ANALYSIS": "AI_ANALYSIS",
    "COMPLETED": "COMPLETED",
    "FAILED": "FAILED",
    "CANCELLED": "CANCELLED",
}


def iso_now():
    return datetime.now(timezone.utc).isoformat()


def safe_summary(text):
    value = (text or "").replace("\r", " ").replace("\n", " ")
    value = re.sub(r"\s+", " ", value).strip()
    if not value:
        return "Scan execution failed."
    return value[:220] + ("..." if len(value) > 220 else "")


def validate_target(target):
    if not isinstance(target, str) or not target.strip():
        raise ValueError("Target is required.")
    normalized = target.strip()
    if not re.fullmatch(r"[A-Za-z0-9.-]+", normalized):
        raise ValueError("Target must be an IP or hostname without shell metacharacters.")
    return normalized


def validate_ports(ports):
    if ports is None or ports == "":
        return None
    value = str(ports).strip()
    if not value:
        return None
    if not re.fullmatch(r"(\d+|\d+-\d+)(,(\d+|\d+-\d+))*", value):
        raise ValueError("Ports must be a comma-separated list such as 80,443 or 22-25.")
    return value


def get_job(job_id):
    with JOB_LOCK:
        return JOB_STORE.get(job_id)


def update_job(job_id, patch):
    with JOB_LOCK:
        current = JOB_STORE.get(job_id)
        if not current:
            return None
        current.update(patch)
        current["updated_at"] = iso_now()
        return current


def set_job_status(job_id, status, extra=None):
    current = get_job(job_id)
    if not current:
        return None
    patch = {"status": status}
    if status == JOB_STATUS["RUNNING"] and not current.get("started_at"):
        patch["started_at"] = iso_now()
    if status in {JOB_STATUS["COMPLETED"], JOB_STATUS["FAILED"], JOB_STATUS["CANCELLED"]} and not current.get("completed_at"):
        patch["completed_at"] = iso_now()
    if extra:
        patch.update(extra)
    return update_job(job_id, patch)


def parse_finding_count(output):
    match = re.search(r"(\d+)\s+findings?\s+(?:extract|import|created)", output, flags=re.IGNORECASE)
    if not match:
        return None
    value = int(match.group(1))
    return value if value >= 0 else None


def parse_test_id(output):
    matches = re.findall(r"test_id=(\d+)", output or "")
    return int(matches[-1]) if matches else None


def run_ai_analysis(job_id, test_id):
    """Ask the AI engine to score (and explain) the findings of the imported test.

    A failure here never fails the scan: findings are already in DefectDojo and can be
    analysed later with POST /analyze/batch. The outcome is stored on the job as ai_analysis.
    """
    if not AI_ANALYSIS_ENABLED:
        return {"status": "disabled"}
    if not test_id:
        return {"status": "skipped", "reason": "DefectDojo test id unknown"}
    set_job_status(job_id, JOB_STATUS["AI_ANALYSIS"])
    headers = {"Content-Type": "application/json"}
    if VOC_AI_API_KEY:
        headers["X-API-Key"] = VOC_AI_API_KEY
    try:
        response = requests.post(
            f"{AI_ENGINE_URL}/analyze/batch",
            json={"test_id": int(test_id)},
            headers=headers,
            timeout=AI_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        return {"status": "failed", "reason": safe_summary(str(exc))}
    if response.status_code >= 400:
        return {"status": "failed", "reason": f"AI engine HTTP {response.status_code}"}
    try:
        payload = response.json()
    except ValueError:
        return {"status": "failed", "reason": "AI engine returned invalid JSON"}
    summary = {k: payload.get(k) for k in ("selected", "analysed", "skipped", "errors", "total_seconds") if k in payload}
    summary["scoring_seconds_max"] = payload.get("max_scoring_seconds")
    summary["llm_seconds_max"] = payload.get("max_llm_seconds")
    if isinstance(summary.get("errors"), list):
        summary["errors"] = len(summary["errors"])
    summary["status"] = "completed"
    return summary


def sync_dojo_metadata(job):
    if not DD_API_TOKEN:
        return job

    job_id = job["job_id"]
    target = job.get("target")
    port_value = job.get("target_ports")
    title_hints = [f"runner-{job_id}", str(job_id), target or "", port_value or ""]

    try:
        response = requests.get(
            f"{DD_API_URL}/tests/?limit=50",
            headers={"Authorization": f"Token {DD_API_TOKEN}", "Accept": "application/json"},
            timeout=10,
        )
        if response.status_code >= 400:
            return job

        payload = response.json() if response.content else {}
        results = payload.get("results") or []
        selected = None

        for test in results:
            title = str(test.get("title") or "")
            if not title:
                continue
            matches_hint = any(hint and hint.lower() in title.lower() for hint in title_hints if hint)
            if matches_hint:
                selected = test
                break

        if not selected:
            return job

        test_id = selected.get("id")
        engagement_id = selected.get("engagement")
        if test_id is not None:
            job["dojo_test_id"] = int(test_id)
        if engagement_id is not None:
            job["dojo_engagement_id"] = int(engagement_id)

        findings_response = requests.get(
            f"{DD_API_URL}/findings/?limit=1&test={test_id}",
            headers={"Authorization": f"Token {DD_API_TOKEN}", "Accept": "application/json"},
            timeout=10,
        )
        if findings_response.status_code < 400 and findings_response.content:
            findings_payload = findings_response.json()
            if isinstance(findings_payload.get("count"), int):
                job["finding_count"] = findings_payload["count"]
    except requests.RequestException:
        return job

    return job


def are_jobs_active():
    with JOB_LOCK:
        return sum(1 for job in JOB_STORE.values() if job["status"] in {
            JOB_STATUS["PENDING"],
            JOB_STATUS["RUNNING"],
            JOB_STATUS["IMPORTING"],
            JOB_STATUS["AI_ANALYSIS"],
        })


def get_active_process(job_id):
    with JOB_LOCK:
        return ACTIVE_PROCESSES.get(job_id)


def register_process(job_id, proc):
    with JOB_LOCK:
        ACTIVE_PROCESSES[job_id] = proc


def unregister_process(job_id):
    with JOB_LOCK:
        ACTIVE_PROCESSES.pop(job_id, None)


def create_job(job_id, scan_type, target, ports):
    timestamp = iso_now()
    job = {
        "job_id": job_id,
        "scan_type": scan_type,
        "target": target,
        "target_ports": ports,
        "status": JOB_STATUS["PENDING"],
        "started_at": None,
        "completed_at": None,
        "error": None,
        "finding_count": None,
        "dojo_test_id": None,
        "dojo_engagement_id": None,
        "ai_analysis": None,
        "created_at": timestamp,
        "updated_at": timestamp,
    }
    with JOB_LOCK:
        JOB_STORE[job_id] = job
    return job


def defectdojo_reachable():
    if not DD_API_TOKEN:
        return False
    try:
        response = requests.get(
            f"{DD_API_URL}/findings/?limit=1",
            headers={
                "Authorization": f"Token {DD_API_TOKEN}",
                "Accept": "application/json",
            },
            timeout=5,
        )
        return response.status_code < 500
    except requests.RequestException:
        return False


def nmap_available():
    return shutil.which("nmap") is not None


def gvm_socket_available():
    return os.path.exists(OPENVAS_SOCKET_PATH)


def runner_files_available():
    return all(os.path.exists(path) for path in [NMAP_SCRIPT, OPENVAS_SCRIPT, OPENVAS_IMPORT_SCRIPT])


def reports_writable():
    try:
        path = Path(REPORTS_PATH)
        path.mkdir(parents=True, exist_ok=True)
        test_file = path / ".runner_write_test"
        test_file.write_text("ok")
        test_file.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def ai_engine_reachable():
    try:
        return requests.get(f"{AI_ENGINE_URL}/health", timeout=5).status_code == 200
    except requests.RequestException:
        return False


def executor_error(code, message):
    return {"code": code, "message": safe_summary(message)}


def run_nmap_job(job):
    job_id = job["job_id"]
    target = validate_target(job["target"])
    ports = validate_ports(job.get("target_ports"))
    if not ports:
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": "Ports are required for Nmap scans."})
        return

    set_job_status(job_id, JOB_STATUS["RUNNING"])
    output_name = f"runner-{job_id}"
    script_cmd = ["python3", NMAP_SCRIPT, target, ports, output_name]
    proc = subprocess.Popen(
        script_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    register_process(job_id, proc)

    try:
        stdout, stderr = proc.communicate(timeout=NMAP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        proc.kill()
        remaining = proc.communicate()[0] if proc.poll() is None else ""
        unregister_process(job_id)
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": "Nmap scan timed out."})
        return

    unregister_process(job_id)
    combined = f"{stdout}\n{stderr}"
    if proc.returncode != 0:
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": safe_summary(combined)})
        return

    job = get_job(job_id)
    if job:
        job["finding_count"] = parse_finding_count(combined) or job.get("finding_count")
        parsed_test_id = parse_test_id(combined)
        if parsed_test_id:
            job["dojo_test_id"] = parsed_test_id
        sync_dojo_metadata(job)

    ai_result = run_ai_analysis(job_id, job.get("dojo_test_id") if job else parse_test_id(combined))
    set_job_status(job_id, JOB_STATUS["COMPLETED"], {
        "finding_count": job.get("finding_count") if job else parse_finding_count(combined),
        "ai_analysis": ai_result,
        "error": None,
    })


def run_openvas_job(job):
    job_id = job["job_id"]
    target = validate_target(job["target"])
    ports = validate_ports(job.get("target_ports")) if job.get("target_ports") else None
    output_name = f"{job_id}.xml"
    test_title = f"runner-{job_id}"
    xml_path = str(Path(REPORTS_PATH) / output_name)

    set_job_status(job_id, JOB_STATUS["RUNNING"])

    scan_cmd = ["python3", OPENVAS_SCRIPT, target, output_name]
    if ports:
        scan_cmd.append(ports)
    proc = subprocess.Popen(
        scan_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    register_process(job_id, proc)

    try:
        stdout, stderr = proc.communicate(timeout=OPENVAS_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        unregister_process(job_id)
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": "OpenVAS scan timed out."})
        return

    unregister_process(job_id)
    combined = f"{stdout}\n{stderr}"
    if proc.returncode != 0:
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": safe_summary(combined)})
        return

    if not os.path.exists(xml_path):
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": f"OpenVAS XML report missing at {xml_path}."})
        return

    set_job_status(job_id, JOB_STATUS["IMPORTING"])

    import_proc = subprocess.Popen(
        ["python3", OPENVAS_IMPORT_SCRIPT, xml_path, test_title],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    register_process(job_id, import_proc)
    try:
        import_stdout, import_stderr = import_proc.communicate(timeout=OPENVAS_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        import_proc.kill()
        import_proc.communicate()
        unregister_process(job_id)
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": "OpenVAS import timed out."})
        return

    unregister_process(job_id)
    combined_import = f"{import_stdout}\n{import_stderr}"
    if import_proc.returncode != 0:
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": safe_summary(combined_import)})
        return

    job = get_job(job_id)
    if job:
        job["finding_count"] = parse_finding_count(combined_import) or job.get("finding_count")
        parsed_test_id = parse_test_id(combined_import)
        if parsed_test_id:
            job["dojo_test_id"] = parsed_test_id
        sync_dojo_metadata(job)

    ai_result = run_ai_analysis(job_id, job.get("dojo_test_id") if job else parse_test_id(combined_import))
    set_job_status(job_id, JOB_STATUS["COMPLETED"], {
        "finding_count": job.get("finding_count") if job else parse_finding_count(combined_import),
        "ai_analysis": ai_result,
        "error": None,
    })


def run_scan_job(job):
    try:
        if job["scan_type"] == "nmap":
            run_nmap_job(job)
        elif job["scan_type"] == "openvas":
            run_openvas_job(job)
        else:
            set_job_status(job["job_id"], JOB_STATUS["FAILED"], {"error": f"Unsupported scan type: {job['scan_type']}"})
    except Exception as exc:  # pragma: no cover
        set_job_status(job["job_id"], JOB_STATUS["FAILED"], {"error": safe_summary(str(exc))})


@app.get("/internal/health")
def internal_health():
    data = {
        "status": "ok" if defectdojo_reachable() and runner_files_available() else "degraded",
        "python": True,
        "nmap": nmap_available(),
        "gvm_socket": gvm_socket_available(),
        "defectdojo": defectdojo_reachable(),
        "scripts_present": runner_files_available(),
        "reports_writable": reports_writable(),
        "ai_engine": ai_engine_reachable(),
        "required_paths": {
            "nmap_script": os.path.exists(NMAP_SCRIPT),
            "openvas_script": os.path.exists(OPENVAS_SCRIPT),
            "openvas_import_script": os.path.exists(OPENVAS_IMPORT_SCRIPT),
            "reports_dir": os.path.exists(REPORTS_PATH),
            "gvm_socket": os.path.exists(OPENVAS_SOCKET_PATH),
        },
    }
    return jsonify(data)


@app.post("/internal/scans")
def create_scan():
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict):
        return jsonify({"message": "Malformed JSON body."}), 400

    if are_jobs_active() >= MAX_CONCURRENT_JOBS:
        return jsonify({"message": f"Scan concurrency limit reached ({MAX_CONCURRENT_JOBS})."}), 409

    job_id = payload.get("job_id") or str(uuid.uuid4())
    scan_type = str(payload.get("scan_type", "")).lower()
    if scan_type not in VALID_SCAN_TYPES:
        return jsonify({"message": "scan_type must be either 'nmap' or 'openvas'."}), 400

    try:
        target = validate_target(payload.get("target"))
    except ValueError as exc:
        return jsonify({"message": str(exc)}), 400

    port_value = payload.get("ports")
    if scan_type == "nmap":
        try:
            ports = validate_ports(port_value)
        except ValueError as exc:
            return jsonify({"message": str(exc)}), 400
        if not ports:
            return jsonify({"message": "Ports are required for Nmap scans."}), 400
    else:
        # OpenVAS: ports are optional (default port list "All IANA assigned TCP").
        try:
            ports = validate_ports(port_value) if port_value else None
        except ValueError as exc:
            return jsonify({"message": str(exc)}), 400

    job = create_job(job_id, scan_type, target, ports)
    threading.Thread(target=run_scan_job, args=(job,), daemon=True).start()
    return jsonify({
        "job_id": job["job_id"],
        "status": job["status"],
        "scan_type": job["scan_type"],
        "target": job["target"],
        "created_at": job["created_at"],
    }), 202


@app.get("/internal/scans/<job_id>")
def get_scan(job_id):
    job = get_job(job_id)
    if not job:
        return jsonify({"message": "Job not found."}), 404
    return jsonify({
        "job_id": job["job_id"],
        "scan_type": job["scan_type"],
        "target": job["target"],
        "target_ports": job.get("target_ports"),
        "status": job["status"],
        "started_at": job.get("started_at"),
        "completed_at": job.get("completed_at"),
        "error": job.get("error"),
        "finding_count": job.get("finding_count"),
        "dojo_test_id": job.get("dojo_test_id"),
        "dojo_engagement_id": job.get("dojo_engagement_id"),
        "ai_analysis": job.get("ai_analysis"),
        "created_at": job["created_at"],
        "updated_at": job["updated_at"],
    })


@app.post("/internal/scans/<job_id>/cancel")
def cancel_scan(job_id):
    job = get_job(job_id)
    if not job:
        return jsonify({"message": "Job not found."}), 404

    proc = get_active_process(job_id)
    if proc is None:
        return jsonify({"message": "No active process is running for this job."}), 409

    if job.get("scan_type") == "openvas":
        try:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
        except Exception:
            pass
        unregister_process(job_id)
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": "OpenVAS cancellation is not supported safely by the current runner; the GVM task may continue."})
        return jsonify({"message": "OpenVAS cancellation is not supported safely by the current runner; the GVM task may continue."}), 409

    try:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=10)
        unregister_process(job_id)
        set_job_status(job_id, JOB_STATUS["CANCELLED"], {"error": "Scan cancelled by user request."})
        return jsonify({"job_id": job_id, "status": JOB_STATUS["CANCELLED"]})
    except Exception as exc:  # pragma: no cover
        set_job_status(job_id, JOB_STATUS["FAILED"], {"error": safe_summary(str(exc))})
        return jsonify({"message": safe_summary(str(exc))}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT, debug=False)
