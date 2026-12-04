"""VulnOps Center AI engine - FastAPI service (CDC layer 3).

Reads findings from DefectDojo, computes an enriched risk score, asks a local LLM (Ollama)
for a remediation plan on high-risk findings, and writes the result back as a DefectDojo note.
OpenAPI docs: /docs
"""
import logging
import time

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from . import config, features as feat, llm, notes as notes_mod, scoring
from .dojo import DojoClient, DojoError

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("voc-ai")

app = FastAPI(title="VOC AI Engine", version="1.0.0",
              description="Risk scoring and local-LLM remediation for DefectDojo findings.")
dojo = DojoClient()
model = scoring.RiskModel(config.MODEL_PATH)
asset_overrides = feat.load_asset_overrides(config.ASSET_CRITICALITY_FILE)


def check_key(x_api_key: str | None = Header(default=None)):
    if config.API_KEY and x_api_key != config.API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


def _dojo_call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except DojoError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc)) from exc


def _score(finding: dict) -> tuple[dict, dict, float]:
    started = time.perf_counter()
    features = feat.build_features(finding, dojo.product_criticality(finding), asset_overrides)
    score = scoring.score_finding(features, model)
    return features, score, round(time.perf_counter() - started, 3)


@app.get("/health")
def health():
    dojo_ok = dojo.ping()
    ollama_ok = llm.ollama_available()
    return {
        "status": "ok" if dojo_ok else "degraded",
        "defectdojo": "online" if dojo_ok else "offline",
        "ollama": "online" if ollama_ok else "offline (template fallback active)",
        "llm_model": config.OLLAMA_MODEL,
        "llm_fallback_model": config.OLLAMA_FALLBACK_MODEL or None,
        "ml_model": "loaded" if model.loaded else ("error: " + model.error if model.error else "not trained (rules only)"),
        "llm_min_score": config.LLM_MIN_SCORE,
    }


@app.get("/findings/{finding_id}/score", dependencies=[Depends(check_key)])
def score_only(finding_id: int):
    """Score a finding without writing anything (used to measure the < 2 s KPI)."""
    finding = _dojo_call(dojo.finding, finding_id)
    features, score, seconds = _score(finding)
    return {"finding_id": finding_id, "title": finding.get("title"), "severity": finding.get("severity"),
            **score, "scoring_seconds": seconds, "features": {k: features[k] for k in ("host", "port", "cves")}}


@app.get("/findings/{finding_id}/ai", dependencies=[Depends(check_key)])
def latest_analysis(finding_id: int):
    """Latest AI analysis stored in the finding's DefectDojo notes."""
    data = notes_mod.latest_ai_note(_dojo_call(dojo.notes, finding_id))
    if not data:
        raise HTTPException(status_code=404, detail="No AI note on this finding")
    return data


def analyze_one(finding: dict, force: bool = False, with_llm: bool = True) -> dict:
    fid = finding["id"]
    if not force:
        existing = notes_mod.latest_ai_note(dojo.notes(fid))
        if existing:
            return {"finding_id": fid, "status": "skipped (already analysed)", "risk_score": existing.get("risk_score"),
                    "priority": existing.get("priority"), "note_id": existing.get("note_id")}
    features, score, scoring_seconds = _score(finding)
    remediation = None
    if with_llm and score["risk_score"] >= config.LLM_MIN_SCORE:
        remediation = llm.generate_remediation(finding, features, score)
        if remediation.get("fallback"):
            log.warning("LLM fallback for finding %s: %s", fid, remediation.get("error"))
    note = dojo.add_note(fid, notes_mod.build_note(finding, score, remediation, features))
    log.info("finding %s scored %s (%s), note %s", fid, score["risk_score"], score["priority"], note.get("id"))
    return {"finding_id": fid, "title": finding.get("title"), "status": "analysed", **score,
            "scoring_seconds": scoring_seconds,
            "llm": None if not remediation else {k: remediation[k] for k in ("source", "seconds", "fallback", "stats", "completed_from_template") if k in remediation},
            "note_id": note.get("id")}


@app.post("/findings/{finding_id}/analyze", dependencies=[Depends(check_key)])
def analyze(finding_id: int, force: bool = False, llm_enabled: bool = Query(True, alias="llm")):
    finding = _dojo_call(dojo.finding, finding_id)
    return _dojo_call(analyze_one, finding, force, llm_enabled)


class BatchRequest(BaseModel):
    test_id: int | None = Field(None, description="Only findings of this DefectDojo test")
    severities: list[str] = Field(default=["Critical", "High", "Medium", "Low"])
    active_only: bool = True
    force: bool = False
    llm: bool = True
    limit: int = Field(100, ge=1, le=1000)


def _warmup() -> dict | None:
    try:
        return llm.warmup()
    except Exception as exc:  # noqa: BLE001 - warm-up is best effort
        return {"error": str(exc)[:200]}


@app.post("/llm/warmup", dependencies=[Depends(check_key)])
def llm_warmup():
    return _warmup()


@app.post("/analyze/batch", dependencies=[Depends(check_key)])
def analyze_batch(req: BatchRequest):
    # Model load time is reported apart from per-finding generation time (CDC KPI: <30 s per finding).
    warmup = _warmup() if req.llm else None
    started = time.perf_counter()
    filters = {"test": req.test_id, "active": "true" if req.active_only else None}
    findings = [f for f in _dojo_call(dojo.findings, **filters) if f.get("severity") in req.severities][: req.limit]
    results, errors = [], []
    for finding in findings:
        try:
            results.append(analyze_one(finding, req.force, req.llm))
        except DojoError as exc:
            errors.append({"finding_id": finding.get("id"), "error": str(exc)})
    analysed = [r for r in results if r["status"] == "analysed"]
    llm_times = [r["llm"]["seconds"] for r in analysed if r.get("llm")]
    return {
        "selected": len(findings), "analysed": len(analysed), "skipped": len(results) - len(analysed),
        "errors": errors, "llm_warmup": warmup, "total_seconds": round(time.perf_counter() - started, 2),
        "max_scoring_seconds": max((r["scoring_seconds"] for r in analysed), default=None),
        "max_llm_seconds": max(llm_times, default=None),
        "results": results,
    }
