# VulnOps Center, moteur de risque (couche 3)

FastAPI service that enriches DefectDojo findings. DefectDojo remains the only store of findings:
the engine reads findings through the API and writes its analysis back as a **finding note** tagged `[VOC-AI]`.

## Pipeline per finding
1. Features: CVSS (DefectDojo CVSS field, OpenVAS `Severity`, or severity label), exploitability
   (CISA KEV, public exploit references, unauthenticated access, EPSS, CVE), asset criticality
   (`data/asset_criticality.json` or DefectDojo product `business_criticality`), network exposure (port).
2. Score, method `matrix-v3` (Likelihood x Impact):
   - likelihood = 0.6 x exploitability + 0.4 x exposure; impact = CVSS x (0.5 + 0.05 x asset criticality);
   - risk score (0-10) = sqrt(likelihood x impact), so a finding must be both reachable and damaging to score high;
   - priority from the 5x5 matrix (levels 1-5 per axis): P1 if L x I >= 20, P2 >= 12, P3 >= 6, P4 otherwise;
   - guardrails: backdoor / bind shell / KEV on an exposed port is always P1, CVSS >= 9 never below P2,
     informational findings are capped at 3.9 and stay P4.
3. Optional Random Forest (`tools/train_model.py`) trained on manually labelled findings; used only if
   it is at least as accurate as the matrix. Otherwise the matrix stays active (CDC section 6).
4. If score >= `LLM_MIN_SCORE` (7.0): remediation by the local LLM (Ollama, default `phi3:mini`; `mistral` optional via `OLLAMA_MODEL`, needs a GPU to stay under 30 s — measured 4.2 tokens/s on the CPU-only lab VM).
   If Ollama is down, a static template is used and the note says so.
5. Note written to DefectDojo with a machine-readable `VOC-AI-DATA:` line for the dashboard.

## Endpoints (docs: http://127.0.0.1:8000/docs)
| Method | Path | Purpose |
| --- | --- | --- |
| GET | /health | DefectDojo, Ollama and model status |
| GET | /findings/{id}/score | Score only, no write (KPI < 2 s) |
| POST | /findings/{id}/analyze?force=false&llm=true | Score + LLM + note |
| GET | /findings/{id}/ai | Latest AI note, parsed |
| POST | /analyze/batch | All active findings (filters: test_id, severities, limit) |

If `VOC_AI_API_KEY` is set, every call except /health needs the header `X-API-Key`.

## Tests
`python -m pytest -q` (no network needed).
