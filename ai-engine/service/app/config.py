"""Runtime configuration, read from environment variables only (no secrets in code)."""
import os


def _float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, default))
    except ValueError:
        return default


DOJO_URL = os.getenv("DOJO_URL", "http://nginx:8080").rstrip("/")
DOJO_API_TOKEN = os.getenv("DOJO_API_TOKEN") or os.getenv("DOJO_API_KEY") or os.getenv("API_KEY", "")
DOJO_TIMEOUT = _float("DOJO_TIMEOUT", 20)

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://ollama:11434").rstrip("/")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "phi3:mini")
OLLAMA_TIMEOUT = _float("OLLAMA_TIMEOUT", 90)
# Short answers keep CPU-only generation near the CDC target (<30 s per critical finding).
OLLAMA_NUM_PREDICT = int(os.getenv("OLLAMA_NUM_PREDICT", "90"))
OLLAMA_NUM_CTX = int(os.getenv("OLLAMA_NUM_CTX", "2048"))
# CPU threads for generation; 0 = Ollama default. On a VM, fewer threads than vCPUs can be faster.
OLLAMA_NUM_THREAD = int(os.getenv("OLLAMA_NUM_THREAD", "0"))
OLLAMA_KEEP_ALIVE = os.getenv("OLLAMA_KEEP_ALIVE", "60m")  # keep the model in RAM between findings
# CDC section 6: lighter model (Phi-3 Mini) when the main model fails or times out. Empty = disabled.
OLLAMA_FALLBACK_MODEL = os.getenv("OLLAMA_FALLBACK_MODEL", "")

# Findings whose risk score is at or above this value get an LLM remediation (CDC 3.4, step 5).
LLM_MIN_SCORE = _float("LLM_MIN_SCORE", 7.0)

# Optional shared secret for the API (header X-API-Key). Empty = no check (lab only).
API_KEY = os.getenv("VOC_AI_API_KEY", "")

MODEL_PATH = os.getenv("MODEL_PATH", "/data/risk_model.joblib")
ASSET_CRITICALITY_FILE = os.getenv("ASSET_CRITICALITY_FILE", "/data/asset_criticality.json")

NOTE_MARKER = "[VOC-AI]"
