"""Risk scoring, method "matrix-v3": Likelihood x Impact (ISO 27005 / OWASP Risk Rating style).

Why not a weighted sum? A weighted sum lets one big factor hide a small one: a CVSS 10 on an
isolated, hard-to-reach service could still outrank an exposed backdoor. Here the two questions
are asked separately and then combined:

    Likelihood (0-10) = 0.6 x exploitability + 0.4 x network exposure
    Impact     (0-10) = CVSS x (0.5 + 0.05 x asset criticality)      # asset 0-10 -> x0.5 .. x1.0

    Risk score (0-10) = sqrt(Likelihood x Impact)                     # geometric mean
    Matrix cell       = L(1-5) x I(1-5)  ->  P1 >= 20, P2 >= 12, P3 >= 6, P4 otherwise

Guardrails applied after the matrix:
    - informational findings: score capped at 3.9, always P4;
    - backdoor, bind shell or CISA KEV (exploitability >= 9.5) on an exposed service: always P1;
    - CVSS >= 9.0: never below P2.

An optional Random Forest (tools/train_model.py) can still replace the matrix priority when it is
at least as accurate on manually labelled findings.
"""
import math
import os

FEATURE_ORDER = ["cvss", "exploitability", "asset_criticality", "exposure", "severity_num"]
RULES_VERSION = "matrix-v3"

LIKELIHOOD_WEIGHTS = {"exploitability": 0.6, "exposure": 0.4}
MATRIX_THRESHOLDS = {"P1": 20, "P2": 12, "P3": 6}

PRIORITY_LABEL = {"P1": "Immediate (< 7 days)", "P2": "High (< 30 days)", "P3": "Planned (< 90 days)", "P4": "Monitor"}


def likelihood(features: dict) -> float:
    value = sum(features[k] * w for k, w in LIKELIHOOD_WEIGHTS.items())
    return round(min(max(value, 0.0), 10.0), 2)


def impact(features: dict) -> float:
    asset = min(max(features["asset_criticality"], 0.0), 10.0)
    value = features["cvss"] * (0.5 + 0.05 * asset)
    return round(min(max(value, 0.0), 10.0), 2)


def to_level(value: float) -> int:
    """0-10 -> 1-5 (0-1.99 = 1, 2-3.99 = 2, 4-5.99 = 3, 6-7.99 = 4, 8-10 = 5)."""
    return 1 + min(4, int(max(value, 0.0) // 2))


def rules_score(features: dict) -> float:
    score = math.sqrt(likelihood(features) * impact(features))
    if features.get("severity_num", 0) == 0:
        score = min(score, 3.9)
    return round(min(max(score, 0.0), 10.0), 2)


def matrix(features: dict) -> dict:
    lik, imp = likelihood(features), impact(features)
    l_level, i_level = to_level(lik), to_level(imp)
    return {"likelihood": lik, "impact": imp, "likelihood_level": l_level, "impact_level": i_level,
            "cell": l_level * i_level}


def priority_from_cell(cell: int) -> str:
    for prio, threshold in MATRIX_THRESHOLDS.items():
        if cell >= threshold:
            return prio
    return "P4"


def priority_from_score(score: float) -> str:
    """Score-only baseline (no matrix, no guardrails), kept to compare methods in export_dataset."""
    if score >= 8.5:
        return "P1"
    if score >= 7.0:
        return "P2"
    if score >= 4.0:
        return "P3"
    return "P4"


def rules_priority(features: dict, score: float | None = None) -> str:
    """Matrix priority plus guardrails. `score` is accepted for backward compatibility and unused."""
    if features.get("severity_num", 0) == 0:
        return "P4"
    prio = priority_from_cell(matrix(features)["cell"])
    if features["exploitability"] >= 9.5 and features["exposure"] >= 9.0:
        return "P1"
    if features["cvss"] >= 9.0 and prio in ("P3", "P4"):
        return "P2"
    return prio


def level_from_score(score: float) -> str:
    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    return "LOW"


class RiskModel:
    """Wraps the optional scikit-learn model. Falls back to the matrix when absent or failing."""

    def __init__(self, path: str):
        self.path = path
        self.model = None
        self.error = None
        if path and os.path.exists(path):
            try:
                import joblib
                self.model = joblib.load(path)
            except Exception as exc:  # corrupted file, sklearn version mismatch...
                self.error = str(exc)

    @property
    def loaded(self) -> bool:
        return self.model is not None

    def predict(self, features: dict) -> str | None:
        if not self.model:
            return None
        try:
            row = [[features[name] for name in FEATURE_ORDER]]
            return str(self.model.predict(row)[0])
        except Exception as exc:
            self.error = str(exc)
            return None


def score_finding(features: dict, model: RiskModel | None = None) -> dict:
    score = rules_score(features)
    rules_prio = rules_priority(features, score)
    ml_priority = model.predict(features) if model else None
    return {
        "risk_score": score,
        "risk_level": level_from_score(score),
        "priority": ml_priority or rules_prio,
        "priority_label": PRIORITY_LABEL[ml_priority or rules_prio],
        "rules_priority": rules_prio,
        "ml_priority": ml_priority,
        "method": "random-forest" if ml_priority else RULES_VERSION,
        "matrix": matrix(features),
        "factors": {k: features[k] for k in ("cvss", "exploitability", "asset_criticality", "exposure")},
        "factor_sources": features["sources"],
    }
