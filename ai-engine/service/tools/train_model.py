"""Train and evaluate the Random Forest risk classifier on the manually labelled CSV.

Reports, on a held-out test split:
  - accuracy of the Random Forest vs the manual classification
  - accuracy of the weighted rules vs the manual classification
  - confusion matrices
Duplicate rows (same features and label, e.g. the same finding imported several times) are removed
first, otherwise copies end up in both train and test and inflate the score. Small datasets are
also evaluated with stratified k-fold cross-validation, which is more reliable than one split.
Saves the model only if it beats or matches the rules (otherwise rules stay in use: CDC section 6).

Usage:
    python -m tools.train_model /data/dataset_labelled.csv /data/risk_model.joblib
"""
import csv
import json
import sys

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import f1_score, accuracy_score, classification_report, confusion_matrix
from sklearn.model_selection import StratifiedKFold, cross_val_predict, train_test_split

from app.scoring import FEATURE_ORDER

LABELS = ["P1", "P2", "P3", "P4"]


def load(path: str):
    X, y, rules = [], [], []
    v1 = []
    with open(path, encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            label = (row.get("manual_priority") or "").strip().upper()
            if label not in LABELS:
                continue
            X.append([float(row[c]) for c in FEATURE_ORDER])
            y.append(label)
            rules.append(row["rules_priority"])
            v1.append(row.get("rules_v1_priority") or row["rules_priority"])
    load.rules_v1 = v1
    return X, y, rules


def dedupe(X, y, rules):
    seen, out = set(), ([], [], [])
    for x, label, r in zip(X, y, rules):
        key = (tuple(x), label)
        if key not in seen:
            seen.add(key)
            out[0].append(x); out[1].append(label); out[2].append(r)
    return out


def main(csv_path: str, model_path: str, test_size: float = 0.3):
    X_all, y_all, rules_all = load(csv_path)
    X, y, rules = dedupe(X_all, y_all, rules_all)
    print(f"[i] {len(y_all)} labelled rows, {len(y)} unique after removing duplicates")
    if len(y) < 20:
        labels = [l for l in LABELS if l in set(y_all) | set(rules_all)]
        print(json.dumps({"rows_labelled": len(y_all), "unique_rows": len(y),
                          "rules_v1_accuracy_all_rows": round(accuracy_score(y_all, load.rules_v1), 3),
                          "rules_accuracy_all_rows": round(accuracy_score(y_all, rules_all), 3),
                          "rules_macro_f1_all_rows": round(f1_score(y_all, rules_all, average="macro", zero_division=0), 3),
                          "rules_accuracy_unique_rows": round(accuracy_score(y, rules), 3),
                          "labels": labels,
                          "rules_confusion_matrix_all_rows": confusion_matrix(y_all, rules_all, labels=labels).tolist()},
                         indent=2))
        print(classification_report(y_all, rules_all, labels=labels, zero_division=0))
        sys.exit(f"[!] Only {len(y)} distinct rows: too few to train a Random Forest (need 20+, 50+ recommended). "
                 "Weighted rules stay active (CDC section 6).")
    stratify = y if min(y.count(c) for c in set(y)) >= 2 else None
    X_tr, X_te, y_tr, y_te, _, r_te = train_test_split(X, y, rules, test_size=test_size,
                                                       random_state=42, stratify=stratify)
    clf = RandomForestClassifier(n_estimators=200, max_depth=6, random_state=42, class_weight="balanced")
    clf.fit(X_tr, y_tr)
    pred = clf.predict(X_te)
    labels = [l for l in LABELS if l in set(y) | set(rules)]
    folds = max(2, min(5, min(y.count(c) for c in set(y))))
    cv_pred = cross_val_predict(RandomForestClassifier(n_estimators=200, max_depth=6, random_state=42,
                                                       class_weight="balanced"),
                                X, y, cv=StratifiedKFold(n_splits=folds, shuffle=True, random_state=42))
    report = {
        "rows_labelled": len(y_all), "unique_rows": len(y), "train": len(y_tr), "test": len(y_te),
        "cv_folds": folds,
        "rf_cv_accuracy": round(accuracy_score(y, cv_pred), 3),
        "rules_accuracy_unique_rows": round(accuracy_score(y, rules), 3),
        "rf_cv_confusion_matrix": confusion_matrix(y, cv_pred, labels=labels).tolist(),
        "rules_confusion_matrix_unique_rows": confusion_matrix(y, rules, labels=labels).tolist(),
        "rf_accuracy": round(accuracy_score(y_te, pred), 3),
        "rules_accuracy": round(accuracy_score(y_te, r_te), 3),
        "rules_accuracy_all_rows": round(accuracy_score(y_all, rules_all), 3),
        "labels": labels,
        "rf_confusion_matrix": confusion_matrix(y_te, pred, labels=labels).tolist(),
        "rules_confusion_matrix": confusion_matrix(y_te, r_te, labels=labels).tolist(),
        "feature_importance": dict(zip(FEATURE_ORDER, [round(v, 3) for v in clf.feature_importances_])),
    }
    print(json.dumps(report, indent=2))
    print("Random Forest, cross-validation on unique rows:")
    print(classification_report(y, cv_pred, labels=labels, zero_division=0))
    print("Weighted rules on unique rows:")
    print(classification_report(y, rules, labels=labels, zero_division=0))
    if report["rf_cv_accuracy"] >= report["rules_accuracy_unique_rows"]:
        clf.fit(X, y)  # final model on all labelled data
        joblib.dump(clf, model_path)
        print(f"[+] Model saved to {model_path} (restart the ai-engine to load it).")
    else:
        print("[!] Random Forest is worse than the rules on this sample: model NOT saved, rules stay active.")
    with open(model_path.replace(".joblib", "_report.json"), "w") as fh:
        json.dump(report, fh, indent=2)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/data/dataset_labelled.csv",
         sys.argv[2] if len(sys.argv) > 2 else "/data/risk_model.joblib")
