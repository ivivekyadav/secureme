import sys
from pathlib import Path
from typing import Dict, List

# --- Fix imports ---
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parents[1]

for folder in ["Phase 1", "Phase 2", "Phase 3"]:
    path = str(PROJECT_ROOT / folder)
    if path not in sys.path:
        sys.path.append(path)

from ml_engine import _fit_model, _prepare_training_data, _prepare_detection_data
from decision_engine import decide
from rule_store import RuleStore
from waf_simulator import WAFSimulator


def run_phase3_demo():
    print("\n=== PHASE 3: WAF SIMULATOR DEMO ===\n")

    # 1️⃣ Train ML on normal traffic
    train_vectors: List[List[float]] = _prepare_training_data(10, 10)
    model, scaler = _fit_model(train_vectors)

    # 2️⃣ Detect attack traffic
    feats_by_ip: Dict[str, List[float]] = _prepare_detection_data("attack", 3, 10)

    ip, features = next(iter(feats_by_ip.items()))
    pred = model.predict(scaler.transform([features]))[0]
    anomalous = (pred == -1)

    print(f"[TRAFFIC] IP {ip}")
    print(f"[ML] Anomalous: {anomalous}")

    # 3️⃣ Phase 2 decision
    decision = decide(features, anomalous)

    print("\n[DECISION]")
    print(f"Risk Score : {decision['risk_score']}")
    print(f"Confidence : {decision['confidence']}")
    print("Reasons:")
    for r in decision["reasons"]:
        print(f" - {r}")

    # 4️⃣ Admin approves rule
    rule_store = RuleStore()
    rule = decision["suggested_rule"]

    if rule:
        print("\n[ADMIN ACTION] Rule APPROVED")
        rule_store.add_rule(rule)
    else:
        print("\n[ADMIN ACTION] No rule to approve")

    # 5️⃣ WAF enforcement
    waf = WAFSimulator(rule_store)
    result = waf.check_request(ip, features)

    print("\n[WAF RESULT]")
    print(f"IP {ip} → {result['status']}")
    print(f"Reason: {result['reason']}")


if __name__ == "__main__":
    run_phase3_demo()
