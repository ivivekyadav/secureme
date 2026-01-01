import argparse
import sys
from pathlib import Path
from typing import Dict, List

# Ensure Phase 1 and Phase 2 modules are importable when running this script directly
CURRENT_FILE = Path(__file__).resolve()
PROJECT_ROOT = CURRENT_FILE.parents[1]
PHASE1_DIR = PROJECT_ROOT / "Phase 1"
PHASE2_DIR = PROJECT_ROOT / "Phase 2"
for p in [str(PHASE1_DIR), str(PHASE2_DIR)]:
    if p not in sys.path:
        sys.path.append(p)

from ml_engine import _fit_model, _prepare_training_data, _prepare_detection_data  # type: ignore
from decision_engine import decide  # type: ignore


def run_demo(train_duration: int = 10, detect_mode: str = "attack", detect_duration: int = 3, window: int = 10) -> None:
    # Train on normal traffic features
    train_vectors: List[List[float]] = _prepare_training_data(train_duration, window)
    model, scaler = _fit_model(train_vectors)
    if model is None or scaler is None:
        print("Could not train model (no training data). Exiting.")
        return

    # Detect on chosen mode and get per-IP features
    feats_by_ip: Dict[str, List[float]] = _prepare_detection_data(detect_mode, detect_duration, window)
    if not feats_by_ip:
        print("No detection data available.")
        return

    # Pick the first IP flagged as anomaly, otherwise the first IP
    chosen_ip = None
    chosen_features: List[float] = []
    for ip, vec in feats_by_ip.items():
        pred = model.predict(scaler.transform([vec]))[0]
        if pred == -1:
            chosen_ip = ip
            chosen_features = vec
            break
    if chosen_ip is None:
        # No anomaly found; pick first IP to demonstrate pipeline
        chosen_ip, chosen_features = next(iter(feats_by_ip.items()))

    # Determine anomaly flag for chosen IP
    pred = model.predict(scaler.transform([chosen_features]))[0]
    anomalous = (pred == -1)

    # Run decision engine
    result = decide(chosen_features, anomalous)

    # Pretty print structured decision
    print(f"Risk Score: {result['risk_score']}")
    print(f"Confidence: {result['confidence']}")
    print("Reasons:")
    if result["reasons"]:
        for r in result["reasons"]:
            print(f" - {r}")
    else:
        print(" - None")

    print("Suggested Rule:")
    rule_obj = result.get("suggested_rule")
    if isinstance(rule_obj, dict):
        print(f" {rule_obj.get('rule', 'None')}")
    else:
        print(f" {rule_obj if rule_obj else 'None'}")


def main():
    parser = argparse.ArgumentParser(description="Phase 2 demo: train on normal, detect, and print a structured decision")
    parser.add_argument("--train_duration", type=int, default=10)
    parser.add_argument("--detect_mode", choices=["normal", "attack"], default="attack")
    parser.add_argument("--detect_duration", type=int, default=3)
    parser.add_argument("--window", type=int, default=10)
    args = parser.parse_args()

    run_demo(args.train_duration, args.detect_mode, args.detect_duration, args.window)


if __name__ == "__main__":
    main()
