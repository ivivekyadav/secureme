import argparse
from typing import Any, Dict, List

from risk_scoring import risk_score
from explainability import explain_reasons
from rule_recommender import recommend_rule


def decide(features: List[float], anomalous: bool) -> Dict[str, Any]:
    """
    Glue logic combining anomaly flag and deterministic Phase 2 components.
    Input:
      - features: [count, unique_paths, avg_payload, avg_gap]
      - anomalous: bool (from ML or rules)
    Output dict:
      {
        "risk_score": int,
        "reasons": List[str],
        "suggested_rule": dict | None,
        "confidence": "HIGH" | "MEDIUM" | "LOW"
      }
    """
    if not anomalous:
        return {
            "risk_score": 0,
            "reasons": [],
            "suggested_rule": None,
            "confidence": "LOW",
        }

    score = risk_score(features)
    reasons = explain_reasons(features)
    rule_obj = recommend_rule(features)
    confidence = "HIGH" if score >= 70 else "MEDIUM"

    return {
        "risk_score": score,
        "reasons": reasons,
        "suggested_rule": rule_obj,
        "confidence": confidence,
    }


essential_description = (
    "Decides risk and suggestion based on anomaly flag and features; "
    "when anomalous, computes score, reasons, and a single best rule recommendation."
)


def main():
    parser = argparse.ArgumentParser(description="Decision engine: combine anomaly flag with scoring/explanations/rules")
    parser.add_argument("--anomalous", action="store_true", help="Set if the traffic/IP is anomalous")
    parser.add_argument("--count", type=float, required=True)
    parser.add_argument("--unique_paths", type=float, required=True)
    parser.add_argument("--avg_payload", type=float, required=True)
    parser.add_argument("--avg_gap", type=float, required=True)
    args = parser.parse_args()

    features = [args.count, args.unique_paths, args.avg_payload, args.avg_gap]
    result = decide(features, args.anomalous)

    # Simple pretty print
    print({
        "risk_score": result["risk_score"],
        "reasons": result["reasons"],
        "suggested_rule": result["suggested_rule"],
        "confidence": result["confidence"],
    })


if __name__ == "__main__":
    main()
