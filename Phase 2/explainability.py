import argparse
from typing import List


def explain_reasons(features: List[float]) -> List[str]:
    if not isinstance(features, (list, tuple)) or len(features) != 4:
        raise ValueError("features must be a list like [count, unique_paths, avg_payload, avg_gap]")

    count, unique_paths, avg_payload, avg_gap = features
    reasons: List[str] = []

    if count > 100:
        reasons.append("Request rate extremely high")
    if unique_paths > 5:
        reasons.append("Rare endpoints accessed")
    if avg_payload > 1200:
        reasons.append("Payload size abnormal")
    if avg_gap < 0.1:
        reasons.append("Requests too tightly spaced")

    return reasons


def main():
    parser = argparse.ArgumentParser(description="Explain high risk score reasons based on deterministic rules")
    parser.add_argument("--count", type=float, required=True)
    parser.add_argument("--unique_paths", type=float, required=True)
    parser.add_argument("--avg_payload", type=float, required=True)
    parser.add_argument("--avg_gap", type=float, required=True)
    args = parser.parse_args()

    reasons = explain_reasons([args.count, args.unique_paths, args.avg_payload, args.avg_gap])
    if reasons:
        for r in reasons:
            print(f"- {r}")
    else:
        print("- No high-risk conditions met")


if __name__ == "__main__":
    main()
