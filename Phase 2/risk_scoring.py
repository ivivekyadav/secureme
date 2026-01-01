import argparse
from typing import List


def risk_score(features: List[float]) -> int:
    """
    Compute a deterministic 0-100 risk score from features:
    features = [request_count, unique_paths, avg_payload, avg_gap]
    Rules:
      - request_count > 100  -> +30
      - unique_paths  > 5    -> +20
      - avg_payload   > 1200 -> +20
      - avg_gap       < 0.1  -> +30
    Final score is capped at 100.
    """
    if not isinstance(features, (list, tuple)) or len(features) != 4:
        raise ValueError("features must be a list like [count, unique_paths, avg_payload, avg_gap]")

    count, unique_paths, avg_payload, avg_gap = features

    score = 0
    if count > 100:
        score += 30
    if unique_paths > 5:
        score += 20
    if avg_payload > 1200:
        score += 20
    if avg_gap < 0.1:
        score += 30

    # Cap to [0, 100]
    score = max(0, min(100, int(score)))
    return score


def main():
    parser = argparse.ArgumentParser(description="Deterministic risk scoring (0-100)")
    parser.add_argument("--count", type=float, required=True)
    parser.add_argument("--unique_paths", type=float, required=True)
    parser.add_argument("--avg_payload", type=float, required=True)
    parser.add_argument("--avg_gap", type=float, required=True)
    args = parser.parse_args()

    score = risk_score([args.count, args.unique_paths, args.avg_payload, args.avg_gap])
    print(f"risk_score = {score}")


if __name__ == "__main__":
    main()
