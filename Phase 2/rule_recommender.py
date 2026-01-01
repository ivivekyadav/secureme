import argparse
from typing import List


def recommend_rule(features: List[float]):
    """
    Recommend a single best human-readable WAF rule based on features:
    features = [request_count, unique_paths, avg_payload, avg_gap]

    Priority (highest impact first):
      1) request_count > 100     -> "Block IP if request_count > 100 within 10 seconds (rate abuse detected)"
      2) avg_gap < 0.1           -> "Rate-limit IP if avg_time_gap < 0.1s (burst traffic)"
      3) unique_paths > 5        -> "Block endpoint if unique_paths > 5 within 10 seconds (rare endpoint probing)"
      4) avg_payload > 1200      -> "Enforce payload size limit if avg_payload > 1200 bytes (payload anomaly)"
    If none triggered, return a neutral recommendation.
    """
    if not isinstance(features, (list, tuple)) or len(features) != 4:
        raise ValueError("features must be a list like [count, unique_paths, avg_payload, avg_gap]")

    count, unique_paths, avg_payload, avg_gap = features

    if count > 100:
        return {
            "type": "BLOCK_IP",
            "rule": "Block IP if request_count > 100 within 10 seconds (rate abuse detected)",
            "severity": "HIGH",
        }
    if avg_gap < 0.1:
        return {
            "type": "RATE_LIMIT",
            "rule": "Rate-limit IP if avg_time_gap < 0.1s (burst traffic)",
            "severity": "HIGH",
        }
    if unique_paths > 5:
        return {
            "type": "BLOCK_ENDPOINT",
            "rule": "Block endpoint if unique_paths > 5 within 10 seconds (rare endpoint probing)",
            "severity": "MEDIUM",
        }
    if avg_payload > 1200:
        return {
            "type": "PAYLOAD_LIMIT",
            "rule": "Enforce payload size limit if avg_payload > 1200 bytes (payload anomaly)",
            "severity": "MEDIUM",
        }

    return {"type": "NONE", "rule": "No rule recommendation", "severity": "LOW"}


def main():
    parser = argparse.ArgumentParser(description="Recommend a single WAF rule based on traffic features")
    parser.add_argument("--count", type=float, required=True)
    parser.add_argument("--unique_paths", type=float, required=True)
    parser.add_argument("--avg_payload", type=float, required=True)
    parser.add_argument("--avg_gap", type=float, required=True)
    args = parser.parse_args()

    rec = recommend_rule([args.count, args.unique_paths, args.avg_payload, args.avg_gap])
    print(rec)


if __name__ == "__main__":
    main()
