from typing import Dict, List, Any
import time


def extract_features(requests: List[Dict[str, Any]], window_seconds: int = 10) -> Dict[str, List[float]]:
    if not requests:
        return {}

    # Define the window relative to the data (latest timestamp), not wall clock
    latest_ts = max(float(r["timestamp"]) for r in requests if r.get("timestamp") is not None)
    window_start = latest_ts - window_seconds

    # Filter to window
    in_window = [r for r in requests if r.get("timestamp") is not None and float(r["timestamp"]) >= window_start]

    # Group by IP
    by_ip: Dict[str, List[Dict[str, Any]]] = {}
    for r in in_window:
        ip = r.get("ip")
        if not ip:
            continue
        by_ip.setdefault(ip, []).append(r)

    features: Dict[str, List[float]] = {}
    for ip, items in by_ip.items():
        count = len(items)
        unique_paths = len({r.get("path") for r in items if r.get("path") is not None})
        payloads = [float(r.get("payload_size", 0)) for r in items]
        avg_payload = (sum(payloads) / count) if count > 0 else 0.0

        # Avg time gap
        ts = sorted(float(r.get("timestamp", 0.0)) for r in items)
        if len(ts) <= 1:
            avg_gap = float(window_seconds) / max(count, 1)
        else:
            gaps = [ts[i] - ts[i - 1] for i in range(1, len(ts))]
            avg_gap = sum(gaps) / len(gaps)

        features[ip] = [float(count), float(unique_paths), float(avg_payload), float(avg_gap)]

    return features
