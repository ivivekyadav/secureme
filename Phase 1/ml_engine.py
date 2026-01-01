import argparse
from typing import Dict, List, Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from feature_extractor import extract_features
from traffic_generator import generate_normal_traffic, generate_attack_traffic

def _fit_model(normal_feature_vectors):
    if not normal_feature_vectors:
        return None, None

    X = np.array(normal_feature_vectors, dtype=float)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    model = IsolationForest(contamination=0.05, random_state=42)
    model.fit(X_scaled)

    return model, scaler


def _prepare_training_data(train_duration: int, window_seconds: int) -> List[List[float]]:
    reqs = generate_normal_traffic(duration_seconds=train_duration, print_output=False)
    feats_by_ip: Dict[str, List[float]] = extract_features(reqs, window_seconds=window_seconds)
    return list(feats_by_ip.values())


def _prepare_detection_data(mode: str, detect_duration: int, window_seconds: int) -> Dict[str, List[float]]:
    if mode == "normal":
        reqs = generate_normal_traffic(duration_seconds=detect_duration, print_output=False)
    else:
        reqs = generate_attack_traffic(duration_seconds=detect_duration, print_output=False)
    return extract_features(reqs, window_seconds=window_seconds)


def main():
    parser = argparse.ArgumentParser(description="Isolation Forest based traffic anomaly detector")
    parser.add_argument("--train_duration", type=int, default=10, help="Seconds to generate normal traffic for training")
    parser.add_argument("--detect_mode", choices=["normal", "attack"], default="normal", help="Traffic mode for detection phase")
    parser.add_argument("--detect_duration", type=int, default=3, help="Seconds to generate traffic for detection phase")
    parser.add_argument("--window", type=int, default=10, help="Window size in seconds for feature extraction")

    args = parser.parse_args()

    train_vectors = _prepare_training_data(args.train_duration, args.window)
    model, scaler = _fit_model(train_vectors)
    if model is None or scaler is None:
        print("Traffic Status: NORMAL")
        return

    detect_feats_by_ip = _prepare_detection_data(args.detect_mode, args.detect_duration, args.window)
    if not detect_feats_by_ip:
        print("Traffic Status: NORMAL")
        return

    for ip, vec in detect_feats_by_ip.items():
        vec_scaled = scaler.transform([vec])
        pred = model.predict(vec_scaled)[0]
        status = "SUSPICIOUS" if pred == -1 else "NORMAL"
        print(f"IP {ip} → {status}")


if __name__ == "__main__":
    main()
