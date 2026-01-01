import argparse
import random
import time
from typing import Dict, List, Optional


NORMAL_PATHS = ["/", "/login", "/home"]
ATTACK_PATHS = ["/admin", "/config", "/wp-login"]


def _random_ip() -> str:
    # Private range 192.168.x.x
    return f"192.168.{random.randint(0, 255)}.{random.randint(1, 254)}"


def _now_ts() -> float:
    return float(time.time())


def generate_normal_traffic(duration_seconds: Optional[int] = None, print_output: bool = True) -> Optional[List[Dict]]:
    """
    Generate normal user traffic.
    - Rate: 1-3 req/sec
    - Paths: /, /login, /home
    - Payload size: 200-800

    If print_output is True, prints each request.
    If False, returns a list of request dicts after completion.
    If duration_seconds is None, runs indefinitely (only printing).
    """
    results: List[Dict] = []
    start = time.time()

    while True:
        if duration_seconds is not None and (time.time() - start) >= duration_seconds:
            break

        # Determine how many requests this second
        rate = random.randint(1, 3)
        for _ in range(rate):
            req = {
                "ip": _random_ip(),
                "path": random.choice(NORMAL_PATHS),
                "payload_size": random.randint(200, 800),
                "timestamp": _now_ts(),
            }
            if print_output:
                print(req)
            else:
                results.append(req)

        # Sleep until next second tick
        time.sleep(1)

    if not print_output:
        return results
    return None


def generate_attack_traffic(duration_seconds: Optional[int] = None, print_output: bool = True) -> Optional[List[Dict]]:
    """
    Generate attacker traffic.
    - Rate: 20-50 req/sec
    - Paths: /admin, /config, /wp-login
    - Payload size: large or random (50-10000, biased large)

    If print_output is True, prints each request.
    If False, returns a list of request dicts after completion.
    If duration_seconds is None, runs indefinitely (only printing).
    """
    results: List[Dict] = []
    start = time.time()
    # Use a stable IP for the attacker session
    attacker_ip = _random_ip()

    while True:
        if duration_seconds is not None and (time.time() - start) >= duration_seconds:
            break

        rate = random.randint(20, 50)
        ts = _now_ts()
        for _ in range(rate):
            # Bias payloads to be larger but still random
            if random.random() < 0.7:
                payload = random.randint(1500, 10000)
            else:
                payload = random.randint(50, 10000)

            req = {
                "ip": attacker_ip,
                "path": random.choice(ATTACK_PATHS),
                "payload_size": payload,
                "timestamp": ts,
            }
            if print_output:
                print(req)
            else:
                results.append(req)

        time.sleep(1)

    if not print_output:
        return results
    return None


def main():
    parser = argparse.ArgumentParser(description="Simple traffic generator")
    parser.add_argument("--mode", choices=["normal", "attack"], default="normal", help="Traffic mode")
    parser.add_argument("--duration", type=int, default=10, help="Duration in seconds (omit or set to 0 to run indefinitely)")
    parser.add_argument("--no-print", action="store_true", help="Do not print, return a list at the end (only useful when imported)")

    args = parser.parse_args()

    duration = None if args.duration == 0 else args.duration
    print_output = not args.no_print

    if args.mode == "normal":
        generate_normal_traffic(duration_seconds=duration, print_output=print_output)
    else:
        generate_attack_traffic(duration_seconds=duration, print_output=print_output)


if __name__ == "__main__":
    main()
