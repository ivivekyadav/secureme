from typing import Dict, List
from rule_store import RuleStore


class WAFSimulator:
    """
    Simulates enforcement of WAF rules.
    """

    def __init__(self, rule_store: RuleStore):
        self.rule_store = rule_store

    def check_request(self, ip: str, features: List[float]) -> Dict:
        """
        Decide whether traffic from an IP should be blocked.
        features = [count, unique_paths, avg_payload, avg_gap]
        """
        count, unique_paths, avg_payload, avg_gap = features

        for rule in self.rule_store.get_rules():
            rule_type = rule.get("type")

            if rule_type == "BLOCK_IP" and count > 100:
                return {
                    "status": "BLOCKED",
                    "reason": "Rate abuse detected"
                }

            if rule_type == "RATE_LIMIT" and avg_gap < 0.1:
                return {
                    "status": "BLOCKED",
                    "reason": "Burst traffic detected"
                }

            if rule_type == "BLOCK_ENDPOINT" and unique_paths > 5:
                return {
                    "status": "BLOCKED",
                    "reason": "Endpoint probing detected"
                }

            if rule_type == "PAYLOAD_LIMIT" and avg_payload > 1200:
                return {
                    "status": "BLOCKED",
                    "reason": "Payload anomaly detected"
                }

            # Block requests from a specific IP flagged for SQL injection attempts
            if rule_type == "BLOCK_SQLI_IP":
                blocked_ip = rule.get("ip")
                if blocked_ip and str(blocked_ip) == str(ip):
                    return {
                        "status": "BLOCKED",
                        "reason": "SQL injection source blocked"
                    }

        return {
            "status": "ALLOWED",
            "reason": "No matching rule"
        }
