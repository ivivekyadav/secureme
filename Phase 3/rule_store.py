from typing import Dict, List


class RuleStore:
    """
    Simple in-memory rule store.
    In real systems this would be DB-backed.
    """

    def __init__(self):
        self.rules: List[Dict] = []

    def add_rule(self, rule: Dict) -> None:
        self.rules.append(rule)

    def get_rules(self) -> List[Dict]:
        return self.rules

    def clear(self) -> None:
        self.rules.clear()
