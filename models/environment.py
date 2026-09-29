import json


class Environment:
    def __init__(self, file_path):
        with open(file_path, "r") as file:
            data = json.load(file)

        self.hosts = data["hosts"]
        self.dependencies = data["dependencies"]
        self.attack_paths = data["attack_paths"]
        self.attacker_start = data["attacker_start"]
        self.attack_target = data["attack_target"]

        self._validate()

    def _validate(self):
        """Fail early if the JSON references a host that was never declared."""
        host_ids = {host["id"] for host in self.hosts}

        for source, target in self.dependencies + self.attack_paths:
            for node in (source, target):
                if node not in host_ids:
                    raise ValueError(f"Edge references unknown host: {node}")

        for node in (self.attacker_start, self.attack_target):
            if node not in host_ids:
                raise ValueError(f"Unknown attacker start/target: {node}")
