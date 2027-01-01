
import json
from pathlib import Path


class PolicyManager:
    def __init__(self, policy_file="config/security_policy.json"):
        self.policy_file = Path(policy_file)
        self.policies = {}

        self.policy_file.parent.mkdir(
            parents=True,
            exist_ok=True
        )

        if not self.policy_file.exists():
            self.save_default_policies()

        self.load_policies()

    def save_default_policies(self):
        default_policies = {
            "process_execution": {
                "enabled": True,
                "allowed_processes": ["python", "bash"]
            },
            "network_access": {
                "enabled": True,
                "allowed_ips": ["127.0.0.1"]
            },
            "file_access": {
                "enabled": True,
                "allowed_paths": ["/tmp"]
            }
        }

        with self.policy_file.open("w", encoding="utf-8") as file:
            json.dump(default_policies, file, indent=4)

    def load_policies(self):
        try:
            with self.policy_file.open("r", encoding="utf-8") as file:
                data = json.load(file)

            if not isinstance(data, dict):
                raise ValueError("Policy data must be a JSON object")

            self.policies = data
            print("Security policies loaded successfully.")

        except (OSError, json.JSONDecodeError, ValueError) as error:
            print(f"Error loading policies: {error}")
            self.policies = {}

    def validate_policies(self):
        required_sections = [
            "process_execution",
            "network_access",
            "file_access"
        ]

        for section in required_sections:
            if section not in self.policies:
                print(f"Missing policy section: {section}")
                return False

            if not isinstance(self.policies[section], dict):
                print(f"Invalid policy section: {section}")
                return False

            if not isinstance(
                self.policies[section].get("enabled"), bool
            ):
                print(f"Invalid enabled value in: {section}")
                return False

        print("All security policies are valid.")
        return True

    def get_policy(self, policy_name):
        return self.policies.get(policy_name)

    def update_policy(self, policy_name, key, value):
        if policy_name not in self.policies:
            print("Policy section not found.")
            return False

        self.policies[policy_name][key] = value

        try:
            with self.policy_file.open("w", encoding="utf-8") as file:
                json.dump(self.policies, file, indent=4)

            print("Policy updated successfully.")
            return True

        except OSError as error:
            print(f"Unable to save policy: {error}")
            return False


if __name__ == "__main__":
    manager = PolicyManager()

    manager.validate_policies()

    process_policy = manager.get_policy("process_execution")
    print("Process Policy:", process_policy)

    manager.update_policy(
        "network_access",
        "allowed_ips",
        ["127.0.0.1", "192.168.1.10"]
    )
