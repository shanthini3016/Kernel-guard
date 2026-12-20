
import json
from pathlib import Path

POLICY_FILE = "security_policy.json"


def load_policy():
    try:
        with open(POLICY_FILE, "r") as file:
            return json.load(file)
    except (FileNotFoundError, json.JSONDecodeError):
        return {
            "allowed_paths": [],
            "block_unauthorized": True
        }


def check_file_access(file_path):
    policy = load_policy()
    requested = Path(file_path).resolve()

    for allowed_path in policy["allowed_paths"]:
        allowed = Path(allowed_path).resolve()

        if requested == allowed or allowed in requested.parents:
            print("[ALLOWED] File access:", requested)
            return True

    print("[UNAUTHORIZED] File access:", requested)
    return False


if __name__ == "__main__":
    check_file_access("test.txt")
