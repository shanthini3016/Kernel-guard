
import json
import os

POLICY_FILE = "security_policy.json"

DEFAULT_POLICY = {
    "allowed_network": [],
    "allowed_paths": [],
    "block_unauthorized": True
}


def load_policy():
    if not os.path.exists(POLICY_FILE):
        save_policy(DEFAULT_POLICY)
        return DEFAULT_POLICY

    try:
        with open(POLICY_FILE, "r") as file:
            return json.load(file)
    except (json.JSONDecodeError, OSError):
        print("Invalid policy file. Loading default policy.")
        return DEFAULT_POLICY


def save_policy(policy):
    with open(POLICY_FILE, "w") as file:
        json.dump(policy, file, indent=4)


def check_network_access(ip_address):
    policy = load_policy()

    if ip_address in policy["allowed_network"]:
        print(f"[ALLOWED] Network access: {ip_address}")
        return True

    print(f"[BLOCKED] Unauthorized network access: {ip_address}")
    return False


def main():
    print("KernelGuard Security Policy Engine")

    check_network_access("127.0.0.1")
    check_network_access("192.168.1.100")


if __name__ == "__main__":
    main()
