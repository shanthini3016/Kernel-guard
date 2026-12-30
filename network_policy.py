
import ipaddress


class NetworkPolicy:

    def __init__(self, allowed_ips=None):
        self.allowed_ips = set(allowed_ips or [])

    def validate_ip(self, ip_address):
        try:
            ipaddress.ip_address(ip_address)
            return True
        except ValueError:
            return False

    def add_allowed_ip(self, ip_address):
        if not self.validate_ip(ip_address):
            raise ValueError("Invalid IP address")

        self.allowed_ips.add(ip_address)
        return True

    def check_access(self, ip_address):
        if not self.validate_ip(ip_address):
            return {
                "ip": ip_address,
                "status": "INVALID",
                "message": "Invalid IP address"
            }

        if ip_address in self.allowed_ips:
            return {
                "ip": ip_address,
                "status": "ALLOWED",
                "message": "Network access permitted by policy"
            }

        return {
            "ip": ip_address,
            "status": "BLOCKED",
            "message": "Network access denied by policy"
        }


if __name__ == "__main__":

    policy = NetworkPolicy(["127.0.0.1", "192.168.1.10"])

    test_ip = "127.0.0.1"

    result = policy.check_access(test_ip)

    print("KernelGuard Network Policy")
    print("--------------------------")

    for key, value in result.items():
        print(f"{key}: {value}")
