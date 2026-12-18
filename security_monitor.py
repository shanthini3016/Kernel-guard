
import json
from datetime import datetime

LOG_FILE = "security_alerts.json"

def generate_alert(pid, process, action, status):
    alert = {
        "timestamp": datetime.now().isoformat(),
        "pid": pid,
        "process": process,
        "action": action,
        "status": status,
        "project": "KernelGuard"
    }

    with open(LOG_FILE, "a") as file:
        file.write(json.dumps(alert) + "\n")

    print("\n[KernelGuard Security Alert]")
    print(f"PID     : {pid}")
    print(f"Process : {process}")
    print(f"Action  : {action}")
    print(f"Status  : {status}")


def main():
    print("KernelGuard Security Monitor Started")

    generate_alert(
        pid=1234,
        process="python3",
        action="FILE_WRITE",
        status="MONITORING"
    )

    generate_alert(
        pid=1234,
        process="python3",
        action="NETWORK_ACCESS",
        status="REQUIRES_AUTHORIZATION"
    )


if __name__ == "__main__":
    main()
