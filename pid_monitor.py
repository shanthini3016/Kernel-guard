
import os
import json
from datetime import datetime

LOG_FILE = "kernelguard_pid_logs.json"


def monitor_process(pid):
    try:
        process_path = f"/proc/{pid}/cmdline"

        if not os.path.exists(process_path):
            print(f"Process {pid} not found.")
            return

        with open(process_path, "r") as file:
            process_info = file.read().replace("\x00", " ")

        event = {
            "timestamp": datetime.now().isoformat(),
            "pid": pid,
            "process_info": process_info,
            "status": "MONITORED"
        }

        with open(LOG_FILE, "a") as log:
            log.write(json.dumps(event) + "\n")

        print("[KernelGuard] Process detected")
        print(json.dumps(event, indent=4))

    except PermissionError:
        print("Permission denied while accessing process.")

    except OSError as error:
        print(f"Monitoring error: {error}")


if __name__ == "__main__":
    target_pid = os.getpid()

    print("KernelGuard PID Monitor Started")
    monitor_process(target_pid)
