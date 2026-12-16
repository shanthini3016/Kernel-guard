
import json
import time
from datetime import datetime

LOG_FILE = "kernelguard_events.json"

def log_event(pid, process_name, filename):
    event = {
        "timestamp": datetime.now().isoformat(),
        "pid": pid,
        "process": process_name,
        "executed_file": filename,
        "event_type": "EXECVE"
    }

    try:
        with open(LOG_FILE, "a") as file:
            file.write(json.dumps(event) + "\n")

        print("[KernelGuard] Event logged successfully")
        print(json.dumps(event, indent=4))

    except OSError as error:
        print(f"[Error] Unable to write log: {error}")


def main():
    print("KernelGuard Process Logger Started")

    log_event(
        1234,
        "python3",
        "untrusted.py"
    )


if __name__ == "__main__":
    main()
