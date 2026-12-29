
import os


class ProcessTracker:

    def get_process_info(self, pid):
        if not isinstance(pid, int) or pid <= 0:
            raise ValueError("PID must be a positive integer")

        process_path = f"/proc/{pid}"

        if not os.path.exists(process_path):
            return {"error": f"Process {pid} not found"}

        try:
            with open(f"{process_path}/comm", "r") as file:
                process_name = file.read().strip()

            with open(f"{process_path}/status", "r") as file:
                status_data = file.readlines()

            process_state = "Unknown"

            for line in status_data:
                if line.startswith("State:"):
                    process_state = line.split(":", 1)[1].strip()
                    break

            return {
                "pid": pid,
                "process_name": process_name,
                "process_state": process_state
            }

        except PermissionError:
            return {"error": "Permission denied"}

        except OSError as error:
            return {"error": str(error)}


if __name__ == "__main__":
    tracker = ProcessTracker()

    current_pid = os.getpid()
    result = tracker.get_process_info(current_pid)

    print("KernelGuard Process Tracker")
    print("---------------------------")

    for key, value in result.items():
        print(f"{key}: {value}")
