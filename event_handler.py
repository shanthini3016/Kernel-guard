
from datetime import datetime, timezone


class SecurityEventHandler:
    """Handle and classify KernelGuard security events."""

    def __init__(self):
        self.events = []

    def handle_event(self, event):
        if not isinstance(event, dict):
            raise ValueError("Event must be a dictionary")

        event_type = event.get("event_type")

        if not event_type:
            raise ValueError("Missing event_type")

        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "event_type": event_type,
            "pid": event.get("pid"),
            "process": event.get("process", "unknown"),
            "details": event.get("details", {})
        }

        self.events.append(record)

        return self.classify_event(record)

    def classify_event(self, event):
        event_type = event["event_type"].lower()

        if event_type in ("execve", "process_execution"):
            severity = "INFO"
            message = "Process execution detected"

        elif event_type in ("tcp_connect", "network_connection"):
            severity = "WARNING"
            message = "Network connection detected"

        elif event_type in ("vfs_write", "file_write"):
            severity = "WARNING"
            message = "File write activity detected"

        else:
            severity = "INFO"
            message = "Unknown or general event detected"

        return {
            **event,
            "severity": severity,
            "message": message
        }

    def get_event_count(self):
        return len(self.events)


if __name__ == "__main__":
    handler = SecurityEventHandler()

    sample_event = {
        "event_type": "execve",
        "pid": 1234,
        "process": "python3",
        "details": {
            "filename": "test.py"
        }
    }

    result = handler.handle_event(sample_event)

    print("KernelGuard Security Alert")
    print("--------------------------")
    for key, value in result.items():
        print(f"{key}: {value}")

    print("Total Events:", handler.get_event_count())
