
import json
from pathlib import Path


class EventFilter:
    def __init__(self, log_file="logs/security_events.json"):
        self.log_file = Path(log_file)

    def load_events(self):
        if not self.log_file.exists():
            print("Security log file not found.")
            return []

        try:
            with self.log_file.open("r", encoding="utf-8") as file:
                events = json.load(file)

            if not isinstance(events, list):
                print("Invalid security log format.")
                return []

            return events

        except (OSError, json.JSONDecodeError) as error:
            print(f"Error reading security logs: {error}")
            return []

    def filter_by_event_type(self, event_type):
        events = self.load_events()

        return [
            event for event in events
            if event.get("event_type", "").lower()
            == event_type.lower()
        ]

    def filter_by_pid(self, pid):
        events = self.load_events()

        return [
            event for event in events
            if event.get("process_id") == pid
        ]

    def display_events(self, events):
        if not events:
            print("No matching security events found.")
            return

        print("\nFiltered Security Events")
        print("-" * 40)

        for event in events:
            print(f"Event Type: {event.get('event_type')}")
            print(f"PID: {event.get('process_id')}")
            print(f"Process: {event.get('process_name')}")
            print(f"Details: {event.get('details')}")
            print(f"Timestamp: {event.get('timestamp')}")
            print("-" * 40)


if __name__ == "__main__":
    event_filter = EventFilter()

    # Filter events by event type
    process_events = event_filter.filter_by_event_type(
        "PROCESS_EXECUTION"
    )

    event_filter.display_events(process_events)

    # Filter events by process ID
    pid_events = event_filter.filter_by_pid(1234)

    event_filter.display_events(pid_events)
