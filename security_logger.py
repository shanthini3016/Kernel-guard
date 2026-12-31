
import json
import logging
from datetime import datetime
from pathlib import Path


class SecurityLogger:
    def __init__(self, log_file="logs/security_events.json"):
        self.log_file = Path(log_file)

        # Create logs directory if it does not exist
        self.log_file.parent.mkdir(parents=True, exist_ok=True)

        # Create log file if it does not exist
        if not self.log_file.exists():
            self.log_file.write_text("[]", encoding="utf-8")

        logging.basicConfig(
            level=logging.INFO,
            format="%(asctime)s - %(levelname)s - %(message)s"
        )

        self.logger = logging.getLogger("KernelGuard")

    def log_event(self, event_type, pid, process_name, details):
        event = {
            "timestamp": datetime.now().isoformat(),
            "event_type": event_type,
            "process_id": pid,
            "process_name": process_name,
            "details": details
        }

        try:
            # Read existing events
            with self.log_file.open("r", encoding="utf-8") as file:
                events = json.load(file)

            if not isinstance(events, list):
                events = []

            # Add new security event
            events.append(event)

            # Save updated events
            with self.log_file.open("w", encoding="utf-8") as file:
                json.dump(events, file, indent=4)

            self.logger.info("Security event recorded: %s", event_type)

        except (OSError, json.JSONDecodeError) as error:
            self.logger.error("Unable to save security event: %s", error)


if __name__ == "__main__":
    security_logger = SecurityLogger()

    security_logger.log_event(
        event_type="PROCESS_EXECUTION",
        pid=1234,
        process_name="python",
        details="Python process execution detected"
    )

    security_logger.log_event(
        event_type="NETWORK_ACTIVITY",
        pid=1234,
        process_name="python",
        details="Network connection attempt detected"
    )

    print("KernelGuard security events logged successfully.")
