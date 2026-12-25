
import json
import os
from pathlib import Path


# KernelGuard default configuration
DEFAULT_CONFIG = {
    "log_dir": "logs",
    "log_file": "kernelguard.log",
    "log_level": "INFO",
    "monitor_interval": 1,
    "target_pid": None,
    "policy_file": "policies/security_policy.json"
}


def load_config(config_file="config.json"):
    """
    Load KernelGuard configuration.
    Environment variables can override JSON settings.
    """

    config = DEFAULT_CONFIG.copy()
    config_path = Path(config_file)

    # Load settings from JSON file if available
    if config_path.exists():
        try:
            with open(config_path, "r", encoding="utf-8") as file:
                user_config = json.load(file)

            if not isinstance(user_config, dict):
                raise ValueError("Configuration must be a JSON object")

            config.update(user_config)

        except (json.JSONDecodeError, OSError, ValueError) as error:
            raise ValueError(
                f"Unable to load configuration: {error}"
            ) from error

    # Environment variable overrides
    if os.getenv("KG_LOG_DIR"):
        config["log_dir"] = os.getenv("KG_LOG_DIR")

    if os.getenv("KG_LOG_LEVEL"):
        config["log_level"] = os.getenv("KG_LOG_LEVEL")

    if os.getenv("KG_MONITOR_INTERVAL"):
        try:
            config["monitor_interval"] = float(
                os.getenv("KG_MONITOR_INTERVAL")
            )
        except ValueError as error:
            raise ValueError(
                "KG_MONITOR_INTERVAL must be a number"
            ) from error

    # Validate configuration
    if not isinstance(config["monitor_interval"], (int, float)):
        raise ValueError("monitor_interval must be a number")

    if config["monitor_interval"] <= 0:
        raise ValueError("monitor_interval must be greater than zero")

    if config["target_pid"] is not None:
        if (
            not isinstance(config["target_pid"], int)
            or isinstance(config["target_pid"], bool)
            or config["target_pid"] <= 0
        ):
            raise ValueError("target_pid must be a positive integer")

    config["log_level"] = str(config["log_level"]).upper()

    if config["log_level"] not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
        raise ValueError("Invalid log_level")

    return config


if __name__ == "__main__":
    try:
        settings = load_config()

        print("KernelGuard Configuration")
        print("-------------------------")

        for key, value in settings.items():
            print(f"{key}: {value}")

    except ValueError as error:
        print(f"Configuration Error: {error}")
