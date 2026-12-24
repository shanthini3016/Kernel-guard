
import argparse
import os
import sys

def validate_pid(pid):
    if pid <= 0:
        raise ValueError("PID must be positive")

    if not os.path.exists(f"/proc/{pid}"):
        raise ValueError(f"Process {pid} not found")

    return True


def main():
    parser = argparse.ArgumentParser(
        description="KernelGuard Security Controller"
    )

    parser.add_argument(
        "--pid",
        type=int,
        required=True,
        help="Target Linux process ID"
    )

    parser.add_argument(
        "--show-process",
        action="store_true",
        help="Display target process information"
    )

    args = parser.parse_args()

    try:
        validate_pid(args.pid)

        print("KernelGuard Controller Started")
        print("Target PID:", args.pid)

        if args.show_process:
            with open(f"/proc/{args.pid}/cmdline", "r") as file:
                print("Process:", file.read().replace("\x00", " "))

    except (ValueError, OSError) as error:
        print("Error:", error)
        sys.exit(1)


if __name__ == "__main__":
    main()
