
import os


class PIDFilter:

    def __init__(self, target_pid):
        self.target_pid = int(target_pid)

    def is_target_process(self, process_pid):
        return int(process_pid) == self.target_pid

    def get_process_info(self):
        process_file = f"/proc/{self.target_pid}/cmdline"

        if not os.path.exists(process_file):
            return None

        with open(process_file, "r") as file:
            return file.read().replace("\x00", " ").strip()


if __name__ == "__main__":
    target = os.getpid()

    monitor = PIDFilter(target)

    print("Target PID:", target)
    print("Process:", monitor.get_process_info())
    print("PID Match:", monitor.is_target_process(target))
