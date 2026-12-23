
from bcc import BPF
import ctypes

PROGRAM = r"""
#include <uapi/linux/ptrace.h>

struct event_t {
    u32 pid;
    char filename[256];
};

BPF_PERF_OUTPUT(events);

int trace_openat(struct tracepoint__syscalls__sys_enter_openat *args)
{
    struct event_t event = {};

    event.pid = bpf_get_current_pid_tgid() >> 32;

    bpf_probe_read_user_str(
        event.filename,
        sizeof(event.filename),
        args->filename
    );

    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
"""

class Event(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint),
        ("filename", ctypes.c_char * 256)
    ]


def print_event(cpu, data, size):
    event = ctypes.cast(
        data, ctypes.POINTER(Event)
    ).contents

    filename = event.filename.decode(
        "utf-8", errors="replace"
    )

    print(
        f"[FILE EVENT] PID={event.pid} "
        f"FILE={filename}"
    )


def main():
    bpf = BPF(text=PROGRAM)

    bpf.attach_tracepoint(
        tp="syscalls:sys_enter_openat",
        fn_name="trace_openat"
    )

    bpf["events"].open_perf_buffer(print_event)

    print("KernelGuard File Monitor Started")

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print("File monitor stopped.")


if __name__ == "__main__":
    main()
