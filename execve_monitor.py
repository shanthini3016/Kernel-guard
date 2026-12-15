
from bcc import BPF
import ctypes

BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>

struct event_t {
    u32 pid;
    char comm[16];
    char filename[256];
};

BPF_PERF_OUTPUT(events);

int trace_execve(struct tracepoint__syscalls__sys_enter_execve *args)
{
    struct event_t event = {};

    event.pid = bpf_get_current_pid_tgid() >> 32;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    bpf_probe_read_user_str(
        &event.filename,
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
        ("comm", ctypes.c_char * 16),
        ("filename", ctypes.c_char * 256)
    ]

def print_event(cpu, data, size):
    event = ctypes.cast(
        data, ctypes.POINTER(Event)
    ).contents

    process = event.comm.decode(
        "utf-8", errors="replace"
    )
    filename = event.filename.decode(
        "utf-8", errors="replace"
    )

    print(
        f"[EXECVE DETECTED] "
        f"PID: {event.pid} | "
        f"Process: {process} | "
        f"File: {filename}"
    )

def main():
    print("KernelGuard: Starting eBPF Monitor...")

    b = BPF(text=BPF_PROGRAM)

    b.attach_tracepoint(
        tp="syscalls:sys_enter_execve",
        fn_name="trace_execve"
    )

    b["events"].open_perf_buffer(print_event)

    print("Monitoring process execution...")
    print("Press Ctrl+C to stop.")

    try:
        while True:
            b.perf_buffer_poll()
    except KeyboardInterrupt:
        print("\nKernelGuard stopped.")

if __name__ == "__main__":
    main()
