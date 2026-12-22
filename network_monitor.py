
from bcc import BPF
import ctypes

PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/in.h>
#include <linux/socket.h>

struct event_t {
    u32 pid;
    int fd;
};

BPF_PERF_OUTPUT(events);

int trace_connect(struct tracepoint__syscalls__sys_enter_connect *args)
{
    struct event_t event = {};

    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.fd = args->fd;

    events.perf_submit(args, &event, sizeof(event));
    return 0;
}
"""

class Event(ctypes.Structure):
    _fields_ = [
        ("pid", ctypes.c_uint),
        ("fd", ctypes.c_int)
    ]


def print_event(cpu, data, size):
    event = ctypes.cast(
        data, ctypes.POINTER(Event)
    ).contents

    print(
        f"[NETWORK EVENT] PID={event.pid} "
        f"FD={event.fd}"
    )


def main():
    bpf = BPF(text=PROGRAM)

    bpf.attach_tracepoint(
        tp="syscalls:sys_enter_connect",
        fn_name="trace_connect"
    )

    bpf["events"].open_perf_buffer(print_event)

    print("KernelGuard Network Monitor Started")

    try:
        while True:
            bpf.perf_buffer_poll()
    except KeyboardInterrupt:
        print("Network monitor stopped.")


if __name__ == "__main__":
    main()
