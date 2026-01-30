import gdb
import time

# ================= CONFIG =================
LOG_FILE = "/tmp/r2pay_trace.log"

# Syscall instruction addresses to trace
ADDRS = [
    0x000074841F564674,
    0x000074841F5646A4,
    0x000074841F5646C4

]

# Syscall numbers -> names
SYSCALLS = {
    0:   "read",
    1:   "write",
    2:   "open",
    3:   "close",
    21:  "faccessat",
    257: "openat",
    269: "faccessat2",  
}

# Libc functions to trace
LIBC_FUNCS = [
    "__system_property_get",
    "closedir",
    "exit",
    "getpid",
    "gmtime_r",
    "lstat",
    "mprotect",
    "nanosleep",
    "open",
    "opendir",
    "printf",
    "pthread_create",
    "rand",
    "readdir",
    "signal",
    "snprintf",
    "sscanf",
   ]


# ================= UTILS =================
def log(msg):
    with open(LOG_FILE, "a") as f:
        f.write(msg + "\n")

def fmt_arg(v):
    try:
        if v > 0x1000:
            s = gdb.parse_and_eval(f"(char*){v}").string()
            if s:
                return repr(s)
    except Exception:
        pass
    return hex(v)

def get_callstack(max_depth=10):
    stack = []
    try:
        f = gdb.selected_frame()
        depth = 0
        while f and depth < max_depth:
            try:
                stack.append(hex(f.pc()))
            except Exception:
                stack.append("<?>")
            f = f.older()
            depth += 1
    except Exception:
        pass
    return stack

# ================= SYSCALL ENTRY BP (ENTRY ONLY) =================
class SyscallEntryBP(gdb.Breakpoint):
    def stop(self):
        frame = gdb.selected_frame()
        ts = time.strftime("%H:%M:%S")

        try:
            nr = int(frame.read_register("rax"))
        except Exception:
            nr = -1

        name = SYSCALLS.get(nr, f"sys_{nr}")

        args = []
        for r in ("rdi", "rsi", "rdx", "r10", "r8", "r9"):
            try:
                args.append(fmt_arg(int(frame.read_register(r))))
            except Exception:
                args.append("?")

        stack = get_callstack()

        log(f"[{ts}] SYSCALL {name}")
        log(f"  args  : {args}")
        log(f"  stack :")
        for s in stack:
            log(f"    {s}")
        log("")

        return False  # never stop execution

# ================= LIBC FUNCTION BPs =================
class LibcEntryBP(gdb.Breakpoint):
    def __init__(self, func_name):
        super().__init__(func_name)
        self.silent = True
        self.func_name = func_name

    def stop(self):
        frame = gdb.selected_frame()
        ts = time.strftime("%H:%M:%S")

        args = []
        for r in ("rdi", "rsi", "rdx", "r10", "r8", "r9"):
            try:
                args.append(fmt_arg(int(frame.read_register(r))))
            except Exception:
                args.append("?")

        stack = get_callstack()

        LibcReturnBP(frame, self.func_name, args, stack)
        return False


class LibcReturnBP(gdb.FinishBreakpoint):
    def __init__(self, frame, func_name, args, stack):
        super().__init__(frame)
        self.silent = True
        self.func_name = func_name
        self.args = args
        self.stack = stack

    def stop(self):
        ts = time.strftime("%H:%M:%S")
        try:
            ret = int(gdb.parse_and_eval("$rax"))
        except Exception:
            ret = "?"

        log(f"[{ts}] FUNC {self.func_name}")
        log(f"  args  : {self.args}")
        log(f"  ret   : {ret}")
        log(f"  stack :")
        for s in self.stack:
            log(f"    {s}")
        log("")

        return False

# ================= INSTALL =================
log("[+] Installing breakpoints...")

for addr in ADDRS:
    SyscallEntryBP(f"*{hex(addr)}")

log(f"[+] Installed {len(ADDRS)} syscall entry breakpoints")

for fn in LIBC_FUNCS:
    LibcEntryBP(fn)

log(f"[+] Installed {len(LIBC_FUNCS)} libc function breakpoints")
